#!/usr/bin/env python3
"""Disposable application failure drills on the VPS configuration.

Builds the images of the checkout, starts deployments/docker-compose.vps.yml
with deployments/docker-compose.push.yml, tests/load/stack.yml,
tests/ops/drills.yml and synthetic secrets in a private temporary directory,
and runs the drill client (cmd/failure-drill) in the stand's network. Push
goes to a stand-in for FCM (cmd/fcm-stub) that only Auth can reach. The client asks for faults: this script stops,
kills and starts only the containers of its own Compose project. Afterwards
it checks the Chat database, writes the machine-readable report and exits
with the client's code: 0 every expectation held, 3 one failed, 1 the run
failed. See docs/failure-drills.md.
"""
import argparse
import contextlib
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('chat_load', ROOT / 'tests/load/chat_load.py')
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)

IMAGES = ('auth', 'chat', 'media', 'gateway', 'minio', 'calls', 'failure-drill', 'fcm-stub')
# Services the client may fault; anything else is refused.
FAULTABLE = {'auth', 'chat', 'chat-postgres', 'gateway', 'media', 'nats', 'redis'}
# Services tests/ops/drills.yml runs under an init process, so that the
# service itself can crash.
CRASHABLE = {'auth', 'chat'}
# The synthetic Firebase service account; tests/ops/drills.yml names the
# same values for the stub.
FCM_PROJECT = 'vault-chat-drill'
FCM_EMAIL = 'push@vault-chat-drill.iam.gserviceaccount.com'
# The uid of the distroless service images (Dockerfile: USER nonroot).
SERVICE_USER = '65532:65532'
HEALTHY_TIMEOUT = 120


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--report', type=Path, help='report path (default build/drills/failure-drills-<UTC time>.json)')
    parser.add_argument('--only', help='comma-separated scenarios, as cmd/failure-drill -only takes them')
    args = parser.parse_args()
    endpoint = subprocess.check_output(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True).strip()
    if not endpoint.startswith('unix://'):
        raise RuntimeError('failure drills require a local Unix Docker endpoint')
    docker = load.Docker(endpoint)
    cpus = docker.get('/info').get('NCPU', 1)
    started = datetime.datetime.now(datetime.timezone.utc)
    report_path = args.report or ROOT / 'build/drills' / f"failure-drills-{started.strftime('%Y%m%dT%H%M%SZ')}.json"
    compose_version = subprocess.check_output(['docker', 'compose', 'version', '--short'], text=True).strip()
    project = f'vault-chat-drill-{os.getpid()}-{time.time_ns()}'
    tag = f'drill-{os.getpid()}-{time.time_ns()}'
    with tempfile.TemporaryDirectory(prefix='vault-chat-drill-') as directory:
        temporary = Path(directory)
        temporary.chmod(0o700)
        subprocess.run([str(ROOT / 'scripts/gen-jwt-keys.sh'), str(temporary / 'jwt')], check=True, capture_output=True)
        with contextlib.redirect_stdout(sys.stderr):
            load.certs.issue(temporary)
        load.gateway_tls(temporary / 'tls')
        load.turn_secret(temporary / 'turn_secret')
        fcm_secrets(temporary)
        # The drill measures recovery, not capacity: the stand may use every CPU.
        every_cpu = f'0-{cpus - 1}'
        env = dict(
            os.environ,
            COMPOSE_PROJECT_NAME=project, VAULT_IMAGE_TAG=tag, PUBLIC_IP='127.0.0.1',
            LOAD_DIR=str(temporary), LOAD_STAND_CPUS=every_cpu, LOAD_CLIENT_CPUS=every_cpu,
            LOAD_GATEWAY_PORT=load.port(),
            # The push overlay's switch, as .env.push sets it on the VPS.
            AUTH_PUSH_FCM_CREDENTIALS_FILE='/run/secrets/push/fcm.json',
            NATS_RPC_CERTS_DIR=str(temporary / 'rpc/nats'),
        )
        for name in load.PASSWORDS:
            env[name] = secrets.token_hex(16)
        compose = ['docker', 'compose', '-p', project, '-f', str(ROOT / 'deployments/docker-compose.vps.yml'),
                   '-f', str(ROOT / 'deployments/docker-compose.push.yml'),
                   '-f', str(ROOT / 'tests/load/stack.yml'), '-f', str(ROOT / 'tests/ops/drills.yml')]

        def run(command, check=True, timeout=120, **kwargs):
            result = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, timeout=timeout, **kwargs)
            if check and result.returncode:
                raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command[:8])}\n"
                                   f'{result.stdout[-4000:]}\n{result.stderr[-4000:]}')
            return result.stdout

        def container(service):
            cid = run(compose + ['ps', '-a', '-q', service]).strip()
            if not cid or '\n' in cid:
                raise RuntimeError(f'expected one container of {service}, got {cid!r}')
            return cid

        def state(service):
            info = docker.get(f'/containers/{container(service)}/json')
            return info['State'], info['RestartCount']

        def outcome(service):
            current, restarts = state(service)
            return {'restarts': restarts, 'oom_killed': current.get('OOMKilled', False)}

        def await_healthy(service, restarted_after=None):
            """Wait until the service runs and is healthy; after a kill, until
            Docker has restarted it."""
            deadline = time.monotonic() + HEALTHY_TIMEOUT
            while time.monotonic() < deadline:
                current, restarts = state(service)
                health = (current.get('Health') or {}).get('Status', 'healthy')
                if current.get('Running') and health == 'healthy' and \
                        (restarted_after is None or restarts > restarted_after):
                    return
                time.sleep(0.25)
            raise RuntimeError(f'{service} not healthy within {HEALTHY_TIMEOUT} s: {state(service)}')

        killed = {}

        def crash(service):
            """SIGKILL the service process from its PID namespace, as a crash
            would end it: unprivileged, as the service's own user, without
            network. The image is the stand's PostgreSQL image, which has a
            shell; nothing else is pulled."""
            if service not in CRASHABLE:
                raise RuntimeError(f'{service} runs without an init process to crash under')
            _, killed[service] = state(service)
            image = docker.get(f"/containers/{container('chat-postgres')}/json")['Config']['Image']
            helper = ['docker', 'run', '--rm', '--pid', f'container:{container(service)}', '--user', SERVICE_USER,
                      '--network', 'none', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                      '--read-only', '--memory', '32m']
            # PID 1 is docker-init; the service is its child.
            script = ('for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = service ] || continue; '
                      'kill -KILL "${p#/proc/}" && echo "killed ${p#/proc/}" && exit 0; done; exit 1')
            result = subprocess.run(helper + ['--entrypoint', 'sh', image, '-c', script], env=env,
                                    text=True, capture_output=True, timeout=120)
            if result.returncode:
                processes = run(helper + ['--entrypoint', 'ps', image, '-o', 'pid,user,comm,args'], check=False)
                raise RuntimeError(f'kill exited with {result.returncode} {result.stderr.strip()}; '
                                   f'processes: {processes}')

        def fault(action, service):
            if service not in FAULTABLE:
                raise RuntimeError(f'refused to touch {service!r}')
            if action == 'stop':
                run(compose + ['stop', service], timeout=180)
            elif action == 'start':
                run(compose + ['start', service], timeout=180)
                await_healthy(service)
            elif action == 'kill':
                crash(service)
            elif action == 'await-healthy':
                await_healthy(service, killed.pop(service, None))
            elif action != 'inspect':
                raise RuntimeError(f'unknown action {action!r}')
            return outcome(service)

        def database():
            """Every room's sequence is 1..n and no client message id is
            stored twice, read directly from PostgreSQL."""
            rows = run(compose + ['exec', '-T', 'chat-postgres', 'psql', '-U', 'chat', '-d', 'chat_db', '-AtF,', '-c',
                                  'SELECT (SELECT count(*) FROM (SELECT room_id FROM messages GROUP BY room_id '
                                  'HAVING count(*) <> max(sequence)) gaps), '
                                  '(SELECT count(*) FROM (SELECT 1 FROM messages GROUP BY room_id, sender_id, client_id '
                                  'HAVING count(*) > 1) duplicates), (SELECT count(*) FROM messages)'])
            gaps, duplicates, messages = map(int, rows.strip().split(','))
            return {'rooms_with_gaps': gaps, 'duplicate_client_ids': duplicates, 'messages': messages,
                    'passed': gaps == 0 and duplicates == 0}

        report = None
        code = 1
        try:
            print(f'building images {tag} ...', file=sys.stderr, flush=True)
            run(compose + ['--profile', 'drill', 'build'], timeout=3600)
            print('starting the stand ...', file=sys.stderr, flush=True)
            run(compose + ['up', '-d', '--wait', '--no-build'], timeout=900)
            invitations, values = [], []
            for i in range(2):
                email, token = f'drill{i}@example.com', secrets.token_hex(32)
                invitations.append({'email': email, 'invitation_token': token})
                values.append(f"('\\x{hashlib.sha256(token.encode()).hexdigest()}'::bytea, '{email}', now() + interval '1 day')")
            run(compose + ['exec', '-T', 'postgres', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'auth', '-d', 'auth_db'],
                input='INSERT INTO registration_invitations (token_hash, email, expires_at) VALUES\n'
                      + ',\n'.join(values) + ';\n')
            command = compose + ['--profile', 'drill', 'run', '--rm', '-T', '--no-deps', 'drill',
                                 '-gateway', 'https://haproxy:8443', '-fcm-stub', 'http://fcm-stub:8081',
                                 '-auth-metrics', 'http://auth:9100/metrics', '-chat-metrics', 'http://chat:9100/metrics']
            if args.only:
                command += ['-only', args.only]
            client = subprocess.Popen(command, cwd=ROOT, env=env, text=True, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE)
            stand = {'commit': load.git('rev-parse', 'HEAD'), 'dirty': bool(load.git('status', '--porcelain')),
                     'docker': docker.get('/info').get('ServerVersion'), 'compose': compose_version,
                     'host_cpus': cpus, 'configuration':
                         'deployments/docker-compose.vps.yml + deployments/docker-compose.push.yml + '
                         'tests/load/stack.yml + tests/ops/drills.yml'}
            client.stdin.write(json.dumps({'invitations': invitations, 'stand': stand}) + '\n')
            client.stdin.flush()
            for line in client.stdout:
                event = json.loads(line)
                if event.get('event') == 'fault':
                    print(f"fault: {event['action']} {event['service']}", file=sys.stderr, flush=True)
                    try:
                        reply = {'outcome': fault(event['action'], event['service'])}
                    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
                        reply = {'error': str(error)}
                    client.stdin.write(json.dumps(reply) + '\n')
                    client.stdin.flush()
                elif event.get('event') == 'report':
                    report = event
            client_code = client.wait()
            if report is None:
                raise RuntimeError(f'drill client exited with {client_code} without a report')
            result = report['report']
            result['database'] = database()
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(json.dumps(result, indent=2) + '\n')
            summarize(result, report_path)
            # The verdict comes from the report: `compose run` does not
            # reliably return the container's exit code.
            if report.get('error'):
                print(f"run failed: {report['error']}", file=sys.stderr)
                code = 1
            elif not result.get('passed') or not result['database']['passed']:
                code = 3
            else:
                code = 0
        except BaseException:
            print(run(compose + ['ps', '-a'], check=False), file=sys.stderr)
            print(run(compose + ['logs', '--tail', '60', 'auth', 'chat', 'gateway', 'nats', 'fcm-stub'], check=False),
                  file=sys.stderr)
            raise
        finally:
            # A second interrupt must not leave the project behind.
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            run(compose + ['--profile', 'drill', 'down', '-v', '--remove-orphans'], check=False, timeout=300)
            run(['docker', 'image', 'rm', *[f'vault-chat/{image}:{tag}' for image in IMAGES]], check=False)
        return code


def fcm_secrets(directory):
    """A synthetic Firebase service account for Auth, and for the stub its
    public key and a certificate for Google's host names from a drill CA.
    No real credentials are used; the stand cannot reach Google."""
    push = directory / 'push'
    push.mkdir(mode=0o700)
    key = push / 'account.key'
    load.openssl('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', key)
    stub = directory / 'fcm-stub'
    stub.mkdir(mode=0o755)
    load.openssl('pkey', '-in', key, '-pubout', '-out', stub / 'account.pub')
    account = {'type': 'service_account', 'project_id': FCM_PROJECT, 'client_email': FCM_EMAIL,
               'private_key': key.read_text(), 'token_uri': 'https://oauth2.googleapis.com/token'}
    key.unlink()
    # Copied for Auth's user with mode 0400 by the push-secret job.
    fd = os.open(push / 'fcm.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(account, f)
    ca_key, ca = stub / 'ca.key', stub / 'ca.pem'
    load.openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2',
                 '-subj', '/CN=Vault Chat drill FCM CA', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                 '-addext', 'keyUsage=critical,keyCertSign', '-keyout', ca_key, '-out', ca)
    extensions = stub / 'leaf.cnf'
    extensions.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                          'extendedKeyUsage=serverAuth\n'
                          'subjectAltName=DNS:oauth2.googleapis.com,DNS:fcm.googleapis.com\n')
    request = stub / 'leaf.csr'
    load.openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                 '-subj', '/CN=fcm.googleapis.com', '-keyout', stub / 'privkey.pem', '-out', request)
    load.openssl('x509', '-req', '-in', request, '-CA', ca, '-CAkey', ca_key, '-set_serial',
                 str(int.from_bytes(os.urandom(16), 'big') >> 1 or 1), '-days', '2', '-extfile', extensions,
                 '-out', stub / 'fullchain.pem')
    for name in ('ca.key', 'leaf.cnf', 'leaf.csr'):
        (stub / name).unlink()
    # The stub and Auth run as another user; the parent directory is private.
    for name in ('ca.pem', 'fullchain.pem', 'privkey.pem', 'account.pub'):
        (stub / name).chmod(0o644)


def summarize(report, path):
    for scenario in report.get('scenarios') or []:
        timings = ', '.join(f'{name} {value / 1000:.1f} s' for name, value in scenario.get('timings_ms', {}).items())
        print(f"{'ok  ' if scenario['passed'] else 'FAIL'} {scenario['name']:<20} {timings}", file=sys.stderr)
        for check in scenario.get('checks') or []:
            if not check['passed']:
                print(f"     failed: {check['name']}: {check.get('detail', '')}", file=sys.stderr)
        if scenario.get('error'):
            print(f"     error: {scenario['error']}", file=sys.stderr)
    database = report['database']
    print(f"database: {database['messages']} messages, {database['rooms_with_gaps']} rooms with gaps, "
          f"{database['duplicate_client_ids']} duplicate client ids", file=sys.stderr)
    passed = report.get('passed') and database['passed']
    print(f"{'PASSED' if passed else 'FAILED'}; report: {path}", file=sys.stderr)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f'failure drills failed: {error}')
