#!/usr/bin/env python3
"""Disposable acceptance of two Gateway replicas behind HAProxy.

Builds the images of the checkout, starts deployments/docker-compose.vps.yml
with tests/compose/balancer_stack.yml and synthetic secrets in a private
temporary directory, checks from throwaway containers that nothing but HAProxy
reaches the replicas, runs TestBalancer (tests/compose/balancer_test.go) and
reports the memory of HAProxy and the replicas. Removes the project, its
volumes and its images afterwards. See docs/gateway/load-balancer.md.
"""
import contextlib
import csv
import importlib.util
import json
import os
import re
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('rpc_certs', ROOT / 'scripts/gen-rpc-certs.py')
certs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(certs)
spec = importlib.util.spec_from_file_location('chat_load', ROOT / 'tests/load/chat_load.py')
chat_load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chat_load)

IMAGES = ('auth', 'chat', 'media', 'gateway', 'minio')
# The pinned image of tests/ops/monitoring_acceptance.py.
PROBE_IMAGE = 'python:3.12-slim@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de'
# Acceptance-only runtime stats socket from tests/compose/balancer_pinned.cfg.
STATS_SOCKET = '/tmp/haproxy-acceptance.sock'


def configured_maxconn():
    """Reads the total connection cap from the deployed HAProxy config."""
    match = re.search(r'^[ \t]*maxconn[ \t]+(\d+)[ \t]*$',
                      (ROOT / 'deployments/haproxy/haproxy.cfg').read_text(), re.MULTILINE)
    if match is None:
        raise RuntimeError('deployments/haproxy/haproxy.cfg has no maxconn')
    return int(match.group(1))


def parse_frontend_scur(output, proxy='public', service='FRONTEND'):
    """Returns scur of one proxy/service row from HAProxy's CSV show stat."""
    reader = csv.reader(line for line in output.splitlines() if line.strip())
    try:
        header = next(reader)
    except StopIteration:
        raise ValueError('HAProxy stats output is empty')
    if header and header[0].startswith('#'):
        header[0] = header[0].lstrip('#').strip()
    required = ('pxname', 'svname', 'scur')
    missing = [name for name in required if name not in header]
    if missing:
        raise ValueError(f'HAProxy stats header is missing {", ".join(missing)}')
    columns = {name: header.index(name) for name in required}
    matches = []
    for row in reader:
        if len(row) <= max(columns.values()):
            continue
        if row[columns['pxname']] == proxy and row[columns['svname']] == service:
            matches.append(row)
    if len(matches) != 1:
        raise ValueError(f'HAProxy stats has {len(matches)} rows for {proxy}/{service}')
    value = matches[0][columns['scur']]
    if not value.isascii() or not value.isdigit():
        raise ValueError(f'HAProxy {proxy}/{service} scur is not a non-negative integer: {value!r}')
    return int(value)

# A client that bypasses HAProxy: it sends a valid PROXY v2 header claiming
# 192.0.2.99, then TLS and a request. A replica must close the connection
# before TLS completes. It takes an address, not a name, so that no route
# is told apart from no name. Exit 0: refused; 1: served; 2: no route or no
# answer; 3: anything else, such as a name.
BYPASS = r'''
import ipaddress, socket, ssl, struct, sys
header = (b'\r\n\r\n\x00\r\nQUIT\n' + bytes([0x21, 0x11]) + struct.pack('!H', 12)
          + bytes([192, 0, 2, 99, 10, 0, 0, 2]) + struct.pack('!HH', 12345, 443))
ipaddress.ip_address(sys.argv[1])
try:
    raw = socket.create_connection((sys.argv[1], 8080), timeout=5)
except OSError as error:
    # ENETUNREACH, EHOSTUNREACH or silence; a refusal means a route.
    unreachable = isinstance(error, TimeoutError) or error.errno in (101, 113)
    print('unreachable:' if unreachable else 'error:', repr(error)); sys.exit(2 if unreachable else 3)
raw.sendall(header)
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
try:
    secure = context.wrap_socket(raw, server_hostname='gateway')
    secure.sendall(b'GET /health HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n')
    answer = secure.recv(64)
except (OSError, ssl.SSLError) as error:
    print('refused:', error); sys.exit(0)
print('served:', answer); sys.exit(1 if answer else 0)
'''


# One source exhausting HAProxy (review of #235): TLS connections, each with
# four pipelined requests for the largest static file (no rate limit), and a
# receive window of a few KB, so the responses pile up in HAProxy. Prints
# how many connections it holds, then keeps them open.
EXHAUST = r'''
import json, socket, ssl, sys, time
host, count, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
request = b'GET /app/calls.mjs HTTP/1.1\r\nHost: gateway\r\n\r\n' * 4
held, refused, started = [], 0, time.monotonic()
while len(held) < count and time.monotonic() - started < seconds:
    raw = socket.socket()
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    try:
        raw.settimeout(5)
        raw.connect((host, 8443))
        secure = context.wrap_socket(raw, server_hostname='gateway')
        secure.sendall(request)
        held.append(secure)
    except OSError:
        raw.close()
        refused += 1
print(json.dumps({'held': len(held), 'refused': refused}), flush=True)
time.sleep(600)
'''

# One source exhausting HAProxy in the request direction (review of #235):
# TLS clients keep sending pipelined requests for the largest static file
# without reading the answers. The client receive window is a few KB, so the
# responses stop, Gateway stops reading, and requests pile up in HAProxy's
# client receive and backend send buffers. Prints how many connections were
# admitted and refused, then keeps sending.
REQUEST_EXHAUST = r'''
import json, selectors, socket, ssl, sys, time
host, count, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
request = b'GET /app/calls.mjs HTTP/1.1\r\nHost: gateway\r\n\r\n'
pipeline = request * 4
admitted, refused, started = [], 0, time.monotonic()
while len(admitted) + refused < count and time.monotonic() - started < seconds:
    raw = socket.socket()
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    secure = None
    try:
        raw.settimeout(5)
        raw.connect((host, 8443))
        secure = context.wrap_socket(raw, server_hostname='gateway')
        secure.sendall(pipeline)
        secure.setblocking(False)
        admitted.append(secure)
    except OSError:
        if secure is None:
            raw.close()
        else:
            secure.close()
        refused += 1
print(json.dumps({'admitted': len(admitted), 'refused': refused}), flush=True)
if not admitted:
    time.sleep(seconds)
    sys.exit(0)
selector = selectors.DefaultSelector()
for secure in admitted:
    selector.register(secure, selectors.EVENT_WRITE)
chunk = pipeline * 4
until = time.monotonic() + 600
while time.monotonic() < until:
    for key, _ in selector.select(timeout=1):
        secure = key.fileobj
        try:
            for _ in range(64):
                secure.send(chunk)
        except (BlockingIOError, ssl.SSLWantWriteError, ssl.SSLWantReadError):
            pass
        except OSError:
            selector.unregister(secure)
            secure.close()
'''

# A usual client on the public network: TLS through HAProxy, GET /health.
# Exit 0: served with 200.
CLIENT = r'''
import socket, ssl, sys
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
try:
    raw = socket.create_connection((sys.argv[1], 8443), timeout=5)
    secure = context.wrap_socket(raw, server_hostname='gateway')
    secure.sendall(b'GET /health HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n')
    answer = secure.recv(64)
except (OSError, ssl.SSLError) as error:
    print('failed:', error); sys.exit(1)
print(answer[:12]); sys.exit(0 if answer.startswith(b'HTTP/1.1 200') else 1)
'''


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return str(listener.getsockname()[1])


def main():
    endpoint = subprocess.check_output(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True).strip()
    if not endpoint.startswith('unix://'):
        raise RuntimeError('balancer acceptance requires a local Unix Docker endpoint')
    maxconn = configured_maxconn()
    project = f'vault-balancer-{os.getpid()}-{time.time_ns()}'
    tag = f'balancer-{os.getpid()}-{time.time_ns()}'
    with tempfile.TemporaryDirectory(prefix='vault-balancer-') as directory:
        temporary = Path(directory)
        temporary.chmod(0o700)
        subprocess.run([str(ROOT / 'scripts/gen-jwt-keys.sh'), str(temporary / 'jwt')], check=True, capture_output=True)
        with contextlib.redirect_stdout(sys.stderr):
            certs.issue(temporary)
        chat_load.gateway_tls(temporary / 'tls')
        ports = {name: port() for name in ('BALANCER_PORT', 'BALANCER_GATEWAY_PORT', 'BALANCER_GATEWAY_2_PORT')}
        compose = ['docker', 'compose', '-p', project, '-f', str(ROOT / 'deployments/docker-compose.vps.yml'),
                   '-f', str(ROOT / 'tests/compose/balancer_stack.yml')]
        env = dict(
            os.environ, **ports,
            COMPOSE_PROJECT_NAME=project, VAULT_IMAGE_TAG=tag, PUBLIC_IP='127.0.0.1', BALANCER_DIR=str(temporary),
            # The per-user bucket that TestBalancer drains through both replicas.
            GATEWAY_RATE_LIMIT_PER_MINUTE='60', GATEWAY_RATE_LIMIT_BURST='20',
            VAULT_CHAT_BALANCER_URL=f"https://127.0.0.1:{ports['BALANCER_PORT']}",
            VAULT_CHAT_BALANCER_GATEWAY_URL=f"https://127.0.0.1:{ports['BALANCER_GATEWAY_PORT']}",
            VAULT_CHAT_BALANCER_GATEWAY_2_URL=f"https://127.0.0.1:{ports['BALANCER_GATEWAY_2_PORT']}",
            VAULT_CHAT_BALANCER_CA=str(temporary / 'tls/ca.pem'),
            VAULT_CHAT_BALANCER_COMPOSE=json.dumps(compose),
        )
        for name in ('AUTH_DB_PASSWORD', 'CHAT_DB_PASSWORD', 'MEDIA_DB_PASSWORD', 'CALLS_DB_PASSWORD',
                     'AUTH_RUNTIME_DB_PASSWORD', 'CHAT_RUNTIME_DB_PASSWORD', 'MEDIA_RUNTIME_DB_PASSWORD',
                     'CALLS_RUNTIME_DB_PASSWORD', 'REDIS_PASSWORD', 'PROFILE_CACHE_PASSWORD', 'S3_ACCESS_KEY',
                     'S3_SECRET_KEY', 'S3_ROOT_ACCESS_KEY', 'S3_ROOT_SECRET_KEY'):
            env[name] = secrets.token_hex(16)

        def run(command, check=True, timeout=120):
            result = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, timeout=timeout)
            if check and result.returncode:
                raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command[:8])}\n"
                                   f'{result.stdout[-4000:]}\n{result.stderr[-4000:]}')
            return result.stdout

        def frontend_scur():
            output = run(compose + ['exec', '-T', 'haproxy', 'sh', '-c',
                                    f'printf "show stat\\n" | socat -T 5 stdio {STATS_SOCKET}'], timeout=30)
            try:
                return parse_frontend_scur(output)
            except ValueError as error:
                raise RuntimeError(f'cannot read live public frontend scur: {error}: {output[-1000:]!r}')

        def sample_frontend_scur(seconds, moment):
            """Reads the live public frontend scur while an attack runs."""
            samples = []
            until = time.monotonic() + seconds
            while True:
                scur = frontend_scur()
                samples.append(scur)
                if scur > maxconn:
                    raise RuntimeError(f'HAProxy public frontend had {scur} live sessions '
                                       f'above maxconn {maxconn} during {moment}: {samples}')
                remaining = until - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(1, remaining))
            return samples

        def address(service, network):
            container = run(compose + ['ps', '-q', service]).strip()
            info = json.loads(run(['docker', 'inspect', container]))[0]
            return info['NetworkSettings']['Networks'][f'{project}_{network}']['IPAddress']

        def bypass(network, target):
            """Runs BYPASS against target from a throwaway container on network."""
            result = subprocess.run(
                ['docker', 'run', '--rm', '--network', f'{project}_{network}', '--read-only', '--cap-drop', 'ALL',
                 '--security-opt', 'no-new-privileges', '--memory', '64m', '--pids-limit', '32',
                 '-e', 'PYTHONDONTWRITEBYTECODE=1', PROBE_IMAGE, 'python', '-c', BYPASS, target],
                text=True, capture_output=True, timeout=120)
            return result.returncode, (result.stdout + result.stderr).strip()

        def probe_container(*arguments, detach=False, memory='64m'):
            """Runs the probe image on the public network, as a client."""
            command = ['docker', 'run', '--network', f'{project}_edge', '--read-only', '--cap-drop', 'ALL',
                       '--security-opt', 'no-new-privileges', '--memory', memory, '--pids-limit', '32',
                       '-e', 'PYTHONDONTWRITEBYTECODE=1', '--label', f'vault-balancer={project}']
            command += ['-d'] if detach else ['--rm']
            return subprocess.run(command + [PROBE_IMAGE, 'python', '-c', *arguments],
                                  text=True, capture_output=True, timeout=120)

        def haproxy_state():
            container = run(compose + ['ps', '-a', '-q', 'haproxy']).strip()
            info = json.loads(run(['docker', 'inspect', container]))[0]
            return info['State'], info['RestartCount']

        def exhaust(sources, connections, served_during):
            """Each source holds up to connections. HAProxy must survive, and a
            usual client must be served during the attack, or, once maxconn is
            full, as soon as the attackers leave."""
            attackers = []
            try:
                for _ in range(sources):
                    started = probe_container(EXHAUST, 'haproxy', str(connections), '60', detach=True, memory='512m')
                    if started.returncode:
                        raise RuntimeError(f'cannot start an attacker: {started.stderr}')
                    attackers.append(started.stdout.strip())
                held = []
                for attacker in attackers:
                    for _ in range(90):
                        output = run(['docker', 'logs', attacker], check=False).strip()
                        if output:
                            held.append(json.loads(output.splitlines()[-1]))
                            break
                        time.sleep(1)
                    else:
                        raise RuntimeError('an attacker did not report')
                scur = sample_frontend_scur(3, f'exhaustion from {sources} source(s)')
                served = probe_container(CLIENT, 'haproxy')
                state, restarts = haproxy_state()
                memory(f'{sources} source(s) holding {[h["held"] for h in held]} connections')
                # The peak since HAProxy started, which the snapshot can miss.
                peak = run(compose + ['exec', '-T', 'haproxy', 'cat', '/sys/fs/cgroup/memory.peak'], check=False).strip()
                print(f'exhaustion from {sources} source(s): {held}, live public frontend scur {scur}, '
                      f'usual client: {served.stdout.strip()}, '
                      f'haproxy peak {int(peak or 0) / 2**20:.1f} MiB, OOMKilled={state["OOMKilled"]} restarts={restarts}',
                      file=sys.stderr)
                if state['OOMKilled'] or restarts or not state['Running']:
                    raise RuntimeError(f'HAProxy did not survive {sources} source(s): {state}, restarts {restarts}')
                if served_during and served.returncode:
                    raise RuntimeError(f'a usual client was not served during the attack: {served.stdout}{served.stderr}')
            finally:
                if attackers:
                    subprocess.run(['docker', 'rm', '-f', *attackers], capture_output=True, timeout=120)
            for _ in range(30):
                if probe_container(CLIENT, 'haproxy').returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError('a usual client was not served after the attack')
            if haproxy_state()[1]:
                raise RuntimeError('HAProxy restarted after the attack')
            return held

        def request_exhaust(connections, flood_seconds):
            """One source keeps sending pipelined requests without reading.
            HAProxy must stay up with 16 MiB of its 128 MiB limit left, and a
            fresh client from another address must be served during and after the flood."""
            attacker = None
            try:
                started = probe_container(REQUEST_EXHAUST, 'haproxy', str(connections), '60',
                                          detach=True, memory='512m')
                if started.returncode:
                    raise RuntimeError(f'cannot start a request-direction attacker: {started.stderr}')
                attacker = started.stdout.strip()
                for _ in range(90):
                    output = run(['docker', 'logs', attacker], check=False).strip()
                    if output:
                        try:
                            counts = json.loads(output.splitlines()[-1])
                        except json.JSONDecodeError:
                            raise RuntimeError(f'request-direction attacker did not report: {output[-1000:]}')
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError('a request-direction attacker did not report')
                scur = sample_frontend_scur(flood_seconds, 'request exhaustion from 1 source')
                served = probe_container(CLIENT, 'haproxy')
                if served.returncode:
                    raise RuntimeError(f'a legitimate client was not served during the request-direction flood: '
                                       f'{served.stdout}{served.stderr}')
                state, restarts = haproxy_state()
                # The peak since HAProxy started, which the snapshot can miss.
                peak_text = run(compose + ['exec', '-T', 'haproxy', 'cat', '/sys/fs/cgroup/memory.peak'],
                                check=False).strip()
                peak = int(peak_text) if peak_text.isdigit() else None
                peak_report = f'{peak / 2**20:.1f} MiB' if peak is not None else f'unreadable ({peak_text!r})'
                print(f'request exhaustion from 1 source: admitted={counts["admitted"]}, '
                      f'refused={counts["refused"]}, live public frontend scur {scur}, '
                      f'client during flood: {served.stdout.strip()}, '
                      f'cgroup memory.peak {peak_report}, '
                      f'OOMKilled={state["OOMKilled"]} restarts={restarts}', file=sys.stderr)
                if state['OOMKilled'] or restarts or not state['Running']:
                    raise RuntimeError(f'HAProxy did not survive request-direction exhaustion: '
                                       f'{state}, restarts {restarts}')
                if counts['admitted'] > 100:
                    raise RuntimeError(f'one source was admitted {counts["admitted"]} connections '
                                       'for the request flood')
                if counts['admitted'] < 30:
                    raise RuntimeError(f'request-direction flood admitted only '
                                       f'{counts["admitted"]} connections')
                if peak is None:
                    raise RuntimeError(f'cannot read HAProxy cgroup memory.peak: {peak_text!r}')
                headroom = 128 * 1024 * 1024 - peak
                if headroom < 16 * 1024 * 1024:
                    raise RuntimeError(f'HAProxy request-direction memory.peak {peak / 2**20:.1f} MiB '
                                       f'leaves {headroom / 2**20:.1f} MiB below the 128 MiB limit; '
                                       'at least 16 MiB is required')
            finally:
                if attacker:
                    subprocess.run(['docker', 'rm', '-f', attacker], capture_output=True, timeout=120)
            for _ in range(30):
                served = probe_container(CLIENT, 'haproxy')
                if served.returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError(f'a legitimate client was not served after the request-direction flood: '
                                   f'{served.stdout}{served.stderr}')
            if haproxy_state()[1]:
                raise RuntimeError('HAProxy restarted after the request-direction flood')
            return counts, peak

        def memory(moment):
            """Reports the memory of HAProxy and the replicas for the budget."""
            stats = run(['docker', 'stats', '--no-stream', '--format', '{{.Name}} {{.MemUsage}}'])
            for line in sorted(stats.splitlines()):
                if line.startswith(project + '-') and any(f'-{name}-' in line for name in ('haproxy', 'gateway')):
                    print(f'memory ({moment}):', line.removeprefix(project + '-'), file=sys.stderr)

        try:
            print(f'building images {tag} ...', file=sys.stderr, flush=True)
            run(compose + ['build'], timeout=3600)
            print('starting the stand ...', file=sys.stderr, flush=True)
            run(compose + ['up', '-d', '--wait', '--no-build'], timeout=900)

            # Nothing but HAProxy reaches a replica: clients on the public
            # network cannot route to it, and peers that share a network
            # with it are refused even with a valid header.
            for replica in ('gateway', 'gateway-2'):
                code, output = bypass('edge', address(replica, 'balancer'))
                if code != 2:
                    raise RuntimeError(f'a client on the public network reached {replica}: {output}')
                for network in ('balancer', 'rpc'):
                    code, output = bypass(network, address(replica, network))
                    if code != 0:
                        raise RuntimeError(f'a peer on {network} was served by {replica} with a forged PROXY header: {output}')
            print('bypass: both replicas unreachable from edge by address, refused from balancer and rpc',
                  file=sys.stderr)

            memory('idle, both replicas')

            result = subprocess.run(['go', 'test', '-tags', 'compose', '-count=1', '-v', '-run', '^TestBalancer$',
                                     './tests/compose'], cwd=ROOT, env=env, text=True, timeout=600)
            if result.returncode:
                raise RuntimeError('TestBalancer failed')
            run(compose + ['up', '-d', '--wait', '--wait-timeout', '180', 'gateway-2', 'redis'], timeout=300)
            memory('after the test, both replicas restored')

            # One source must not take HAProxy down or crowd out others,
            # and the connections of many sources must fit its memory.
            held = exhaust(1, 2000, served_during=True)
            if held[0]['held'] > 100:
                raise RuntimeError(f'one source held {held[0]["held"]} connections')
            # Ten sources fill maxconn: new clients wait while it lasts, and
            # the live public frontend scur must stay within maxconn.
            exhaust(10, 150, served_during=False)
            print('exhaustion: one source is capped and others served; ten sources fill maxconn '
                  'within memory, and HAProxy serves again once they leave', file=sys.stderr)
            request_exhaust(150, 8)
            print('request exhaustion: one source is capped, HAProxy keeps 16 MiB below its memory limit, '
                  'and another client is served during and after the flood', file=sys.stderr)
            print('balancer acceptance: OK', file=sys.stderr)
        except BaseException:
            print(run(compose + ['ps', '-a'], check=False), file=sys.stderr)
            print(run(compose + ['logs', '--tail', '40', 'haproxy', 'gateway', 'gateway-2'], check=False), file=sys.stderr)
            raise
        finally:
            # A second interrupt must not leave the project behind.
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            run(compose + ['down', '-v', '--remove-orphans'], check=False, timeout=300)
            run(['docker', 'image', 'rm', *[f'vault-chat/{image}:{tag}' for image in IMAGES]], check=False)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f'balancer acceptance failed: {error}')
