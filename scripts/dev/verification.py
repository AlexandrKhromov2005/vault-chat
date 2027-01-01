"""Commit-bound local CI evidence; not a sandbox or a trusted attestation service."""
import hashlib
import fcntl
from contextlib import contextmanager
import json
import os
import re
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from security import build_network, inventory, output  # noqa: E402

# deployments/docker-compose.ci.yml builds this image under a tag unique to each run.
CI_MINIO_IMAGE = 'vault-chat/ci-minio'
FULL = 'full'
FAST = 'fast'
PROFILES = {FULL: ('ci-checks', 'vault/local-ci', '10s-per-target'),
            FAST: ('ci-checks-fast', 'vault/local-ci-fast', 'seed-corpus-replay-only')}


def profile_config(profile):
    if profile not in PROFILES:
        raise ValueError('unknown verification profile')
    return PROFILES[profile]



def git(root, *args):
    return output(['git', '-C', str(root), *args])


def clean(root):
    if git(root, 'status', '--porcelain', '--untracked-files=all'):
        raise ValueError('dirty checkout: commit the changes before xmake ci; use xmake test while editing')


def receipt_path(root, sha, profile=FULL):
    profile_config(profile)
    if len(sha) != 40 or any(c not in '0123456789abcdef' for c in sha):
        raise ValueError('full commit SHA required')
    common = Path(git(root, 'rev-parse', '--path-format=absolute', '--git-common-dir'))
    return common / 'vault-verification' / (sha + ('.json' if profile == FULL else '.fast.json'))


def require_receipt(root, sha, tools, profile=FULL):
    _, _, fuzz = profile_config(profile)
    try:
        receipt = json.loads(receipt_path(root, sha, profile).read_text())
    except (OSError, ValueError) as error:
        raise ValueError(f'no successful {profile} verification for this commit; run xmake ci or ci-fast as appropriate') from error
    if receipt.get('profile') != profile or receipt.get('fuzz') != fuzz:
        raise ValueError('verification profile differs; run the exact profile')
    if receipt.get('commit') != sha or receipt.get('tree') != git(root, 'rev-parse', sha + '^{tree}'):
        raise ValueError('verification does not match this source tree')
    if receipt.get('tools') != tools:
        raise ValueError('verification tools changed; rerun xmake ci')
    if not 0 <= time.time() - receipt.get('completed_at', 0) < 24 * 3600:
        raise ValueError('verification expired (24 hours); rerun xmake ci')
    try:
        digest = hashlib.sha256(Path(receipt['log']).read_bytes()).hexdigest()
    except (KeyError, OSError) as error:
        raise ValueError('verification log missing; rerun xmake ci') from error
    if digest != receipt.get('log_sha256'):
        raise ValueError('verification log changed; rerun xmake ci')
    return receipt


def check_environment(tools=None):
    # Do not inherit API tokens, production configuration, test URLs, or Go overrides.
    allowed = {'PATH', 'HOME', 'USER', 'LANG', 'LC_ALL', 'TMPDIR', 'XDG_CACHE_HOME', 'XDG_RUNTIME_DIR', 'DOCKER_CONFIG', 'TERM'}
    env = {key: value for key, value in os.environ.items() if key in allowed}
    if env.get('DOCKER_CONFIG'):
        env['DOCKER_CONFIG'] = str(Path(env['DOCKER_CONFIG']).resolve())
    if tools is not None:
        endpoint = tools.get('docker_endpoint', '')
        if not endpoint.startswith('unix:///'):
            raise ValueError('validated local Docker endpoint required before creating fixtures')
        env['DOCKER_HOST'] = endpoint
    env.update({'GOENV': 'off', 'GOWORK': 'off', 'GOTOOLCHAIN': 'go1.27.5', 'VAULT_CI_BUILD_NETWORK': build_network()})
    if tools is not None and tools.get('govulndb', {}).get('url', '').startswith('file://'):
        env['GOVULNDB'] = tools['govulndb']['url']
    return env


@contextmanager
def termination_cleanup():
    previous = signal.getsignal(signal.SIGTERM)
    def terminate(_number, _frame):
        # A second termination request must not interrupt owned-resource cleanup.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise InterruptedError('verification terminated; cleaning up owned resources')
    signal.signal(signal.SIGTERM, terminate)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def run_process(args, *, timeout=900, check=False, **kwargs):
    # Stop descendants as well as the CLI before deleting their test fixtures.
    with subprocess.Popen(args, start_new_session=True, **kwargs) as process:
        try:
            code = process.wait(timeout=timeout)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=20)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                pass
            # The leader may exit while a descendant ignores SIGTERM.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
    if check and code:
        raise subprocess.CalledProcessError(code, args)
    return subprocess.CompletedProcess(args, code)


# Fixed aggregate telemetry for the owned disposable CI Postgres only. Main
# currently creates four databases; feature CI may also create the fifth.
CI_PG_DATABASES = frozenset({'auth_test', 'chat_test', 'media_test', 'calls_test'})
CI_PG_OPTIONAL_DATABASE = 'mcp_migration_test'
CI_PG_OBSERVATION_SQL = """
SELECT json_build_object(
 'postmaster_start_epoch', extract(epoch FROM pg_postmaster_start_time())::bigint,
 'in_recovery', pg_is_in_recovery(),
 'databases', coalesce(json_agg(json_build_object(
    'database', datname, 'size_bytes', pg_database_size(datname),
    'connections', numbackends, 'commits', xact_commit, 'rollbacks', xact_rollback)
    ORDER BY datname), '[]'::json))
FROM pg_stat_database
WHERE datname IN ('auth_test', 'chat_test', 'media_test', 'calls_test', 'mcp_migration_test')
"""


def postgres_observation(compose, snapshot, environment, log, phase):
    record = {'phase': phase, 'observed_at': int(time.time()), 'available': False}
    try:
        # Only the existing owned Compose project and its normal local psql
        # connection. Never pass a DSN or print captured output/exception text.
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            result = run_process(compose + ['exec', '-T', 'postgres', 'psql', '-X', '-w', '-U', 'auth',
                                            '-d', 'postgres', '-At', '-v', 'ON_ERROR_STOP=1',
                                            '-v', 'VERBOSITY=verbose', '-c', CI_PG_OBSERVATION_SQL],
                                 cwd=snapshot, env=environment, stdout=stdout, stderr=stderr, timeout=10)
            if result.returncode:
                stderr.seek(0)
                state = re.search(rb'(?:ERROR|FATAL|PANIC):\s+([0-9A-Z]{5}):', stderr.read(4096))
                if state:
                    record['sqlstate'] = state.group(1).decode('ascii')
            else:
                stdout.seek(0)
                raw = stdout.read(8193)
                if len(raw) > 8192:
                    raise ValueError('oversized observation')
                summary = json.loads(raw)
                if (not isinstance(summary, dict) or set(summary) != {'postmaster_start_epoch', 'in_recovery', 'databases'}
                        or type(summary['postmaster_start_epoch']) is not int or summary['postmaster_start_epoch'] <= 0
                        or type(summary['in_recovery']) is not bool or not isinstance(summary['databases'], list)
                        or not 4 <= len(summary['databases']) <= 5):
                    raise ValueError('invalid observation')
                seen = set()
                for row in summary['databases']:
                    if (not isinstance(row, dict) or set(row) != {'database', 'size_bytes', 'connections', 'commits', 'rollbacks'}
                            or not isinstance(row['database'], str)
                            or row['database'] not in CI_PG_DATABASES | {CI_PG_OPTIONAL_DATABASE}
                            or row['database'] in seen
                            or any(type(row[key]) is not int or row[key] < 0 for key in ('size_bytes', 'connections', 'commits', 'rollbacks'))):
                        raise ValueError('invalid database observation')
                    seen.add(row['database'])
                if not CI_PG_DATABASES <= seen:
                    raise ValueError('missing owned database')
                record.update(summary, available=True)
    except InterruptedError:
        # Preserve the verifier's existing termination/cleanup path.
        raise
    except (OSError, subprocess.SubprocessError, ValueError):
        # Telemetry is optional; the test result and cleanup remain authoritative.
        pass
    try:
        print('CI_POSTGRES_OBSERVATION ' + json.dumps(record, sort_keys=True), file=log)
    except InterruptedError:
        raise
    except (OSError, ValueError):
        # An optional observation must not mask a failed check or exception.
        pass


def execute_checks(snapshot, environment, log, profile=FULL):
    task, _, _ = profile_config(profile)
    project = 'vault-ci-' + secrets.token_hex(8)
    postgres_password = secrets.token_hex(24)
    image = CI_MINIO_IMAGE + ':' + project
    compose = ['docker', 'compose', '--project-name', project, '--env-file', '/dev/null', '-f', str(snapshot / 'deployments/docker-compose.ci.yml')]
    # Keep the generated credential and test endpoints out of unrelated commands.
    base_environment = {key: value for key, value in environment.items()
                        if key not in {'CI_IMAGE_TAG', 'CI_POSTGRES_PASSWORD'}
                        and not key.startswith('VAULT_CHAT_TEST_')}
    compose_environment = dict(base_environment, CI_IMAGE_TAG=project,
                               CI_POSTGRES_PASSWORD=postgres_password)
    checks_environment = dict(base_environment, CI_IMAGE_TAG=project)

    def run(args, capture=False, *, env=base_environment):
        if capture:
            return subprocess.check_output(args, cwd=snapshot, env=env, text=True, timeout=30).strip()
        return run_process(args, cwd=snapshot, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)

    def compose_run(args, capture=False):
        return run(compose + args, capture, env=compose_environment)

    # Refuse an existing namespace before acquiring cleanup ownership.
    for kind in ('container', 'volume', 'network'):
        if run(['docker', kind, 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + project], True):
            raise ValueError('CI Docker namespace already exists')
    if run(['docker', 'image', 'ls', '-q', image], True):
        raise ValueError('CI Docker namespace already exists')
    try:
        compose_run(['build', '--builder', 'default', 'minio'])
        compose_run(['up', '-d', '--wait', '--wait-timeout', '180', 'postgres', 'minio'])
        compose_run(['run', '--rm', '--no-deps', 's3-init'])
        compose_run(['images', '--format', 'json'])
        port = compose_run(['port', 'postgres', '5432'], True).rsplit(':', 1)[1]
        for variable, database in [('DATABASE', 'auth_test'), ('CHAT_DATABASE', 'chat_test'),
                                   ('MEDIA_DATABASE', 'media_test'), ('CALLS_DATABASE', 'calls_test')]:
            compose_run(['exec', '-T', 'postgres', 'createdb', '-U', 'auth', database])
            checks_environment['VAULT_CHAT_TEST_' + variable + '_URL'] = (
                f'postgres://auth:{postgres_password}@127.0.0.1:{port}/{database}?sslmode=disable')
        checks_environment['VAULT_CHAT_TEST_MEDIA_S3_ENDPOINT'] = compose_run(['port', 'minio', '9000'], True)
        checks_environment['VAULT_CHAT_TEST_SCOPED_S3'] = '1'
        if profile == FULL:
            postgres_observation(compose, snapshot, compose_environment, log, 'before_checks')
        try:
            result = run_process(['xmake', task], cwd=snapshot, env=checks_environment,
                                 stdout=log, stderr=subprocess.STDOUT, timeout=3600).returncode
        except InterruptedError:
            raise
        except (OSError, subprocess.SubprocessError):
            if profile == FULL:
                postgres_observation(compose, snapshot, compose_environment, log, 'after_failure')
            raise
        if profile == FULL and result != 0:
            postgres_observation(compose, snapshot, compose_environment, log, 'after_failure')
        return result
    finally:
        try:
            compose_run(['down', '--volumes', '--remove-orphans', '--timeout', '20'])
        finally:
            # down keeps images, and --rmi all would also remove shared base images.
            # A failed removal leaves one tag behind; it must not change the result.
            try:
                run_process(['docker', 'image', 'rm', image], cwd=snapshot, env=base_environment,
                            stdout=log, stderr=subprocess.STDOUT, timeout=60)
            except (subprocess.SubprocessError, OSError) as error:
                print(f'could not remove {image}: {error}', file=log)


def verify(root, profile=FULL):
    profile_config(profile)
    folder = receipt_path(root, git(root, 'rev-parse', 'HEAD'), profile).parent
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (folder / 'run.lock').open('w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError('verification already running in this repository') from error
        with termination_cleanup():
            return verify_locked(root, profile)


def verify_locked(root, profile=FULL):
    _, _, fuzz = profile_config(profile)
    clean(root)
    sha = git(root, 'rev-parse', 'HEAD')
    destination = receipt_path(root, sha, profile)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # The profiles overlap in every non-fuzz check. An interrupted or failed
    # rerun must not leave the other previously green overlapping receipt
    # usable either. Keep its private log; only invalidate success receipts.
    for previous in PROFILES:
        receipt_path(root, sha, previous).unlink(missing_ok=True)
    tools = inventory(root)
    run_dir = Path(tempfile.mkdtemp(prefix='vault-ci-'))  # 0700; never copy ignored local files.
    snapshot = run_dir / 'source'
    log_path = run_dir / 'ci.log'
    label = sha if profile == FULL else f'{sha} ({profile})'
    print(f'Checking {label}; private log: {log_path}', flush=True)
    # Only tracked source is materialized in a private 0700 run directory.
    # Bind-mounted tracked executables must be readable by the CI container's
    # non-root UID, even when the caller uses a restrictive umask. Limit the
    # standard checkout mode to this Git subprocess, not the verifier or logs.
    subprocess.run(['git', '-C', str(root), 'worktree', 'add', '--quiet', '--detach',
                    str(snapshot), sha], check=True, umask=0o022)
    try:
        with log_path.open('w') as log:
            environment = check_environment(tools)
            code = (execute_checks(snapshot, environment, log) if profile == FULL else
                    execute_checks(snapshot, environment, log, profile))
            if code != 0:
                raise ValueError(f'checks failed; inspect {log_path}')
        clean(snapshot)
        if git(snapshot, 'rev-parse', 'HEAD') != sha:
            raise ValueError('snapshot HEAD changed during verification')
        clean(root)
        if git(root, 'rev-parse', 'HEAD') != sha:
            raise ValueError('source HEAD changed during verification')
        if inventory(root) != tools:
            raise ValueError('verification tools changed during checks')
        receipt = {'commit': sha, 'tree': git(root, 'rev-parse', sha + '^{tree}'), 'tools': tools,
                   'profile': profile, 'fuzz': fuzz,
                   'completed_at': time.time(), 'log': str(log_path),
                   'excluded': ['live gateway/browser and compose-tag scenarios', 'full remote backup/restore drill', 'production configuration'],
                   'log_sha256': hashlib.sha256(log_path.read_bytes()).hexdigest()}
        if profile == FAST:
            receipt['excluded'].append('mutation fuzzing (Go seed corpus replay remains in test-integration)')
        temporary = destination.with_suffix('.tmp')
        with open(temporary, 'w', opener=lambda name, flags: os.open(name, flags, 0o600)) as file:
            json.dump(receipt, file, indent=2)
        temporary.replace(destination)
        print(f'Verified {label}; evidence expires in 24 hours.', flush=True)
        return receipt
    finally:
        # Preserve modified snapshots for inspection; never force-remove them.
        subprocess.run(['git', '-C', str(root), 'worktree', 'remove', str(snapshot)], check=False, stdout=subprocess.DEVNULL)


def merge_policy(pr, sha):
    if pr.get('state') != 'OPEN' or pr.get('isDraft') or pr.get('headRefOid') != sha or pr.get('reviewDecision') != 'APPROVED':
        raise ValueError('merge requires the verified PR head and independent approval of the latest push')


def verify_push(root, lines, tools):
    for line in lines:
        _, pushed, _, _ = line.split()
        if pushed != '0' * 40:
            require_receipt(root, git(root, 'rev-parse', pushed + '^{commit}'), tools)


def main():
    root = Path(output(['git', 'rev-parse', '--show-toplevel']))
    os.environ['PATH'] = str(root / '.tools/bin') + os.pathsep + os.environ.get('PATH', '')
    command = sys.argv[1] if len(sys.argv) > 1 else 'check'
    if command in ('run', 'run-fast') and len(sys.argv) == 2:
        verify(root, FAST if command == 'run-fast' else FULL)
        return
    clean(root)
    sha = git(root, 'rev-parse', 'HEAD')
    tools = inventory(root)
    if command == 'pre-push':
        verify_push(root, sys.stdin, tools)
        return
    if command not in ('check', 'check-fast', 'publish', 'publish-fast', 'merge'):
        raise ValueError('usage: verification.py run|run-fast|check|check-fast|pre-push|publish|publish-fast|merge <PR>')
    if command != 'merge' and len(sys.argv) > 2:
        raise ValueError('unexpected verification arguments')
    profile = FAST if command in ('check-fast', 'publish-fast') else FULL
    require_receipt(root, sha, tools, profile)
    if command in ('check', 'check-fast'):
        print(f'Current verification: {sha}' + ('' if profile == FULL else f' ({profile})'))
        return
    repo = output(['gh', 'repo', 'view', '--json', 'nameWithOwner', '--jq', '.nameWithOwner'], root)
    if command in ('publish', 'publish-fast'):
        _, context, _ = profile_config(profile)
        description = 'Commit-bound local CI; independent review required' if profile == FULL else 'PR checks, seed corpus replay; no mutation fuzz'
        subprocess.run(['gh', 'api', '--method', 'POST', f'repos/{repo}/statuses/{sha}', '-f', 'state=success',
                        '-f', 'context=' + context, '-f', 'description=' + description], cwd=root, check=True, stdout=subprocess.DEVNULL)
    elif command == 'merge' and len(sys.argv) == 3 and sys.argv[2].isdigit():
        number = sys.argv[2]
        pr = json.loads(output(['gh', 'pr', 'view', number, '--json', 'state,isDraft,reviewDecision,headRefOid'], root))
        merge_policy(pr, sha)
        # Normal server-enforced merge; no admin or ruleset bypass fallback.
        subprocess.run(['gh', 'api', '--method', 'PUT', f'repos/{repo}/pulls/{number}/merge', '-f', 'sha=' + sha, '-f', 'merge_method=squash'], cwd=root, check=True)
    else:
        raise ValueError('usage: verification.py run|run-fast|check|check-fast|pre-push|publish|publish-fast|merge <PR>')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, subprocess.SubprocessError, OSError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
