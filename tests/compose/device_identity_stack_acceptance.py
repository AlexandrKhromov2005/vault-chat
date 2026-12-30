#!/usr/bin/env python3
"""Disposable full-stack browser acceptance for device enrollment (#199)."""
import importlib.util
import os
from pathlib import Path
import secrets as random_secrets
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('rpc_certs', ROOT / 'scripts/gen-rpc-certs.py')
certs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(certs)


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return str(listener.getsockname()[1])


def main():
    endpoint = subprocess.check_output(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True,
    ).strip()
    if not endpoint.startswith('unix://'):
        raise RuntimeError('device identity acceptance requires a local Unix Docker endpoint')
    project = f'vault-device-stack-{os.getpid()}-{time.time_ns()}'
    with tempfile.TemporaryDirectory(prefix='vault-device-stack-') as directory:
        temporary = Path(directory)
        jwt = temporary / 'jwt'
        subprocess.run([str(ROOT / 'scripts/gen-jwt-keys.sh'), str(jwt)], check=True, capture_output=True)
        turn_secret = temporary / 'turn_secret'
        turn_secret.write_text(os.urandom(32).hex())
        # The private parent protects this synthetic secret; uid 65532 reads the bind mount.
        turn_secret.chmod(0o644)
        secrets = temporary / 'secrets'
        certs.issue(secrets)
        rpc = secrets / 'rpc'
        for identity in ('auth', 'chat', 'media', 'gateway'):
            for name in ('ca.pem', 'tls.crt', 'tls.key'):
                if not (rpc / identity / name).is_file():
                    raise RuntimeError(f'missing synthetic RPC mount: {rpc / identity / name}')
        gateway_port = port()
        auth_port = port()
        db_passwords = {
            name: random_secrets.token_hex(24)
            for name in (
                'AUTH_DB_PASSWORD',
                'CHAT_DB_PASSWORD',
                'MEDIA_DB_PASSWORD',
                'CALLS_DB_PASSWORD',
                'AUTH_RUNTIME_DB_PASSWORD',
                'CHAT_RUNTIME_DB_PASSWORD',
                'MEDIA_RUNTIME_DB_PASSWORD',
                'CALLS_RUNTIME_DB_PASSWORD',
            )
        }
        env = {
            key: value for key, value in os.environ.items()
            if not key.startswith(('VAULT_', 'AWS_', 'MINIO_', 'POSTGRES_'))
        }
        env.update(
            COMPOSE_PROJECT_NAME=project,
            TEST_JWT_DIR=str(jwt),
            TEST_RPC_DIR=str(rpc),
            TEST_TURN_SECRET=str(turn_secret),
            GATEWAY_HOST_PORT=gateway_port,
            POSTGRES_HOST_PORT=auth_port,
            CHAT_POSTGRES_HOST_PORT=port(),
            CALLS_POSTGRES_HOST_PORT=port(),
            REDIS_HOST_PORT=port(),
            MINIO_HOST_PORT=port(),
            MINIO_CONSOLE_HOST_PORT=port(),
            VAULT_CHAT_WEB_GATEWAY_URL=f'http://127.0.0.1:{gateway_port}',
            VAULT_CHAT_WEB_INVITE_DATABASE_URL=(
                f'postgres://auth:{db_passwords["AUTH_DB_PASSWORD"]}@127.0.0.1:{auth_port}/auth_db?sslmode=disable'
            ),
            PYTHONDONTWRITEBYTECODE='1',
            **db_passwords,
        )
        compose = [
            'docker', 'compose', '-p', project,
            '-f', str(ROOT / 'deployments/docker-compose.yml'),
            '-f', str(ROOT / 'deployments/docker-compose.mtls.yml'),
            '-f', str(ROOT / 'tests/compose/device_identity_stack.yml'),
        ]

        def run(command, check=True, timeout=120):
            result = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, timeout=timeout)
            if check and result.returncode:
                raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command)}\n{result.stdout}\n{result.stderr}")
            return result

        try:
            run(compose + ['up', '-d', '--build', '--wait'], timeout=1200)
            run(['python3', 'web/test/device_identity_browser_acceptance.py'], timeout=180)
            print('real Gateway browser enrollment, trust distribution and revocation: OK')
        except BaseException:
            status = run(compose + ['ps'], check=False)
            logs = run(compose + ['logs', '--tail', '100', 'auth', 'gateway'], check=False)
            print(status.stdout, logs.stdout, logs.stderr, file=sys.stderr)
            raise
        finally:
            run(compose + ['down', '-v', '--rmi', 'local', '--remove-orphans'], check=False, timeout=180)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f'device identity stack acceptance failed: {error}')
