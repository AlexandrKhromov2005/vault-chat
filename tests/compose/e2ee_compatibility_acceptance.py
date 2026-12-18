#!/usr/bin/env python3
"""Disposable full-stack acceptance for #202 E2EE compatibility boundaries.

Starts Gateway, Chat, Media, Calls and their dependencies with synthetic keys,
loopback ports and a unique Compose project, runs the compose-tagged E2EE test,
and removes only this run's containers, volumes and locally built images.
"""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return str(listener.getsockname()[1])


def main():
    endpoint = subprocess.check_output(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True,
    ).strip()
    if not endpoint.startswith('unix://'):
        raise RuntimeError('E2EE compatibility acceptance requires a local Unix Docker endpoint')
    project = f'vault-e2ee-stack-{os.getpid()}-{time.time_ns()}'
    with tempfile.TemporaryDirectory(prefix='vault-e2ee-stack-') as directory:
        temporary = Path(directory)
        jwt = temporary / 'jwt'
        subprocess.run([str(ROOT / 'scripts/gen-jwt-keys.sh'), str(jwt)], check=True, capture_output=True)
        turn_secret = temporary / 'turn_secret'
        turn_secret.write_text(os.urandom(32).hex())
        turn_secret.chmod(0o600)
        gateway_port = port()
        auth_port = port()
        media_port = port()
        env = {
            key: value for key, value in os.environ.items()
            if not key.startswith(('VAULT_', 'AWS_', 'MINIO_', 'POSTGRES_'))
        }
        env.update(
            COMPOSE_PROJECT_NAME=project,
            TEST_JWT_DIR=str(jwt),
            TEST_TURN_SECRET=str(turn_secret),
            GATEWAY_HOST_PORT=gateway_port,
            POSTGRES_HOST_PORT=auth_port,
            CHAT_POSTGRES_HOST_PORT=port(),
            CALLS_POSTGRES_HOST_PORT=port(),
            MEDIA_POSTGRES_HOST_PORT=media_port,
            REDIS_HOST_PORT=port(),
            MINIO_HOST_PORT=port(),
            MINIO_CONSOLE_HOST_PORT=port(),
            VAULT_CHAT_COMPOSE_GATEWAY_URL=f'http://127.0.0.1:{gateway_port}',
            VAULT_CHAT_COMPOSE_AUTH_DATABASE_URL=f'postgres://auth:auth@127.0.0.1:{auth_port}/auth_db?sslmode=disable',
            VAULT_CHAT_COMPOSE_MEDIA_DATABASE_URL=f'postgres://media:media@127.0.0.1:{media_port}/media_db?sslmode=disable',
        )
        compose = [
            'docker', 'compose', '-p', project,
            '-f', str(ROOT / 'deployments/docker-compose.yml'),
            '-f', str(ROOT / 'tests/compose/e2ee_stack.yml'),
        ]

        def run(command, check=True, timeout=120):
            result = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, timeout=timeout)
            if check and result.returncode:
                raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command)}\n{result.stdout}\n{result.stderr}")
            return result

        try:
            run(compose + ['up', '-d', '--build', '--wait'], timeout=1200)
            run(['go', 'test', '-tags', 'compose', '-count=1', '-run',
                 'TestCompose_E2EECompatibility$', './tests/compose'], timeout=300)
            print('E2EE compatibility boundaries on Gateway/Chat/Media/Calls: OK')
        except BaseException:
            status = run(compose + ['ps'], check=False)
            logs = run(compose + ['logs', '--tail', '100', 'auth', 'chat', 'media', 'calls', 'gateway'], check=False)
            print(status.stdout, logs.stdout, logs.stderr, file=sys.stderr)
            raise
        finally:
            run(compose + ['down', '-v', '--rmi', 'local', '--remove-orphans'], check=False, timeout=180)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f'E2EE compatibility acceptance failed: {error}')
