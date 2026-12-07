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
import importlib.util
import json
import os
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

# A client that bypasses HAProxy: it sends a valid PROXY v2 header claiming
# 192.0.2.99, then TLS and a request. A replica must close the connection
# before TLS completes. Exit 0: refused; 1: served; 2: unreachable.
BYPASS = r'''
import socket, ssl, struct, sys
header = (b'\r\n\r\n\x00\r\nQUIT\n' + bytes([0x21, 0x11]) + struct.pack('!H', 12)
          + bytes([192, 0, 2, 99, 10, 0, 0, 2]) + struct.pack('!HH', 12345, 443))
try:
    raw = socket.create_connection((sys.argv[1], 8080), timeout=5)
except OSError as error:
    print('unreachable:', error); sys.exit(2)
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


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return str(listener.getsockname()[1])


def main():
    endpoint = subprocess.check_output(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True).strip()
    if not endpoint.startswith('unix://'):
        raise RuntimeError('balancer acceptance requires a local Unix Docker endpoint')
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

        def bypass(network):
            """Runs BYPASS from a throwaway container on one of the stack's networks."""
            result = subprocess.run(
                ['docker', 'run', '--rm', '--network', f'{project}_{network}', '--read-only', '--cap-drop', 'ALL',
                 '--security-opt', 'no-new-privileges', '--memory', '64m', '--pids-limit', '32',
                 '-e', 'PYTHONDONTWRITEBYTECODE=1', PROBE_IMAGE, 'python', '-c', BYPASS, 'gateway'],
                text=True, capture_output=True, timeout=120)
            return result.returncode, (result.stdout + result.stderr).strip()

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
            code, output = bypass('edge')
            if code != 2:
                raise RuntimeError(f'a client on the public network reached Gateway: {output}')
            for network in ('balancer', 'rpc'):
                code, output = bypass(network)
                if code != 0:
                    raise RuntimeError(f'a peer on {network} was served with a forged PROXY header: {output}')
            print('bypass: unreachable from edge, refused from balancer and rpc', file=sys.stderr)

            memory('idle, both replicas')
            result = subprocess.run(['go', 'test', '-tags', 'compose', '-count=1', '-v', '-run', '^TestBalancer$',
                                     './tests/compose'], cwd=ROOT, env=env, text=True, timeout=600)
            if result.returncode:
                raise RuntimeError('TestBalancer failed')
            memory('after the test, gateway-2 stopped')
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
