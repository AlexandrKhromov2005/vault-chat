#!/usr/bin/env python3
"""Acceptance of the Kubernetes demo stand (docs/kubernetes.md).

Creates a cluster of its own with scripts/k8s_demo.py and synthetic secrets,
runs the checks and deletes the cluster. With --running it checks the stand
that `scripts/k8s_demo.py up` started instead and leaves it running; the test
users stay in it. Exits with 0 when every check passed.
"""
import argparse
import base64
import collections
import concurrent.futures
import contextlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('k8s_demo', ROOT / 'scripts/k8s_demo.py')
k8s_demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(k8s_demo)

REPLICAS = 3
CHECKS = ('balancing', 'conversation', 'isolation', 'admission', 'metrics', 'segmentation',
          'recovery', 'update')
# Has a shell and nc; already on the node for the databases.
PROBE_IMAGE = re.search(r'image: (postgres:\S+)', (k8s_demo.MANIFESTS / 'data/auth-postgres.yaml').read_text()).group(1)
# Who may open which port, as in the networks of docker-compose.vps.yml. The
# Gateway is the entry point and accepts everyone, so every row has an allowed
# target: a probe that cannot connect to anything does not pass for a policy.
REACHABLE = {
    'gateway': {'auth:50051', 'chat:50052', 'media:50053', 'redis:6379', 'profile-cache:6379', 'gateway:8080'},
    'auth': {'auth-postgres:5432', 'redis:6379', 'gateway:8080'},
    'chat': {'chat-postgres:5432', 'auth:50051', 'media:50053', 'redis:6379', 'gateway:8080'},
    'media': {'media-postgres:5432', 'minio:9000', 'auth:50051', 'chat:50052', 'gateway:8080'},
    'stranger': {'gateway:8080'},
}
TARGETS = sorted(set().union(*REACHABLE.values()))
INTERNET = '1.1.1.1:443'


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


def request(port, method, path, token=None, body=None, headers=None, timeout=10):
    """One request on a connection of its own, so that each is balanced."""
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        headers = dict(headers or {})
        if token:
            headers['Authorization'] = f'Bearer {token}'
        if isinstance(body, dict):
            body, headers['Content-Type'] = json.dumps(body), 'application/json'
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def call(port, method, path, *args, status=200, **options):
    code, data = request(port, method, path, *args, **options)
    expect(code == status, f'{method} {path}: {code} instead of {status}: {data[:200]!r}')
    return json.loads(data) if data[:1] in (b'{', b'[') else data


@contextlib.contextmanager
def uninterrupted():
    """Holds off Ctrl-C and SIGTERM while a stand is put back in order. The
    commands started meanwhile ignore them too."""
    previous = {number: signal.signal(number, signal.SIG_IGN) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


class WebSocket:
    """The client half of RFC 6455 that the check needs: short text frames."""

    def __init__(self, port):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=15)
        self.sock.sendall((f'GET /api/v1/ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n'
                           'Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: '
                           f'{base64.b64encode(secrets.token_bytes(16)).decode()}\r\n\r\n').encode())
        self.stream = self.sock.makefile('rb')
        status = self.stream.readline()
        expect(b' 101 ' in status, f'WebSocket upgrade: {status!r}')
        while self.stream.readline() not in (b'\r\n', b''):
            pass

    def send(self, value):
        data, mask = json.dumps(value).encode(), secrets.token_bytes(4)
        size = bytes([0x80 | len(data)]) if len(data) < 126 else bytes([0x80 | 126]) + struct.pack('!H', len(data))
        self.sock.sendall(b'\x81' + size + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def receive(self, kind):
        while True:
            head = self.stream.read(2)
            expect(len(head) == 2 and head[0] & 0x0f != 8, f'WebSocket closed while waiting for {kind}')
            size = head[1] & 0x7f
            if size >= 126:
                size = struct.unpack('!H' if size == 126 else '!Q', self.stream.read(2 if size == 126 else 8))[0]
            data = self.stream.read(size)
            if head[0] & 0x0f == 1 and json.loads(data).get('type') == kind:
                return json.loads(data)

    def close(self):
        self.stream.close()
        self.sock.close()


class Checks:
    def __init__(self, demo):
        self.demo, self.port = demo, demo.port

    def kubectl(self, *command, **options):
        return self.demo.kubectl(*command, capture=True, **options)

    def gateways(self):
        """Names of the Gateway Pods that are ready and not being deleted."""
        pods = json.loads(self.kubectl('get', 'pods', '-l', 'app=gateway', '-o', 'json'))['items']
        return {pod['metadata']['name'] for pod in pods
                if 'deletionTimestamp' not in pod['metadata']
                and any(c['type'] == 'Ready' and c['status'] == 'True' for c in pod['status'].get('conditions', []))}

    def await_replicas(self, without=(), timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            pods = self.gateways()
            if len(pods) == REPLICAS and not pods & set(without):
                return pods
            expect(time.monotonic() < deadline, f'{REPLICAS} ready Gateway replicas expected, got {sorted(pods)}')
            time.sleep(0.5)

    @contextlib.contextmanager
    def forward(self, pod):
        """A local port of one replica, bypassing the Service."""
        process = subprocess.Popen(
            ['kubectl', '--kubeconfig', str(self.demo.kubeconfig), '--context', f'kind-{self.demo.name}',
             'port-forward', f'pod/{pod}', ':8080'], env=self.demo.env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            match = re.search(r'127\.0\.0\.1:(\d+)', process.stdout.readline())
            expect(match, f'no port-forward to {pod}')
            yield int(match.group(1))
        finally:
            process.terminate()
            process.wait()

    def balancing(self):
        """New connections to the Service reach every replica."""
        pods = self.await_replicas()
        marker = f'k8s-{uuid.uuid4()}'
        for i in range(90):
            call(self.port, 'GET', '/health', headers={'X-Request-ID': f'{marker}-{i}'})
        time.sleep(1)
        served = collections.Counter({pod: self.kubectl('logs', pod, '--tail=2000').count(marker) for pod in pods})
        expect(sum(served.values()) == 90, f'90 requests expected in the logs: {dict(served)}')
        expect(all(served.values()), f'a replica served nothing: {dict(served)}')
        return f"requests per replica: {', '.join(map(str, sorted(served.values())))}"

    def register(self, role):
        """Registers a synthetic user; returns the ID and the email."""
        name = f'{role}_{secrets.token_hex(4)}'
        email = f'{name}@example.com'
        invitation = json.loads(self.kubectl('exec', 'deploy/auth', '--', '/usr/local/bin/invite', email))
        user = call(self.port, 'POST', '/api/v1/auth/register', status=201, body={
            'email': email, 'username': name, 'password': 'Password123',
            'invitation_token': invitation['invitation_token']})
        return user['user_id'], email

    def sign_in(self, email):
        return call(self.port, 'POST', '/api/v1/auth/login',
                    body={'email': email, 'password': 'Password123'})['access_token']

    def user(self, role):
        """A new user who has signed in; returns the ID and an access token."""
        user_id, email = self.register(role)
        return user_id, self.sign_in(email)

    def conversation(self):
        """A dialog with an attachment; its event crosses two replicas."""
        (_, alice), (bob_id, bob), (_, eve) = map(self.user, ('alice', 'bob', 'eve'))
        room = call(self.port, 'POST', '/api/v1/rooms/direct', alice, {'peer_user_id': bob_id})['room_id']
        boundary = secrets.token_hex(16)
        content = b'stored in MinIO through Media'
        upload = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="note.txt"\r\n'
                  f'Content-Type: text/plain\r\n\r\n').encode() + content + f'\r\n--{boundary}--\r\n'.encode()
        file = call(self.port, 'POST', f'/api/v1/rooms/{room}/files', alice, upload, status=201,
                    headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})['file_id']
        first, second = sorted(self.await_replicas())[:2]
        with self.forward(first) as listening, self.forward(second) as sending:
            events = WebSocket(listening)
            try:
                events.send({'type': 'auth', 'token': bob})
                events.receive('ready')
                sent = call(sending, 'POST', f'/api/v1/rooms/{room}/messages', alice, {
                    'client_message_id': str(uuid.uuid4()), 'text': 'through another replica',
                    'attachment_ids': [file]})
                received = events.receive('message.created')['message']
            finally:
                events.close()
        expect(received['message_id'] == sent['message_id'], f'unexpected event {received}')
        got = call(self.port, 'GET', f'/api/v1/files/{file}/content', bob)
        expect(got == content, f'attachment content: {got!r}')
        for path in (f'/api/v1/rooms/{room}/messages', f'/api/v1/files/{file}/content'):
            call(self.port, 'GET', path, eve, status=404)
        return 'message sent through one replica arrived on another; a third user gets 404'

    def isolation(self):
        """A Pod reaches the peers of its role and nothing else."""
        run = secrets.token_hex(4)
        # The label gives the probe its role. Never ready, it gets no traffic
        # from the Service of that role.
        # The pause: kindnet lets a new Pod out to the internet for its first
        # fraction of a second, until the node knows its address
        # (docs/kubernetes.md). The databases are closed to it from the start.
        script = ('sleep 2; for t in "$@"; do (nc -z -w 5 "${t%:*}" "${t#*:}" 2>/dev/null && echo "open $t") & done; '
                  'wait; echo done')
        pods = [{'apiVersion': 'v1', 'kind': 'Pod',
                 'metadata': {'name': f'probe-{role}-{run}', 'labels': {'app': role, 'probe': run}},
                 'spec': {'restartPolicy': 'Never', 'automountServiceAccountToken': False,
                          'enableServiceLinks': False, 'terminationGracePeriodSeconds': 0,
                          'securityContext': {'runAsNonRoot': True, 'runAsUser': 70,
                                              'seccompProfile': {'type': 'RuntimeDefault'}},
                          'containers': [{
                              'name': 'probe', 'image': PROBE_IMAGE,
                              'command': ['sh', '-c', script, 'probe', *TARGETS, INTERNET],
                              'readinessProbe': {'exec': {'command': ['false']}},
                              'resources': {'limits': {'memory': '32Mi'}},
                              'securityContext': {'allowPrivilegeEscalation': False,
                                                  'readOnlyRootFilesystem': True,
                                                  'capabilities': {'drop': ['ALL']}}}]}}
                for role in REACHABLE]
        try:
            self.kubectl('create', '-f', '-', stdin=json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': pods}))
            self.kubectl('wait', '--for=jsonpath={.status.phase}=Succeeded', 'pod', '-l', f'probe={run}',
                         '--timeout=90s')
            for role, allowed in REACHABLE.items():
                lines = self.kubectl('logs', f'probe-{role}-{run}').split('\n')
                expect('done' in lines, f'probe of {role} did not finish')
                opened = {line[5:] for line in lines if line.startswith('open ')}
                expect(opened == allowed, f'{role} reaches {sorted(opened)}, expected {sorted(allowed)}')
        finally:
            self.kubectl('delete', 'pod', '-l', f'probe={run}', '--ignore-not-found', '--wait=false')
        return f'{len(REACHABLE)} roles, {len(TARGETS) + 1} targets each, no route to the internet'

    def segmentation(self):
        """Without its rule Chat loses its database and nothing else fails."""
        (_, alice), (bob_id, bob_email) = self.user('alice'), self.register('bob')
        room = call(self.port, 'POST', '/api/v1/rooms/direct', alice, {'peer_user_id': bob_id})['room_id']

        def send():
            # Longer than the 10 s after which Gateway gives up on Chat.
            return request(self.port, 'POST', f'/api/v1/rooms/{room}/messages', alice, {
                'client_message_id': str(uuid.uuid4()), 'text': 'segmentation'}, timeout=20)[0]

        def chat():
            pods = json.loads(self.kubectl('get', 'pods', '-l', 'app=chat', '-o', 'json'))['items']
            return {(pod['metadata']['uid'], sum(s['restartCount'] for s in pod['status']['containerStatuses']))
                    for pod in pods}

        def ours():
            # The cluster may be replaced while the check runs: before every
            # change, putting the rule back included.
            self.demo.ownership(self.demo.endpoint)

        def allow(ingress):
            ours()
            self.kubectl('patch', 'networkpolicy', 'chat-postgres', '--type=merge',
                         '-p', json.dumps({'spec': {'ingress': ingress}}))
        expect(send() == 200, 'a message before the drill was refused')
        before = chat()
        rule = json.loads(self.kubectl('get', 'networkpolicy', 'chat-postgres', '-o', 'json'))['spec']['ingress']
        expect(rule, 'chat-postgres is closed already: kubectl apply -k deployments/k8s/base')
        try:
            allow([])
            # A policy decides about new connections. The pool of Chat may keep
            # one that is open, so it is closed from the side of the database;
            # again if Chat was faster than the policy. The next message fails
            # on the closed connection whatever the policy says: the one after
            # it, which needs a new connection, shows the state of the route.
            deadline = time.monotonic() + 12
            while True:
                ours()
                self.kubectl('exec', 'chat-postgres-0', '--', 'psql', '-U', 'chat', '-d', 'chat_db', '-Atc',
                             "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'chat_app'")
                send()
                code = send()
                if code != 200:
                    break
                expect(time.monotonic() < deadline, 'messages are accepted although the route is closed')
                time.sleep(2)  # stays below the message rate limit
            expect(code in (503, 504), f'a message without the database: {code}')
            # A new sign-in, not a token from before the drill.
            bob = self.sign_in(bob_email)
            expect(call(self.port, 'GET', '/api/v1/auth/me', bob)['user_id'] == bob_id, 'signed in as someone else')
        finally:
            with uninterrupted():
                allow(rule)
        started = time.monotonic()
        while (restored := send()) != 200:
            expect(time.monotonic() - started < 30, f'a message after the drill: {restored}')
            time.sleep(0.5)
        elapsed = time.monotonic() - started
        expect(chat() == before, 'Chat was restarted during the drill')
        return f'route closed: messages {code}, sign-in works; route open: messages after {elapsed:.1f} s, no restart'

    def admission(self):
        """The namespace refuses a Pod that asks for root."""
        pod = {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': f'root-{secrets.token_hex(4)}'},
               'spec': {'containers': [{'name': 'root', 'image': PROBE_IMAGE,
                                        'securityContext': {'privileged': True}}]}}
        try:
            self.kubectl('create', '--dry-run=server', '-f', '-', stdin=json.dumps(pod))
        except RuntimeError as error:
            expect('violates PodSecurity' in str(error), f'refused for another reason: {error}')
            return 'a privileged Pod is refused'
        raise AssertionError('a privileged Pod was admitted')

    def metrics(self):
        """metrics-server reports every Gateway replica."""
        pods, deadline = self.await_replicas(), time.monotonic() + 90
        while True:
            with contextlib.suppress(RuntimeError):
                rows = [line.split() for line in self.kubectl('top', 'pods', '-l', 'app=gateway',
                                                              '--no-headers').splitlines()]
                if pods <= {row[0] for row in rows}:
                    return 'CPU and memory: ' + ', '.join(f'{cpu} {memory}' for _, cpu, memory in rows)
            expect(time.monotonic() < deadline, 'no metrics for some Gateway replicas')
            time.sleep(2)

    @contextlib.contextmanager
    def traffic(self):
        """Requests on new connections all the while; yields what went wrong."""
        stop, failures, count = threading.Event(), [], [0]

        def loop():
            while not stop.wait(0.02):
                try:
                    code, _ = request(self.port, 'GET', '/health')
                    if code != 200:
                        failures.append(str(code))
                except (OSError, http.client.HTTPException) as error:
                    failures.append(repr(error))
                count[0] += 1
        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        try:
            yield failures, count
        finally:
            stop.set()
            thread.join()

    def recovery(self):
        """A deleted replica is replaced; clients do not notice."""
        victim = sorted(self.await_replicas())[0]
        started = time.monotonic()
        with self.traffic() as (failures, count):
            self.kubectl('delete', 'pod', victim, '--wait=false')
            self.await_replicas(without=[victim])
            elapsed = time.monotonic() - started
            # Until the deleted replica is gone.
            self.kubectl('wait', '--for=delete', f'pod/{victim}', '--timeout=60s')
        expect(not failures, f'{len(failures)} of {count[0]} requests failed: {failures[:3]}')
        return f'{REPLICAS} ready replicas again after {elapsed:.1f} s, {count[0]} requests without a failure'

    def update(self):
        """A rolling update replaces every replica; clients do not notice."""
        old = self.await_replicas()
        with self.traffic() as (failures, count):
            self.kubectl('rollout', 'restart', 'deployment/gateway')
            self.kubectl('rollout', 'status', 'deployment/gateway', '--timeout=120s')
            self.await_replicas(without=old)
            for pod in old:
                self.kubectl('wait', '--for=delete', f'pod/{pod}', '--timeout=60s')
        expect(not failures, f'{len(failures)} of {count[0]} requests failed: {failures[:3]}')
        return f'all replicas replaced, {count[0]} requests without a failure'

    def run(self, only=()):
        """The checks of the first group leave the stand as it is and run
        together; those of the second close a route or replace replicas, one
        at a time."""
        failed = []

        def chosen(checks):
            return [check for check in checks if not only or check.__name__ in only]

        def attempt(check):
            started = time.monotonic()
            try:
                result, ok = check(), True
            except (AssertionError, RuntimeError, OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
                result, ok = f'{type(error).__name__}: {error}', False
                failed.append(check.__name__)
            print(f"{'ok  ' if ok else 'FAIL'} {check.__name__:<13} {time.monotonic() - started:5.1f} s  {result}",
                  flush=True)
        with concurrent.futures.ThreadPoolExecutor() as pool:
            list(pool.map(attempt, chosen(
                [self.balancing, self.conversation, self.isolation, self.admission, self.metrics])))
        for check in chosen([self.segmentation, self.recovery, self.update]):
            attempt(check)
        print(f"{'FAILED: ' + ', '.join(failed) if failed else 'PASSED'}")
        return not failed


def free_port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--running', action='store_true', help='check the stand of scripts/k8s_demo.py and keep it')
    parser.add_argument('--port', type=int, default=8088, help='with --running: the port the stand was started with')
    parser.add_argument('--only', choices=CHECKS, action='append', default=[], help='run only this check; repeatable')
    args = parser.parse_args()
    # Unlike the default action this runs the `finally` blocks.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    if args.running:
        demo = k8s_demo.Demo(port=args.port)
        demo.ownership(demo.preflight())
        return Checks(demo).run(args.only)
    with tempfile.TemporaryDirectory(prefix='vault-chat-k8s-acceptance-') as directory:
        demo = k8s_demo.Demo(f'vault-chat-acceptance-{os.getpid()}', free_port(), directory)
        try:
            demo.up()
            return Checks(demo).run(args.only)
        finally:
            # A second interrupt must not leave the cluster behind.
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            demo.down()


if __name__ == '__main__':
    try:
        sys.exit(0 if main() else 1)
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f'k8s acceptance failed: {error}')
