#!/usr/bin/env python3
"""Disposable acceptance of a Gateway replica under HTTP/2 request floods.

Builds the images of the checkout and starts deployments/docker-compose.vps.yml
with tests/compose/balancer_stack.yml, tests/compose/flood_stack.yml and
synthetic secrets in a private temporary directory: HAProxy and both Gateway
replicas with their 256 MiB and, as on the VPS, two cores each, so one WAF
inspection slot. Throwaway containers on the public network, each its own
client address, attack one replica through HAProxy over HTTP/2 (SCENARIOS).
In every scenario Gateway must not be OOM-killed or restarted, must keep
64 MiB of its limit free, and must serve a usual client afterwards.

    flood_acceptance.py [scenario ...]    # all of SCENARIOS by default

Removes the project, its containers, volumes and images afterwards. See
docs/ddos.md and docs/gateway/waf.md.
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
# The frontend of tests/compose/balancer_pinned.cfg that sends every client
# to the replica `gateway`.
PINNED = 8444
LIMIT = 256 * 2**20
# What Gateway must keep free of LIMIT in every scenario.
HEADROOM = 64 * 2**20
# HAProxy admits 100 connections of one address and 250 in all
# (deployments/haproxy/haproxy.cfg). The WAF admits 32 requests of one
# address at once, two of them in the common queue of its inspection slot,
# and 512 waiting in all (docs/gateway/waf.md).
SCENARIOS = {
    # A few addresses send as many requests at once as HAProxy lets them:
    # 3 addresses with 80 connections each come close to both connection
    # limits; 250 streams is the Go default per connection.
    'flood': 'the requests of 3 addresses at once',
    # Many addresses, each within its WAF budget and request cap, fill the
    # WAF queue: 40 addresses with 2 connections of 250 streams.
    'sources': 'the requests of 40 addresses at once',
    # A few addresses keep the inspection slot busy with requests shaped
    # against the rules, each within its budget: a usual client must still
    # be served without waiting the second a request may wait for the slot.
    'slot': 'shaped requests of 8 addresses',
    # Requests waiting for the slot keep their bodies unread in the HTTP/2
    # receive buffers: 8 addresses with 31 connections, one POST of 1 MiB on
    # each, as many connections as HAProxy lets through and requests within
    # what the WAF admits of an address.
    'bodies': 'the request bodies of 8 addresses',
}

# An HTTP/2 client on the standard library that sends /api/v1/rooms
# requests with 3.9 KiB of small cookies. After the first request, each is a
# few bytes: HPACK indexes the cookies. It reads every frame, acknowledges
# SETTINGS and PING, and returns the connection window, so the server is
# never stalled by it.
#
# argv: host port connections streams seconds start rate body
#   rate 0: at start, send streams requests on every connection at once,
#           ignoring the stream limit the server advertises, then read for
#           seconds;
#   rate > 0: send rate requests a second in all for seconds, with at most
#           streams of them unanswered on a connection.
#   body 0: GET; body > 0: POST with body bytes, sent as fast as the flow
#           control windows of the server allow.
# Prints {"sent", "done", "closed", "failed"} as JSON.
ATTACK = r'''
import json, selectors, socket, ssl, struct, sys, time
host, port, connections, streams = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
seconds, start, rate, body = float(sys.argv[5]), float(sys.argv[6]), float(sys.argv[7]), int(sys.argv[8])

def integer(value, prefix, first):
    limit = (1 << prefix) - 1
    if value < limit:
        return bytes([first | value])
    out, value = [first | limit], value - limit
    while value >= 128:
        out.append(value % 128 + 128)
        value //= 128
    return bytes(out + [value])

def string(text):
    data = text.encode()
    return integer(len(data), 7, 0) + data

def frame(kind, flags, stream, payload=b''):
    return struct.pack('!I', len(payload))[1:] + bytes([kind, flags]) + struct.pack('!I', stream) + payload

cookie, i = '', 0
while len(cookie) < 3900:
    cookie += f'c{i}=v; '
    i += 1
# :method GET or POST, :scheme https, then literals without indexing.
common = ((b'\x83' if body else b'\x82') + b'\x87' + integer(1, 4, 0) + string('gateway') + integer(4, 4, 0) + string('/api/v1/rooms')
          + integer(58, 4, 0) + string('okhttp/4.12.0'))
first = common + integer(32, 6, 0x40) + string(cookie)  # cookie, added to the table
again = common + integer(62, 7, 0x80)                    # cookie, the first dynamic entry
zeros = bytes(16384)

class Connection:
    def __init__(self):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.set_alpn_protocols(['h2'])
        raw = socket.create_connection((host, port), timeout=10)
        self.tls = context.wrap_socket(raw, server_hostname='gateway')
        if self.tls.selected_alpn_protocol() != 'h2':
            raise SystemExit('the server did not choose HTTP/2')
        self.tls.setblocking(False)
        self.buffer, self.out = b'', [b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0)]
        self.next, self.sent, self.done, self.closed = 1, 0, 0, False
        # Send windows of the connection and of its open streams, and the
        # body bytes each stream still has to send.
        self.window, self.initial, self.windows, self.left = 65535, 65535, {}, {}

    def request(self, count):
        for _ in range(count):
            # END_HEADERS, and END_STREAM without a body.
            self.out.append(frame(1, 4 if body else 5, self.next, again if self.sent else first))
            self.windows[self.next] = self.initial
            if body:
                self.left[self.next] = body
            self.next += 2
            self.sent += 1

    def answered(self, stream):
        if self.windows.pop(stream, None) is not None:
            self.done += 1
        self.left.pop(stream, None)

    def receive(self):
        try:
            while True:
                data = self.tls.recv(65536)
                if not data:
                    self.closed = True
                    break
                self.buffer += data
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
            pass
        except OSError:
            self.closed = True
        while len(self.buffer) >= 9:
            length = int.from_bytes(self.buffer[:3], 'big')
            if len(self.buffer) < 9 + length:
                break
            kind, flags = self.buffer[3], self.buffer[4]
            stream = int.from_bytes(self.buffer[5:9], 'big') & 0x7fffffff
            payload, self.buffer = self.buffer[9:9 + length], self.buffer[9 + length:]
            if kind == 0 and length:
                self.out.append(frame(8, 0, 0, struct.pack('!I', length)))
            if kind in (0, 1) and flags & 1 or kind == 3:
                self.answered(stream)
            elif kind == 4 and not flags & 1:
                for at in range(0, len(payload) - 5, 6):
                    if int.from_bytes(payload[at:at + 2], 'big') == 4:  # SETTINGS_INITIAL_WINDOW_SIZE
                        value = int.from_bytes(payload[at + 2:at + 6], 'big')
                        for open_stream in self.windows:
                            self.windows[open_stream] += value - self.initial
                        self.initial = value
                self.out.append(frame(4, 1, 0))
            elif kind == 8:
                increment = int.from_bytes(payload[:4], 'big') & 0x7fffffff
                if stream == 0:
                    self.window += increment
                elif stream in self.windows:
                    self.windows[stream] += increment
            elif kind == 6 and not flags & 1:
                self.out.append(frame(6, 1, 0, payload))
            elif kind == 7:
                self.closed = True

    def flush(self):
        for stream in list(self.left):
            while self.left[stream] and min(self.window, self.windows[stream]) > 0:
                size = min(len(zeros), self.left[stream], self.window, self.windows[stream])
                self.left[stream] -= size
                self.window -= size
                self.windows[stream] -= size
                self.out.append(frame(0, 0 if self.left[stream] else 1, stream, zeros[:size]))
            if not self.left[stream]:
                del self.left[stream]
        if self.out and not self.closed:
            data, self.out = b''.join(self.out), []
            self.tls.setblocking(True)
            try:
                self.tls.sendall(data)
            except OSError:
                self.closed = True
            self.tls.setblocking(False)

time.sleep(max(0, start - time.time()))
opened, failed = [], 0
for _ in range(connections):
    try:
        opened.append(Connection())
    except (OSError, SystemExit) as error:
        failed += 1
        print('connect failed:', error, file=sys.stderr)
selector = selectors.DefaultSelector()
for connection in opened:
    selector.register(connection.tls, selectors.EVENT_READ, connection)
    if not rate:
        connection.request(streams)
began, issued = time.monotonic(), 0
while opened and time.monotonic() - began < seconds:
    if rate:
        # Requests that find every connection full are dropped, not sent later.
        due = int((time.monotonic() - began) * rate) - issued
        issued += due
        for connection in opened:
            count = 0 if connection.closed else max(0, min(streams - len(connection.windows), due))
            connection.request(count)
            due -= count
    for connection in opened:
        connection.flush()
    selector.select(timeout=0.005)
    for connection in opened:
        connection.receive()
print(json.dumps({'sent': sum(c.sent for c in opened), 'done': sum(c.done for c in opened),
                  'closed': sum(c.closed for c in opened), 'failed': failed}), flush=True)
'''

# A usual client of the web page: HTTPS GET / every 50 ms for seconds. The
# page passes the WAF and has no rate limit.
# Prints the status codes and the latencies in seconds as JSON.
USER = r'''
import http.client, json, ssl, sys, time
host, port, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
connection, codes, latencies = None, {}, []
until = time.monotonic() + seconds
while time.monotonic() < until:
    began = time.monotonic()
    try:
        if connection is None:
            connection = http.client.HTTPSConnection(host, port, context=context, timeout=10)
        connection.request('GET', '/', headers={'Host': 'gateway', 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64)'})
        response = connection.getresponse()
        response.read()
        code = response.status
    except (OSError, http.client.HTTPException) as error:
        code, connection = type(error).__name__, None
    latencies.append(time.monotonic() - began)
    codes[str(code)] = codes.get(str(code), 0) + 1
    time.sleep(0.05)
latencies.sort()
print(json.dumps({'codes': codes, 'p50': latencies[len(latencies) // 2],
                  'p95': latencies[len(latencies) * 95 // 100], 'max': latencies[-1]}), flush=True)
'''


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return str(listener.getsockname()[1])


def main(selected):
    endpoint = subprocess.check_output(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True).strip()
    if not endpoint.startswith('unix://'):
        raise RuntimeError('flood acceptance requires a local Unix Docker endpoint')
    project = f'vault-flood-{os.getpid()}-{time.time_ns()}'
    tag = f'flood-{os.getpid()}-{time.time_ns()}'
    began = time.time()
    with tempfile.TemporaryDirectory(prefix='vault-flood-') as directory:
        temporary = Path(directory)
        temporary.chmod(0o700)
        subprocess.run([str(ROOT / 'scripts/gen-jwt-keys.sh'), str(temporary / 'jwt')], check=True, capture_output=True)
        with contextlib.redirect_stdout(sys.stderr):
            certs.issue(temporary)
        chat_load.gateway_tls(temporary / 'tls')
        ports = {name: port() for name in ('BALANCER_PORT', 'BALANCER_GATEWAY_PORT', 'BALANCER_GATEWAY_2_PORT')}
        compose = ['docker', 'compose', '-p', project, '-f', str(ROOT / 'deployments/docker-compose.vps.yml'),
                   '-f', str(ROOT / 'tests/compose/balancer_stack.yml'),
                   '-f', str(ROOT / 'tests/compose/flood_stack.yml')]
        env = dict(os.environ, **ports, COMPOSE_PROJECT_NAME=project, VAULT_IMAGE_TAG=tag,
                   PUBLIC_IP='127.0.0.1', BALANCER_DIR=str(temporary))
        for name in ('AUTH_DB_PASSWORD', 'CHAT_DB_PASSWORD', 'MEDIA_DB_PASSWORD', 'CALLS_DB_PASSWORD',
                     'AUTH_RUNTIME_DB_PASSWORD', 'CHAT_RUNTIME_DB_PASSWORD', 'MEDIA_RUNTIME_DB_PASSWORD',
                     'CALLS_RUNTIME_DB_PASSWORD', 'REDIS_PASSWORD', 'PROFILE_CACHE_PASSWORD', 'S3_ACCESS_KEY',
                     'S3_SECRET_KEY', 'S3_ROOT_ACCESS_KEY', 'S3_ROOT_SECRET_KEY'):
            env[name] = secrets.token_hex(16)
        probes = []

        def run(command, check=True, timeout=120):
            result = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, timeout=timeout)
            if check and result.returncode:
                raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command[:8])}\n"
                                   f'{result.stdout[-4000:]}\n{result.stderr[-4000:]}')
            return result.stdout

        def probe(script, *arguments):
            """Starts the probe image on the public network, as a client."""
            started = subprocess.run(
                ['docker', 'run', '-d', '--network', f'{project}_edge', '--read-only', '--cap-drop', 'ALL',
                 '--security-opt', 'no-new-privileges', '--memory', '256m', '--pids-limit', '32',
                 '-e', 'PYTHONDONTWRITEBYTECODE=1', '--label', f'vault-flood={project}',
                 PROBE_IMAGE, 'python', '-c', script, 'haproxy', str(PINNED), *map(str, arguments)],
                text=True, capture_output=True, timeout=120)
            if started.returncode:
                raise RuntimeError(f'cannot start a client: {started.stderr}')
            probes.append(started.stdout.strip())
            return probes[-1]

        def report(container, timeout):
            """Waits for a client to exit and returns the JSON it printed."""
            waited = subprocess.run(['docker', 'wait', container], text=True, capture_output=True, timeout=timeout)
            output = run(['docker', 'logs', container], check=False)
            lines = output.strip().splitlines()
            if waited.stdout.strip() != '0' or not lines:
                errors = subprocess.run(['docker', 'logs', container], text=True, capture_output=True).stderr
                raise RuntimeError(f'a client failed ({waited.stdout.strip()}): {output[-1000:]}{errors[-1000:]}')
            return json.loads(lines[-1])

        def gateway():
            """The state of the attacked replica and its cgroup v2 directory."""
            container = run(compose + ['ps', '-a', '-q', 'gateway']).strip()
            info = json.loads(run(['docker', 'inspect', container]))[0]
            line = Path(f"/proc/{info['State']['Pid']}/cgroup").read_text().strip().splitlines()[-1]
            return info, Path('/sys/fs/cgroup') / line.split('::', 1)[1].lstrip('/')

        def memory(group, name):
            return int((group / name).read_text())

        def served(moment):
            result = report(probe(USER, 3), 120)
            if result['codes'].get('200', 0) == 0:
                raise RuntimeError(f'a usual client was not served {moment}: {result}')

        def alive(moment):
            info, _ = gateway()
            state = info['State']
            if state['OOMKilled'] or info['RestartCount'] != restarts or not state['Running']:
                # Rootless Docker may not report an OOM kill: its events do.
                events = run(['docker', 'events', '--since', str(int(began)), '--until', str(int(time.time())),
                              '--filter', f"container={info['Id']}", '--format',
                              '{{.Action}} {{index .Actor.Attributes "exitCode"}}'], check=False, timeout=60)
                raise RuntimeError(f'Gateway did not survive {moment}: OOMKilled={state["OOMKilled"]}, '
                                   f'restarts {info["RestartCount"] - restarts}, events '
                                   f"{sorted(set(e for e in events.splitlines() if e.split()[0] in ('oom', 'die')))}")

        def attack(moment, sources, connections, streams, seconds, rate=0, body=0, usual=0):
            """Starts the clients of sources addresses at one moment and, for
            usual seconds among them, a usual client; returns their results."""
            start = time.time() + 10 + sources // 2
            attackers = [probe(ATTACK, connections, streams, seconds, start, rate, body) for _ in range(sources)]
            samples, user = [], None
            while time.time() < start + seconds + 2:
                if usual and user is None and time.time() > start + 2:
                    user = probe(USER, usual)
                with contextlib.suppress(OSError, ValueError):
                    samples.append(memory(group, 'memory.current'))
                time.sleep(0.2)
            results = [report(attacker, 120) for attacker in attackers]
            user = user and report(user, 120)
            alive(moment)
            # memory.peak counts from the start of the replica: a scenario
            # fails it for every later one, which then do not run.
            peak = memory(group, 'memory.peak')
            print(f'{moment}: {sources} addresses x {connections} connections, '
                  f'sent {sum(r["sent"] for r in results)}, answered or refused {sum(r["done"] for r in results)}, '
                  f'connections closed {sum(r["closed"] for r in results)}; '
                  f'Gateway up to {max(samples, default=0) / 2**20:.1f} MiB sampled, '
                  f'peak {peak / 2**20:.1f} MiB of {LIMIT / 2**20:.0f}', file=sys.stderr, flush=True)
            if sum(connections - r['failed'] for r in results) < sources * connections * 9 // 10:
                raise RuntimeError(f'{moment}: the attackers did not open their connections')
            # A burst is over when its clients stop reading: each of its
            # requests must have been answered or refused by then. Paced
            # clients stop with requests still on their way.
            unanswered = sum(r['sent'] - r['done'] for r in results)
            if not rate and unanswered:
                raise RuntimeError(f'{moment}: {unanswered} requests were neither answered nor refused')
            if LIMIT - peak < HEADROOM:
                raise RuntimeError(f'{moment}: Gateway peaked at {peak / 2**20:.1f} MiB, '
                                   f'less than {HEADROOM // 2**20} MiB below its limit')
            return user

        def scenario(name):
            moment = SCENARIOS[name]
            if name == 'flood':
                attack(moment, 3, 80, 250, 10)
            elif name == 'sources':
                attack(moment, 40, 2, 250, 10)
            elif name == 'slot':
                # 200 requests a second from each address, at most 32 of
                # them unanswered.
                user = attack(moment, 8, 1, 32, 14, rate=200, usual=8)
                share = user['codes'].get('200', 0) / sum(user['codes'].values())
                print(f'{moment}: usual client {user["codes"]}, p50 {user["p50"] * 1000:.0f} ms, '
                      f'p95 {user["p95"] * 1000:.0f} ms, max {user["max"] * 1000:.0f} ms', file=sys.stderr, flush=True)
                if share < 0.95:
                    raise RuntimeError(f'{moment}: a usual client got only {share:.0%} of its pages')
                if user['p95'] >= 0.5:
                    raise RuntimeError(f'{moment}: a usual client waited {user["p95"] * 1000:.0f} ms (p95)')
            else:
                attack(moment, 8, 31, 1, 10, body=2**20)

        try:
            print(f'building images {tag} ...', file=sys.stderr, flush=True)
            run(compose + ['build'], timeout=3600)
            print('starting the stand ...', file=sys.stderr, flush=True)
            run(compose + ['up', '-d', '--wait', '--no-build'], timeout=900)
            info, group = gateway()
            if info['HostConfig']['NanoCpus'] != 2 * 10**9:
                raise RuntimeError(f"Gateway has {info['HostConfig']['NanoCpus'] / 1e9} cores, not the 2 of the VPS")
            restarts = info['RestartCount']
            served('before the attacks')
            print(f'Gateway idle {memory(group, "memory.current") / 2**20:.1f} MiB', file=sys.stderr, flush=True)
            for name in selected:
                scenario(name)
                served(f'after {SCENARIOS[name]}')
            print(f'flood acceptance: OK ({", ".join(selected)})', file=sys.stderr)
        except BaseException:
            print(run(compose + ['ps', '-a'], check=False), file=sys.stderr)
            print(run(compose + ['logs', '--tail', '20', 'gateway'], check=False), file=sys.stderr)
            raise
        finally:
            # A second interrupt must not leave the project behind.
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            if probes:
                run(['docker', 'rm', '-f', *probes], check=False, timeout=300)
            run(compose + ['down', '-v', '--remove-orphans'], check=False, timeout=300)
            run(['docker', 'image', 'rm', *[f'vault-chat/{image}:{tag}' for image in IMAGES]], check=False)


if __name__ == '__main__':
    unknown = set(sys.argv[1:]) - set(SCENARIOS)
    if unknown:
        sys.exit(f'unknown scenarios {sorted(unknown)}; choose from {list(SCENARIOS)}')
    try:
        main(sys.argv[1:] or list(SCENARIOS))
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f'flood acceptance failed: {error}')
