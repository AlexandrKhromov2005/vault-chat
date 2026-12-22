#!/usr/bin/env python3
"""Acceptance of the move from Compose to k3s (docs/cluster.md).

Runs the production Compose stack from a private copy of this checkout with
synthetic users, moves it into a k3s node that is itself a container, and
checks what users and the operator rely on. Needs root on a disposable Linux
machine with local Docker, age, and the images of the release:

    sudo python3 tests/ops/cluster_acceptance.py --tag TAG [--only CHECK]

Exits with 0 when every check passed, and removes only what it created.
"""
import argparse
import concurrent.futures
import contextlib
import datetime
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

CHECKOUT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('k8s_acceptance', CHECKOUT / 'tests/ops/k8s_acceptance.py')
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)
expect = demo.expect

K3S_IMAGE = 'rancher/k3s:v1.36.8-k3s1@sha256:be6b5f16c4979560eb7a6450470bff646e84e7c1f00d6cfc473c6c0894b2a834'
PUBLIC_IP = '1.2.3.4'  # Only a name here: nothing connects to it.
COMPOSE_PORT = 18443
CHECKS = ('failure', 'migration', 'conversation', 'calls', 'isolation', 'exposure', 'certificate', 'reboot', 'backup')
REACHABLE = {
    'gateway': {'auth:50051', 'chat:50052', 'media:50053', 'calls:50054', 'redis:6379', 'profile-cache:6379'},
    'auth': {'auth-postgres:5432', 'redis:6379', 'nats:4222'},
    'chat': {'chat-postgres:5432', 'auth:50051', 'media:50053', 'redis:6379', 'nats:4222'},
    'media': {'media-postgres:5432', 'minio:9000', 'auth:50051', 'chat:50052'},
    'calls': {'calls-postgres:5432', 'auth:50051', 'chat:50052', 'redis:6379'},
    'stranger': set(),
}
RCLONE = """#!/bin/sh
# Stands in for an SFTP remote: a directory of this run.
set -eu
[ "$1" = --config ] && shift 2
command=$1; shift
for argument; do case "$argument" in --*) ;; *) from=${to:-}; to=$argument;; esac; done
to="@REMOTE@/${to#*:}"
case "$command" in
    copy) mkdir -p "$to"; cp "$from"/* "$to/";;
    copyto) mkdir -p "$(dirname "$to")"; cp "$from" "$to";;
    check) for file in "$from"/*; do cmp "$file" "$to/${file##*/}"; done;;
    *) exit 2;;
esac
"""


def output(*command, **options):
    return subprocess.run([str(part) for part in command], check=True, capture_output=True, text=True,
                          timeout=options.pop('timeout', 120), **options).stdout


class Client:
    """HTTPS to one address, with the certificate of the public one."""

    def __init__(self, address, ca):
        self.address = address
        self.context = ssl.create_default_context(cafile=ca)

    def connect(self):
        raw = socket.create_connection(self.address, timeout=15)
        try:
            return self.context.wrap_socket(raw, server_hostname=PUBLIC_IP)
        except BaseException:
            raw.close()
            raise

    def request(self, method, path, token=None, body=None, headers=None):
        headers = dict(headers or {}, Connection='close')
        if token:
            headers['Authorization'] = f'Bearer {token}'
        if isinstance(body, dict):
            body, headers['Content-Type'] = json.dumps(body), 'application/json'
        connection = http.client.HTTPConnection(PUBLIC_IP)
        connection.sock = self.connect()
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def call(self, method, path, token=None, body=None, status=200, headers=None):
        code, data = self.request(method, path, token, body, headers)
        expect(code == status, f'{method} {path}: {code} instead of {status}: {data[:200]!r}')
        return json.loads(data) if data[:1] in (b'{', b'[') else data


class Events(demo.WebSocket):
    def __init__(self, client):
        self.sock = client.connect()
        self.sock.sendall((f'GET /api/v1/ws HTTP/1.1\r\nHost: {PUBLIC_IP}\r\nUpgrade: websocket\r\n'
                           'Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n'
                           'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n').encode())
        self.stream = self.sock.makefile('rb')
        status = self.stream.readline()
        expect(b' 101 ' in status, f'WebSocket upgrade: {status!r}')
        while self.stream.readline() not in (b'\r\n', b''):
            pass


class Stand:
    """The two runtimes on one private installation directory."""

    def __init__(self, directory, tag):
        self.directory, self.tag = Path(directory), tag
        self.root = self.directory / 'vault'
        self.project = f'vault-cluster-{os.getpid()}'
        self.node = None
        self.nodes = []
        self.ca = self.directory / 'ca.pem'
        self.bin = self.directory / 'bin'
        self.env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}', VAULT_ROOT=str(self.root),
                        VAULT_PROJECT=self.project, VAULT_BACKUP_ROOT=str(self.directory / 'backups'),
                        SSL_CERT_FILE=str(self.ca), VAULT_READY_URL=f'https://{PUBLIC_IP}/ready',
                        VAULT_CLUSTER_APP=str(self.root / 'deployments/k8s/vps/acceptance'))
        self.compose_client = None

    def vps(self, *arguments, capture=True, check=True, timeout=900, **env):
        result = subprocess.run([str(self.root / 'scripts/vps.sh'), *arguments], env=dict(self.env, **env), text=True,
                                capture_output=capture, timeout=timeout)
        if check and result.returncode:
            raise RuntimeError(f"vps.sh {' '.join(arguments)}: {result.returncode}\n{(result.stderr or '')[-3000:]}")
        return result

    def kubectl(self, *arguments, stdin=None, check=True):
        result = subprocess.run(['docker', 'exec', '-i', self.node, 'kubectl', '-n', 'vault-chat', *arguments],
                                input=stdin or '', text=True, capture_output=True, timeout=300)
        if check and result.returncode:
            raise RuntimeError(f"kubectl {' '.join(arguments[:4])}: {result.stderr[-1500:]}")
        return result.stdout

    def certificate(self, ca_too=False):
        """A CA of this run and a certificate of PUBLIC_IP, as Let's Encrypt issues."""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        now = datetime.datetime.now(datetime.timezone.utc)

        def issue(subject, key, issuer, signer, *extensions):
            name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, subject)])
            builder = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer or name)
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - datetime.timedelta(hours=1))
                       .not_valid_after(now + datetime.timedelta(days=2)))
            # What strict verification asks of every certificate.
            extensions += ((x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False),
                           (x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False),
                           (x509.KeyUsage(True, False, False, False, False, issuer is None, issuer is None, False, False), True))
            for extension, critical in extensions:
                builder = builder.add_extension(extension, critical)
            return builder.sign(signer, hashes.SHA256())
        if ca_too:
            self.ca_key = ec.generate_private_key(ec.SECP256R1())
            self.ca_certificate = issue('Vault acceptance CA', self.ca_key, None, self.ca_key,
                                        (x509.BasicConstraints(True, 0), True))
            self.ca.write_bytes(self.ca_certificate.public_bytes(serialization.Encoding.PEM))
        key = ec.generate_private_key(ec.SECP256R1())
        leaf = issue(PUBLIC_IP, key, self.ca_certificate.subject, self.ca_key,
                     (x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(PUBLIC_IP))]), False),
                     (x509.BasicConstraints(False, None), True))
        tls = self.root / 'secrets/tls'
        tls.mkdir(mode=0o700, exist_ok=True)
        (tls / 'fullchain.pem').write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        (tls / 'privkey.pem').write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (tls / 'ca.pem').write_bytes(self.ca.read_bytes())
        for path in (tls, *tls.iterdir()):
            os.chown(path, 65532, 65532)
        return leaf.serial_number

    def checkout(self):
        self.root.mkdir(mode=0o700)
        listed = output('git', '-c', f'safe.directory={CHECKOUT}', 'ls-files', '--cached', '--others', '--exclude-standard',
                        cwd=CHECKOUT).splitlines()
        for name in listed:
            if name.split('/')[0] in ('deployments', 'scripts') and (CHECKOUT / name).is_file():
                target = self.root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(CHECKOUT / name, target)
        # Only what would need the real address: the port and the trusted CA.
        path = self.root / 'deployments/docker-compose.vps.yml'
        text = path.read_text()
        for old, new in (('0.0.0.0:443:8443', f'127.0.0.1:{COMPOSE_PORT}:8443'),
                         ('      GATEWAY_TLS_CERT_PATH:', '      SSL_CERT_FILE: /run/secrets/tls/ca.pem\n      GATEWAY_TLS_CERT_PATH:')):
            expect(text.count(old) == 1, f'docker-compose.vps.yml has changed: {old}')
            text = text.replace(old, new)
        path.write_text(text)
        # Docker could give an unpinned network the range of a pinned one.
        subnet = 0
        for name in ('docker-compose.vps.yml', 'docker-compose.push.yml'):
            path = self.root / 'deployments' / name
            head, networks = path.read_text().rsplit('\nnetworks:\n', 1)
            lines = networks.split('\n')
            for index, line in enumerate(lines):
                if re.match(r'\S', line):
                    break  # the next section
                match = re.fullmatch(r'  ([a-z-]+): \{(internal: true)?\}', line)
                if match:
                    subnet += 1
                    internal = 'internal: true, ' if match[2] else ''
                    lines[index] = f'  {match[1]}: {{{internal}ipam: {{config: [{{subnet: 10.213.{subnet}.0/24}}]}}}}'
            path.write_text(head + '\nnetworks:\n' + '\n'.join(lines))
        expect(subnet >= 10, 'the networks of Compose are written differently')
        overlay = self.root / 'deployments/k8s/vps/acceptance'
        overlay.mkdir()
        (overlay / 'kustomization.yaml').write_text(
            'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: vault-chat\nresources: [../push]\n'
            'patches:\n- target: {kind: Deployment, name: gateway}\n  patch: |-\n'
            '    - {op: add, path: /spec/template/spec/containers/0/env/-, value: {name: SSL_CERT_FILE, value: /run/secrets/tls/ca.pem}}\n')

    def install(self):
        self.checkout()
        self.bin.mkdir()
        remote = self.directory / 'remote'
        (self.bin / 'rclone').write_text(RCLONE.replace('@REMOTE@', str(remote)))
        (self.bin / 'rclone').chmod(0o755)
        for tool in ('age', 'age-keygen'):
            found = shutil.which(tool) or CHECKOUT / '.tools/bin' / tool
            (self.bin / tool).symlink_to(found)
        self.identity = self.directory / 'age-identity'
        output(self.bin / 'age-keygen', '-o', self.identity)
        recipient = re.search(r'public key: (\S+)', self.identity.read_text())[1]
        config = self.directory / 'rclone.conf'
        config.write_text('[remote]\ntype = sftp\nhost = backup.example\nknown_hosts_file = /dev/null\n')
        config.chmod(0o600)
        # scripts/vps/backup.sh reads the volume of Compose on the host, where a
        # Docker in a virtual machine (Docker Desktop) does not have it.
        (self.bin / 'tar').write_text(
            '#!/bin/sh\ncase "$*" in "-C /var/lib/docker/volumes/"*)\n    volume=${2%/_data}; shift 2\n'
            f'    exec docker run --rm --network none -v "${{volume##*/}}:/data:ro" --entrypoint tar {demo.PROBE_IMAGE} -C /data "$@";;\n'
            f'esac\nexec {shutil.which("tar")} "$@"\n')
        (self.bin / 'tar').chmod(0o755)
        self.vps('init', PUBLIC_IP, self.tag)
        with (self.root / '.env.vps').open('a') as stream:
            stream.write(f'BACKUP_AGE_RECIPIENT={recipient}\nBACKUP_REMOTE=remote:vault\nBACKUP_RCLONE_CONFIG={config}\n')
        self.certificate(ca_too=True)
        push = self.root / 'secrets/push'
        push.mkdir(mode=0o700)
        (push / 'fcm.json').write_text(json.dumps({
            'type': 'service_account', 'project_id': 'synthetic-project',
            'client_email': 'sender@synthetic-project.invalid', 'token_uri': 'https://oauth2.googleapis.com/token',
            'private_key': output('openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048')}))
        for path in (push, push / 'fcm.json'):
            os.chown(path, 65532, 65532)
        (push / 'fcm.json').chmod(0o400)
        (self.root / '.env.push').write_text('AUTH_PUSH_FCM_CREDENTIALS_FILE=/run/secrets/push/fcm.json\n')

    def start_compose(self):
        self.vps('up')
        self.compose_client = Client(('127.0.0.1', COMPOSE_PORT), self.ca)

    def start_node(self):
        """A k3s node as cluster-install.sh configures it, in a container."""
        name = f'{self.project}-node-{len(self.nodes)}'
        self.nodes.append(name)
        deployments = self.root / 'deployments'
        output('docker', 'run', '-d', '--name', name, '--hostname', 'vault-chat', '--privileged', '--memory', '2800m',
               '-p', '127.0.0.1::443', '-p', '127.0.0.1::3478',
               '--tmpfs', '/run', '--tmpfs', '/var/run', '-v', f'{deployments}:{deployments}:ro',
               '-v', f'{deployments}/k8s/vps/k3s.yaml:/etc/rancher/k3s/config.yaml:ro', K3S_IMAGE, 'server', timeout=300)
        self.node = name
        # The commands of k3s are separate names in its image.
        (self.bin / 'k3s').write_text(f'#!/bin/sh\nexec docker exec -i {name} "$@"\n')
        (self.bin / 'k3s').chmod(0o755)
        self.address()
        self.vps('cluster', 'wait-system')
        self.vps('cluster', 'import', self.tag)
        # Pull exact dependency images before issuing short-lived user tokens.
        # Network throughput on a disposable VM must not count as cutover time.
        subprocess.run(
            [sys.executable, '-c',
             'from scripts.vps import cluster; cluster.pull_images('
             '{"PUBLIC_IP": ' + repr(PUBLIC_IP) + ', "VAULT_IMAGE_TAG": ' + repr(self.tag) + '})'],
            env=self.env, cwd=self.root, check=True, timeout=1800)

    def address(self):
        """Through published ports: with Docker in a virtual machine the address
        of a container leads elsewhere. They change when the node restarts."""
        node = json.loads(output('docker', 'inspect', self.node))[0]['NetworkSettings']
        self.node_address = node['Networks']['bridge']['IPAddress']
        self.gateway_address = node['Networks']['bridge']['Gateway']
        https, self.turn_port = (int(node['Ports'][port][0]['HostPort']) for port in ('443/tcp', '3478/tcp'))
        self.env['VAULT_EDGE_ADDRESS'] = f'127.0.0.1:{https}'
        self.client = Client(('127.0.0.1', https), self.ca)

    def diagnose(self):
        """What does not run, and why; the credentials here are synthetic."""
        names = output('docker', 'ps', '-a', '--filter', f'label=com.docker.compose.project={self.project}',
                       '--format', '{{.Names}} {{.Status}}').splitlines()
        for line in names:
            if 'healthy)' not in line or 'unhealthy' in line:
                name = line.split()[0]
                log = subprocess.run(['docker', 'logs', '--tail', '5', name], capture_output=True, text=True)
                print(f'--- {line}\n{(log.stdout + log.stderr)[-800:]}', file=sys.stderr)
        if self.node:
            for command in (['get', 'pods', '-A', '-o', 'wide'], ['get', 'events', '--sort-by=.lastTimestamp']):
                with contextlib.suppress(RuntimeError, subprocess.SubprocessError):
                    print(self.kubectl(*command)[-3000:], file=sys.stderr)

    def remove(self):
        for name in self.nodes:
            subprocess.run(['docker', 'rm', '-f', '-v', name], capture_output=True)
        if (self.root / '.env.vps').exists():
            subprocess.run([str(self.root / 'scripts/vps/compose.sh'), 'down', '--volumes', '--timeout', '5'],
                           env=self.env, capture_output=True)


class Checks:
    def __init__(self, stand):
        self.stand = stand
        self.users, self.room, self.file, self.history = {}, None, None, None

    def seed(self):
        """Two users with a dialog, a message and an attachment, in Compose."""
        client = self.stand.compose_client
        for role in ('alice', 'bob'):
            name = f'{role}_{secrets.token_hex(4)}'
            email = f'{name}@example.com'
            invitation = json.loads(self.stand.vps('invite', email).stdout)
            client.call('POST', '/api/v1/auth/register', status=201, body={
                'email': email, 'username': name, 'password': 'Password123',
                'invitation_token': invitation['invitation_token']})
            token = client.call('POST', '/api/v1/auth/login', body={'email': email, 'password': 'Password123'})['access_token']
            self.users[role] = {'email': email, 'token': token,
                                'id': client.call('GET', '/api/v1/auth/me', token)['user_id']}
        alice = self.users['alice']['token']
        self.room = client.call('POST', '/api/v1/rooms/direct', alice, {'peer_user_id': self.users['bob']['id']})['room_id']
        boundary, self.content = secrets.token_hex(16), secrets.token_hex(100_000).encode()
        upload = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="note.txt"\r\n'
                  'Content-Type: text/plain\r\n\r\n').encode() + self.content + f'\r\n--{boundary}--\r\n'.encode()
        self.file = client.call('POST', f'/api/v1/rooms/{self.room}/files', alice, upload, status=201,
                                headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})['file_id']
        self.say(client, 'alice', 'written on Compose', [self.file])
        self.history = client.call('GET', f'/api/v1/rooms/{self.room}/messages', alice)

    def say(self, client, role, text, attachments=()):
        return client.call('POST', f'/api/v1/rooms/{self.room}/messages', self.users[role]['token'], {
            'client_message_id': str(uuid.uuid4()), 'text': text, 'attachment_ids': list(attachments)})

    def same_history(self, client):
        for role in ('alice', 'bob'):
            got = client.call('GET', f'/api/v1/rooms/{self.room}/messages', self.users[role]['token'])
            expect(got == self.history, f'history of {role} differs: {got}')
        got = client.call('GET', f'/api/v1/files/{self.file}/content', self.users['bob']['token'])
        expect(got == self.content, 'the attachment differs')

    def failure(self):
        """A post-cutover failure keeps the cluster and never starts stale Compose."""
        result = self.stand.vps('cluster', 'migrate', check=False, VAULT_EDGE_ADDRESS='127.0.0.1:9')
        expect(result.returncode != 0, 'a migration without a public address succeeded')
        expect('automatic rollback to stale Compose is disabled' in result.stderr, result.stderr[-1500:])
        expect((self.stand.root / '.env.cluster').exists(), 'the cutover marker was removed')
        running = subprocess.run([str(self.stand.root / 'scripts/vps/compose.sh'), 'ps', '--status', 'running', '-q'],
                                 env=self.stand.env, capture_output=True, text=True, check=True).stdout
        expect(not running.strip(), 'Compose was started after the cutover marker')
        # No writes arrived during the failed cutover: the operator's deliberate path returns Compose.
        self.stand.vps('cluster', 'rollback', '--lose-changes')
        expect(not (self.stand.root / '.env.cluster').exists(), 'the cutover marker was left after rollback')
        self.same_history(self.stand.compose_client)
        self.say(self.stand.compose_client, 'bob', 'after the failed attempt')
        self.history = self.stand.compose_client.call('GET', f'/api/v1/rooms/{self.room}/messages', self.users['alice']['token'])
        return 'post-cutover failure kept Compose stopped; explicit --lose-changes rollback restored it'

    def migration(self):
        """Sessions, messages and attachments survive; Compose has stopped."""
        result = self.stand.vps('cluster', 'migrate')
        self.same_history(self.stand.client)
        running = subprocess.run([str(self.stand.root / 'scripts/vps/compose.sh'), 'ps', '--status', 'running', '-q'],
                                 env=self.stand.env, capture_output=True, text=True, check=True).stdout
        expect(not running.strip(), 'Compose containers still run')
        again = self.stand.vps('cluster', 'migrate', check=False)
        expect(again.returncode != 0 and 'already runs' in again.stderr, 'a second migration was not refused')
        return ', '.join(re.findall(r'(\w+_db: .*?rows|attachments: \d+ files|downtime \d+ s)', result.stderr))

    def conversation(self):
        """New messages reach the other user; both see their real address."""
        client = self.stand.client
        events = Events(client)
        try:
            events.send({'type': 'auth', 'token': self.users['bob']['token']})
            events.receive('ready')
            sent = self.say(client, 'alice', 'written in the cluster')
            received = events.receive('message.created')['message']
        finally:
            events.close()
        expect(received['message_id'] == sent['message_id'], f'unexpected event {received}')
        self.history = client.call('GET', f'/api/v1/rooms/{self.room}/messages', self.users['alice']['token'])
        client.call('POST', '/api/v1/auth/login', body={'email': self.users['bob']['email'], 'password': 'Password123'})
        marker = f'address-{uuid.uuid4()}'
        client.call('GET', '/health', headers={'X-Request-ID': marker})
        time.sleep(1)
        logs = self.stand.kubectl('logs', '-l', 'app=gateway', '--tail=200')
        line = next((line for line in logs.splitlines() if marker in line), '')
        # Docker's own end of the published port; the address of the CNI bridge
        # here would mean that HAProxy's PROXY header was lost.
        own = self.stand.gateway_address
        expect(f'"{own}' in line, f'Gateway does not log the client address {own}: {line}')
        return f'delivered over HAProxy; Gateway sees the client as {own}'

    def calls(self):
        """A call is set up and its TURN credentials are for this server."""
        client, alice, bob = self.stand.client, self.users['alice']['token'], self.users['bob']['token']
        call = client.request('POST', '/api/v1/calls', alice, {'room_id': self.room, 'command_id': str(uuid.uuid4())})
        expect(call[0] in (200, 201), f'call: {call}')
        body = json.loads(call[1])
        call_id = body.get('call_id') or body['call']['call_id']
        status, answer = client.request('POST', f'/api/v1/calls/{call_id}/accept', bob, {'command_id': str(uuid.uuid4())})
        expect(status == 200, f'accept: {status} {answer}')
        status, turn = client.request('POST', f'/api/v1/calls/{call_id}/turn', alice, {})
        expect(status == 200 and f'turn:{PUBLIC_IP}:3478'.encode() in turn, f'turn: {status} {turn}')
        client.request('POST', f'/api/v1/calls/{call_id}/end', alice, {'command_id': str(uuid.uuid4())})
        with socket.create_connection(('127.0.0.1', self.stand.turn_port), timeout=5):
            pass
        return 'accepted, TURN credentials issued, coturn answers'

    def isolation(self):
        """A Pod reaches the peers of its role; only Auth reaches the internet."""
        run, targets = secrets.token_hex(4), sorted({'gateway:8080'}.union(*REACHABLE.values()))
        node = self.stand.node_address
        outside = ['1.1.1.1:443', '1.1.1.1:80', f'{node}:22']
        script = ('sleep 3; for t in "$@"; do (nc -z -w 5 "${t%:*}" "${t#*:}" 2>/dev/null && echo "open $t") & done; '
                  'wait; echo done')
        pods = [{'apiVersion': 'v1', 'kind': 'Pod',
                 'metadata': {'name': f'probe-{role}-{run}',
                              'labels': {'app': role, 'probe': run, **({'push': 'enabled'} if role == 'auth' else {})}},
                 'spec': {'restartPolicy': 'Never', 'automountServiceAccountToken': False, 'enableServiceLinks': False,
                          'terminationGracePeriodSeconds': 0,
                          'securityContext': {'runAsNonRoot': True, 'runAsUser': 70,
                                              'seccompProfile': {'type': 'RuntimeDefault'}},
                          'containers': [{'name': 'probe', 'image': demo.PROBE_IMAGE,
                                          'command': ['sh', '-c', script, 'probe', *targets, *outside],
                                          'readinessProbe': {'exec': {'command': ['false']}},
                                          'resources': {'limits': {'memory': '32Mi'}},
                                          'securityContext': {'allowPrivilegeEscalation': False,
                                                              'readOnlyRootFilesystem': True,
                                                              'capabilities': {'drop': ['ALL']}}}]}}
                for role in REACHABLE]
        try:
            self.stand.kubectl('create', '-f', '-', stdin=json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': pods}))
            self.stand.kubectl('wait', '--for=jsonpath={.status.phase}=Succeeded', 'pod', '-l', f'probe={run}', '--timeout=90s')
            for role, allowed in REACHABLE.items():
                lines = self.stand.kubectl('logs', f'probe-{role}-{run}').split('\n')
                expect('done' in lines, f'probe of {role} did not finish')
                opened = {line[5:] for line in lines if line.startswith('open ')}
                wanted = allowed | ({'1.1.1.1:443'} if role == 'auth' else set())
                expect(opened == wanted, f'{role} reaches {sorted(opened)}, expected {sorted(wanted)}')
        finally:
            self.stand.kubectl('delete', 'pod', '-l', f'probe={run}', '--ignore-not-found', '--wait=false')
        return f'{len(REACHABLE)} roles, {len(targets) + len(outside)} targets each; Gateway is closed to Pods'

    def exposure(self):
        """The node listens on nothing coturn could relay UDP into, and HAProxy
        has given up root."""
        listening = output('docker', 'exec', self.stand.node, 'cat', '/proc/net/udp', '/proc/net/udp6')
        ports = {int(line.split()[1].rsplit(':', 1)[1], 16) for line in listening.splitlines() if ':' in line.split()[0]}
        expect(ports <= {3478}, f'UDP ports of the node: {sorted(ports)}')
        config = self.stand.kubectl('-n', 'vault-chat-edge', 'exec', 'deploy/coturn', '--', 'cat', '/tmp/turnserver.conf')
        expect('no-tcp-relay\n' in config, 'coturn relays TCP')
        status = self.stand.kubectl('-n', 'vault-chat-edge', 'exec', 'deploy/haproxy', '--', 'sh', '-c',
                                    'for p in $(pidof haproxy); do [ "$p" = 1 ] || cat /proc/$p/status; done')
        expect(re.search(r'^Uid:\s+99\s+99\s+99\s+99$', status, re.M) and re.search(r'^CapEff:\s+0+$', status, re.M),
               f'the HAProxy worker keeps privileges: {status[:400]}')
        return 'UDP only on 3478 besides relays, no TCP relay, HAProxy worker is UID 99 without capabilities'

    @contextlib.contextmanager
    def traffic(self):
        stop, failures, count = threading.Event(), [], [0]

        def loop():
            while not stop.wait(0.05):
                try:
                    code, _ = self.stand.client.request('GET', '/health')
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

    def certificate(self):
        """A renewed certificate is served without a failed request."""
        serial = self.stand.certificate()
        with self.traffic() as (failures, count):
            self.stand.vps('cluster', 'tls')
            time.sleep(2)
        expect(not failures, f'{len(failures)} of {count[0]} requests failed: {failures[:3]}')
        for _ in range(6):
            with self.stand.client.connect() as stream:
                got = int(stream.getpeercert()['serialNumber'], 16)
            expect(got == serial, 'an old certificate is served')
        return f'{count[0]} requests without a failure'

    def reboot(self):
        """Everything returns after the node restarts, without a command."""
        output('docker', 'restart', '-t', '20', self.stand.node)
        self.stand.address()
        started = time.monotonic()
        while True:
            with contextlib.suppress(OSError, http.client.HTTPException):
                if self.stand.client.request('GET', '/ready')[0] == 200:
                    break
            expect(time.monotonic() - started < 240, '/ready does not answer 200 after 240 s')
            time.sleep(1)
        ready = time.monotonic() - started
        # /ready does not promise that the services already know each other's new addresses.
        while True:
            try:
                self.same_history(self.stand.client)
                break
            except (AssertionError, OSError, http.client.HTTPException):
                if time.monotonic() - started > ready + 60:
                    raise
            time.sleep(1)
        return f'/ready after {ready:.0f} s, data in place after {time.monotonic() - started:.0f} s'

    def backup(self):
        """An encrypted backup of the cluster restores into another one."""
        # Use freshly issued normal production-lifetime access tokens for the
        # restore test, not the tokens from the earlier synthetic conversations.
        for user in self.users.values():
            user['token'] = self.stand.client.call('POST', '/api/v1/auth/login',
                                                  body={'email': user['email'], 'password': 'Password123'})['access_token']
        started = time.monotonic()
        self.stand.vps('backup')
        elapsed = time.monotonic() - started
        self.same_history(self.stand.client)
        copy = max((self.stand.directory / 'backups').iterdir())
        expect((copy / 'COMPLETE').read_text() == '2\n', 'the backup is incomplete')
        # Off the server: only the backup and its identity are left.
        output('docker', 'rm', '-f', '-v', self.stand.node)
        for name in ('.env.vps', '.env.rpc', '.env.push', '.env.cluster'):
            (self.stand.root / name).unlink(missing_ok=True)
        shutil.rmtree(self.stand.root / 'secrets')
        self.stand.start_node()
        self.stand.vps('cluster', 'restore', str(copy), VAULT_BACKUP_IDENTITY=str(self.stand.identity))
        self.same_history(self.stand.client)
        self.say(self.stand.client, 'bob', 'written after the restore')
        return f'taken in {elapsed:.0f} s; sessions, messages and the attachment are back in a new cluster'

    def run(self, only):
        failed = []

        def attempt(name):
            started = time.monotonic()
            try:
                result, ok = getattr(self, name)(), True
            except (AssertionError, RuntimeError, OSError, KeyError, ValueError, subprocess.SubprocessError,
                    http.client.HTTPException) as error:
                result, ok = f'{type(error).__name__}: {error}', False
                failed.append(name)
            print(f"{'ok  ' if ok else 'FAIL'} {name:<13} {time.monotonic() - started:5.1f} s  {result}", flush=True)
            return ok
        chosen = [name for name in CHECKS if not only or name in only]
        if 'failure' in chosen and not attempt('failure'):
            # A failed rollback may leave a different runtime or state. Do not
            # report a misleading follow-on migration against that stand.
            return False
        # Everything after it runs in the cluster.
        if not attempt('migration'):
            return False
        together = [name for name in ('conversation', 'calls', 'isolation', 'exposure') if name in chosen]
        with concurrent.futures.ThreadPoolExecutor() as pool:
            list(pool.map(attempt, together))
        for name in ('certificate', 'reboot', 'backup'):
            if name in chosen:
                attempt(name)
        print(f"{'FAILED: ' + ', '.join(failed) if failed else 'PASSED'}")
        return not failed


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--tag', required=True, help='release whose six images are in the local Docker')
    parser.add_argument('--only', choices=CHECKS, action='append', default=[], help='besides the migration; repeatable')
    args = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit('needs root: the volumes of Docker and the owners of key files')
    endpoint = output('docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}').strip()
    expect(endpoint.startswith('unix:///') and not os.environ.get('DOCKER_HOST'), 'only a local Docker is allowed')
    expect(not Path('/opt/vault-chat').exists(), 'this machine has a real installation')
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    with tempfile.TemporaryDirectory(prefix='vault-chat-cluster-') as directory:
        stand = Stand(directory, args.tag)
        try:
            print('==> Compose and a k3s node', file=sys.stderr, flush=True)
            stand.install()
            checks = Checks(stand)
            with concurrent.futures.ThreadPoolExecutor() as pool:
                node = pool.submit(stand.start_node)
                stand.start_compose()
                node.result()
                checks.seed()
            passed = checks.run(args.only)
            if not passed:
                stand.diagnose()
            return passed
        except (AssertionError, RuntimeError, subprocess.SubprocessError):
            stand.diagnose()
            raise
        finally:
            for number in (signal.SIGINT, signal.SIGTERM):
                signal.signal(number, signal.SIG_IGN)
            stand.remove()


if __name__ == '__main__':
    try:
        sys.exit(0 if main() else 1)
    except (AssertionError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        detail = getattr(error, 'stderr', '') or ''
        sys.exit(f'cluster acceptance failed: {error} {detail[-1500:]}')
