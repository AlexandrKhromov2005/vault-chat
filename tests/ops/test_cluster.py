"""The k3s installation of the VPS without a cluster (docs/cluster.md).

tests/ops/cluster_acceptance.py moves a real stack and is not part of
`xmake ci`; what would lose data, leak a key or open a port is checked here.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('cluster', ROOT / 'scripts/vps/cluster.py')
cluster = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cluster)

VPS = ROOT / 'deployments/k8s/vps'
FILES = {path.relative_to(VPS).as_posix(): path.read_text() for path in VPS.rglob('*') if path.is_file()}
SHARED = {path.relative_to(ROOT / 'deployments/k8s').as_posix(): path.read_text()
          for name in ('data', 'jobs', 'app') for path in (ROOT / 'deployments/k8s' / name).glob('*.yaml')}
VALUES = {key: f'synthetic-{key.lower()}' for key in (
    *(f'{service}_{kind}' for service in ('AUTH', 'CHAT', 'MEDIA', 'CALLS') for kind in ('DB_PASSWORD', 'RUNTIME_DB_PASSWORD')),
    'REDIS_PASSWORD', 'PROFILE_CACHE_PASSWORD', 'S3_ROOT_ACCESS_KEY', 'S3_ROOT_SECRET_KEY', 'S3_ACCESS_KEY', 'S3_SECRET_KEY')}


class Manifests(unittest.TestCase):
    def test_images_are_pinned_or_of_the_release(self):
        for name, text in FILES.items():
            for image in re.findall(r'^\s+image: (\S+)$', text, re.M):
                self.assertRegex(image, r'@sha256:[0-9a-f]{64}$|^vault-chat/calls:k8s-demo$', name)
        # What Compose runs, so that the move changes no version.
        compose = ''.join((ROOT / 'deployments' / name).read_text() for name in ('docker-compose.vps.yml', 'docker-compose.push.yml'))
        for image in re.findall(r'image: (\S+@sha256:\S+)', ''.join(FILES.values())):
            self.assertIn(image, compose)
        built = set(re.findall(r'image: vault-chat/([a-z]+):', ''.join([*FILES.values(), *SHARED.values()])))
        tagged = set(re.findall(r'name: vault-chat/([a-z]+), newTag: RELEASE', ''.join(FILES.values())))
        self.assertEqual(built, tagged)
        self.assertEqual(built, set(cluster.IMAGES))

    def test_only_the_edge_uses_the_host_network(self):
        self.assertEqual(sorted(name for name, text in FILES.items() if 'hostNetwork' in text),
                         ['edge/coturn.yaml', 'edge/haproxy.yaml'])
        for word in ('nodePort', 'hostPort', 'LoadBalancer', 'externalIPs', 'hostPath', 'privileged: true'):
            self.assertFalse([name for name, text in FILES.items() if word in text], word)

    def test_workloads_are_unprivileged_and_limited(self):
        for name, text in FILES.items():
            workloads = len(re.findall(r'^    metadata: \{labels: \{app: ', text, re.M))
            for setting in ('readOnlyRootFilesystem: true', 'allowPrivilegeEscalation: false',
                            'automountServiceAccountToken: false', 'enableServiceLinks: false'):
                self.assertEqual(text.count(setting), workloads, f'{name}: {setting}')
            self.assertEqual(len(re.findall(r'limits: \{.*memory: ', text)), workloads, name)
            if workloads and name != 'edge/haproxy.yaml':
                # The coturn binary does not start without the one it names.
                added = ', add: [NET_BIND_SERVICE]' if name == 'edge/coturn.yaml' else ''
                self.assertEqual(text.count(f'capabilities: {{drop: [ALL]{added}}}'), workloads, name)
                self.assertEqual(text.count('runAsNonRoot: true'), workloads, name)
        self.assertIn('capabilities: {drop: [ALL], add: [NET_BIND_SERVICE, SETGID, SETUID]}', FILES['edge/haproxy.yaml'])
        self.assertRegex(FILES['edge/haproxy.cfg'], r'(?m)^    user haproxy\n    group haproxy$')

    def test_only_the_node_may_send_proxy_headers(self):
        self.assertIn('{op: replace, path: /spec/ingress, value: []}', FILES['base/kustomization.yaml'])
        self.assertIn('value: "10.42.0.1/32,127.0.0.1/32"', FILES['app/gateway.yaml'])
        self.assertNotIn('cluster-cidr', FILES['k3s.yaml'])

    def test_a_policy_is_for_one_direction(self):
        """k3s lets the egress rules of a policy for both admit incoming packets."""
        base = (ROOT / 'deployments/k8s/base/network-policies.yaml').read_text()
        policies = [text for text in re.split(r'(?m)^---$', base + '\n---\n' + FILES['base/network-policies.yaml'])
                    if 'kind: NetworkPolicy' in text]
        both = [re.search(r'name: ([a-z-]+)', text)[1] for text in policies
                if '[Ingress, Egress]' in text or re.search(r'(?m)^  ingress:', text) and re.search(r'(?m)^  egress:', text)]
        self.assertEqual(both, ['default-deny'])
        self.assertIn('''- target: {kind: NetworkPolicy, name: default-deny}
  patch: |-
    - {op: replace, path: /spec/policyTypes, value: [Ingress]}
    - {op: remove, path: /spec/egress}
''', FILES['base/kustomization.yaml'])
        # The removed half is the same, in a policy of its own.
        egress = re.search(r'(?ms)^  egress:\n.*?(?=^---$|\Z)', base)[0]
        self.assertIn('metadata: {name: default-egress, namespace: vault-chat}\nspec:\n  podSelector: {}\n'
                      f'  policyTypes: [Egress]\n{egress}', FILES['base/network-policies.yaml'])

    def test_nothing_on_the_host_can_be_reached_through_turn(self):
        self.assertIn('flannel-backend: host-gw\n', FILES['k3s.yaml'])
        dns = re.search(r'^cluster-dns: (\S+)$', FILES['k3s.yaml'], re.M)[1]
        self.assertEqual(re.findall(r'nameserver .*|parse-resolv-conf', FILES['edge/haproxy.cfg']), [f'nameserver coredns tcp@{dns}:53'])
        self.assertIn("'no-tcp-relay'", (ROOT / 'deployments/turnserver-entrypoint.sh').read_text())
        self.assertIn('disable: [traefik, servicelb]\n', FILES['k3s.yaml'])

    def test_haproxy_keeps_the_limits_of_compose(self):
        """Its memory budget and connection limits are explained once."""
        def limits(text):
            return re.findall(r'^    ((?:maxconn|tune\.|timeout|stick-table|tcp-request|balance|retries|option|http-check).*)$', text, re.M)
        self.assertEqual(limits(FILES['edge/haproxy.cfg']), limits((ROOT / 'deployments/haproxy/haproxy.cfg').read_text()))

    def test_gateway_and_calls_have_the_settings_of_compose(self):
        compose = (ROOT / 'deployments/docker-compose.vps.yml').read_text()
        for service, prefix, files in (('gateway: &gateway', 'GATEWAY_|GOMEMLIMIT', ('app/gateway.yaml',)), ('calls', 'CALLS_', ('app/calls.yaml',)),
                                       ('chat', 'CHAT_', ('app/chat.yaml',))):
            section = compose[compose.index(f'\n  {service}:' if '&' not in service else f'\n  {service}\n'):]
            section = section[section.index('environment:'):section.index('depends_on:')]
            # Settings with a default in Compose are the defaults of the code.
            wanted = {key for key, value in re.findall(rf'^      ((?:{prefix})[A-Z0-9_]*): (.*)$', section, re.M) if ':-' not in value}
            shared = SHARED.get(files[0], '')
            have = set(re.findall(r'name: ([A-Z0-9_]+)\b', FILES[files[0]] + shared))
            self.assertLessEqual(wanted, have, service)

    def test_the_installed_binary_and_the_tested_one_are_the_same_release(self):
        installer = (ROOT / 'scripts/vps/cluster-install.sh').read_text()
        version = re.search(r'^K3S_VERSION=(v[\d.]+)\+(k3s\d)$', installer, re.M)
        self.assertIn(f"K3S_IMAGE = 'rancher/k3s:{version[1]}-{version[2]}@sha256:",
                      (ROOT / 'tests/ops/cluster_acceptance.py').read_text())
        self.assertEqual(len(re.findall(r'sha256=[0-9a-f]{64}', installer)), 2)


class Installation(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ('auth_jwt_private.pem', 'auth_jwt_public.pem', 'turn_secret', 'tls/fullchain.pem', 'tls/privkey.pem',
                     'push/fcm.json', 'rpc-ca/ca.key', 'rpc-ca/ca.pem',
                     *(f'rpc/{service}/{file}' for service in ('auth', 'chat', 'media', 'calls', 'gateway', 'nats')
                       for file in ('ca.pem', 'tls.crt', 'tls.key'))):
            path = self.root / 'secrets' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f'synthetic {name}')
        for name, value in (('ROOT', self.root), ('MARKER', self.root / '.env.cluster')):
            patcher = mock.patch.object(cluster, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        previous = {number: signal.getsignal(number) for number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
        self.addCleanup(lambda: [signal.signal(number, handler) for number, handler in previous.items()])
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def enable_push(self):
        (self.root / '.env.push').write_text('AUTH_PUSH_FCM_CREDENTIALS_FILE=/run/secrets/push/fcm.json\n')


class Secrets(Installation):
    def references(self, *names):
        text = '\n'.join([*(SHARED.values()), *(FILES[name] for name in FILES if name.startswith(names))])
        return (set(re.findall(r'secretKeyRef: \{name: ([\w-]+), key: ([\w-]+)\}', text)), set(re.findall(r'secretName: ([\w-]+)', text)))

    def test_secrets_are_those_the_manifests_use(self):
        self.enable_push()
        data = cluster.secret_data(VALUES)
        keys, mounts = self.references('data', 'jobs', 'app', 'push', 'edge')
        for name, key in keys:
            self.assertIn(key, data['vault-chat', name])
        self.assertEqual({name for name, _ in keys} | mounts, {name for namespace, name in data if namespace == 'vault-chat'})
        self.assertEqual([name for namespace, name in data if namespace == 'vault-chat-edge'], ['turn'])

    def test_the_ca_key_stays_on_the_host_and_push_is_optional(self):
        data = cluster.secret_data(VALUES)
        self.assertFalse([value for keys in data.values() for value in keys.values() if b'rpc-ca' in value])
        self.assertNotIn(('vault-chat', 'push'), data)
        self.assertEqual(cluster.application().name, 'app')
        self.enable_push()
        self.assertEqual(cluster.application().name, 'push')

    def test_a_missing_password_is_an_error(self):
        with self.assertRaisesRegex(RuntimeError, 'REDIS_PASSWORD'):
            cluster.secret_data({**VALUES, 'REDIS_PASSWORD': ''})


class Migration(Installation):
    def setUp(self):
        super().setUp()
        self.events = []
        self.values = {'VAULT_IMAGE_TAG': 'v1', 'PUBLIC_IP': '192.0.2.1'}

        def record(name, result=None):
            def call(*arguments, **_):
                self.events.append(' '.join([name, *(str(a) for a in arguments if isinstance(a, str))]))
                return result
            return call
        running = 'gateway\nauth\nhaproxy\npostgres\nchat-postgres\nmedia-postgres\ncalls-postgres\n'
        for name, result in (('check_images', None), ('data_layer', None), ('render', 'image: x@sha256:1'), ('run', ''),
                             ('copy_from_compose', None), ('application_layer', None), ('edge_layer', None), ('ready', None),
                             ('kubectl', ''), ('compose', running), ('unit', None)):
            patcher = mock.patch.object(cluster, name, side_effect=record(name, result))
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)

    def test_success_stops_compose_and_marks_the_cluster(self):
        cluster.migrate(self.values)
        self.assertEqual((self.root / '.env.cluster').stat().st_mode & 0o777, 0o600)
        stop = self.events.index('compose stop gateway auth haproxy')
        self.assertLess(self.events.index('data_layer'), stop)
        self.assertLess(stop, self.events.index('copy_from_compose'))
        self.assertLess(self.events.index('ready'), self.events.index('compose stop'))
        self.assertEqual(self.events[-1], 'unit disable --now vault-chat.service')
        self.assertFalse([event for event in self.events if 'down' in event or 'volume' in event])

    def test_any_failure_in_the_downtime_returns_to_compose(self):
        for broken in ('copy_from_compose', 'application_layer', 'edge_layer', 'ready'):
            for error in (RuntimeError('synthetic'), KeyboardInterrupt(), SystemExit(143)):
                with self.subTest(broken=broken, error=error):
                    self.events.clear()
                    step = getattr(self, broken)
                    working, step.side_effect = step.side_effect, error
                    with self.assertRaises(type(error)):
                        cluster.migrate(self.values)
                    step.side_effect = working
                    self.assertEqual(self.events[-1], 'compose up -d --no-build --wait')
                    self.assertFalse((self.root / '.env.cluster').exists())

    def test_compose_starts_even_when_the_cluster_is_broken(self):
        self.ready.side_effect = RuntimeError('synthetic')
        self.kubectl.side_effect = RuntimeError('no API server')
        with self.assertRaisesRegex(RuntimeError, 'synthetic'):
            cluster.migrate(self.values)
        self.assertEqual(self.events[-1], 'compose up -d --no-build --wait')

    def test_a_failed_backup_stops_before_the_downtime(self):
        self.run.side_effect = RuntimeError('backup')
        with self.assertRaises(RuntimeError):
            cluster.migrate(self.values)
        self.assertFalse([event for event in self.events if event.startswith('compose stop')])

    def test_refusals(self):
        (self.root / '.env.email').write_text('')
        with self.assertRaisesRegex(RuntimeError, 'mail'):
            cluster.migrate(self.values)
        (self.root / '.env.cluster').write_text('')
        with self.assertRaisesRegex(RuntimeError, 'already runs'):
            cluster.migrate(self.values)
        with self.assertRaisesRegex(RuntimeError, 'in use'):
            cluster.load(None, None)
        with self.assertRaisesRegex(RuntimeError, 'lose-changes'):
            cluster.rollback(self.values, False)
        self.assertEqual(self.events, [])


class Jobs(unittest.TestCase):
    def finish(self, *conditions):
        jobs = {'items': [{'metadata': {'name': f'job-{index}'},
                           'status': {'conditions': [{'type': condition, 'status': 'True'}]} if condition else {}}
                          for index, condition in enumerate(conditions)]}
        with mock.patch.object(cluster, 'kubectl', side_effect=lambda kind, *_, **__: json.dumps(jobs) if kind == 'get' else 'why'), \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            cluster.finish_jobs(timeout=0)
        return stderr

    def test_a_failed_job_is_not_waited_for(self):
        self.finish('Complete', 'Complete')
        with self.assertRaisesRegex(RuntimeError, 'jobs failed: job-1'):
            self.finish(None, 'Failed')
        for unfinished in ((), ('Complete', None)):
            with self.assertRaisesRegex(RuntimeError, 'did not finish'):
                self.finish(*unfinished)

    def test_a_job_is_retried_in_the_same_pod(self):
        self.assertIn('{op: replace, path: /spec/template/spec/restartPolicy, value: OnFailure}', FILES['jobs/kustomization.yaml'])


class Copy(Installation):
    def test_a_different_copy_is_refused(self):
        row = 'public.messages 2 0123\n'
        for there, files, error in ((row, ['0a  ./b', '0c  ./d'], None), ('public.messages 1 4567\n', ['0c  ./d', '0a  ./b'], 'differs'),
                                    ('', ['0c  ./d', '0a  ./b'], 'differs'), (row, ['0c  ./d'], 'attachments differ')):
            with self.subTest(error=error), \
                    mock.patch.object(cluster, 'tools_image', return_value='tools'), \
                    mock.patch.object(cluster, 'run', return_value='0c  ./d\n0a  ./b\n'), \
                    mock.patch.object(cluster, 'load', return_value=files), \
                    mock.patch.object(cluster, 'compose', return_value=row), \
                    mock.patch.object(cluster, 'psql', return_value=there):
                if error:
                    with self.assertRaisesRegex(RuntimeError, error):
                        cluster.copy_from_compose()
                else:
                    cluster.copy_from_compose()

    def test_both_ends_of_a_copy_must_succeed(self):
        cluster.pipe(['echo', 'x'], ['cat'])
        for producer, consumer in ((['false'], ['cat']), (['echo', 'x'], ['false'])):
            with self.assertRaisesRegex(RuntimeError, 'copy failed'):
                cluster.pipe(producer, consumer)


class Backup(unittest.TestCase):
    def test_a_failed_dump_resumes_the_cluster(self):
        """The counterpart of the Compose test in test_vps.py."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil_files = ('encrypted_backup.py', 'backup_config.py')
            (root / 'scripts/vps').mkdir(parents=True)
            for name in shutil_files:
                (root / 'scripts/vps' / name).write_bytes((ROOT / 'scripts/vps' / name).read_bytes())
            (root / 'rclone.conf').write_text('[r]\ntype=sftp\nhost=backup.example\nknown_hosts_file=/dev/null\n')
            (root / 'rclone.conf').chmod(0o600)
            (root / '.env.vps').write_text(f'BACKUP_AGE_RECIPIENT=age1\nBACKUP_REMOTE=r:x\nBACKUP_RCLONE_CONFIG={root}/rclone.conf\n')
            (root / '.env.cluster').write_text('')
            tools = root / 'bin'
            tools.mkdir()
            k3s = ('case "$*" in *"get pods -l"*) printf "containerd://one\\ncontainerd://two\\n";; *pg_dump*) exit 7;; esac\n')
            for name, body in (('id', 'echo 0'), ('age', 'cat >/dev/null'), ('rclone', 'exit 0'), ('docker', 'exit 1'), ('k3s', k3s)):
                (tools / name).write_text(f'#!/bin/sh\necho "{name} $*" >> {root}/trace\n{body}\n')
                (tools / name).chmod(0o755)
            result = subprocess.run([str(ROOT / 'scripts/vps/backup.sh')], capture_output=True, text=True, env={
                'PATH': f'{tools}:{os.environ["PATH"]}', 'VAULT_ROOT': str(root), 'VAULT_BACKUP_ROOT': str(root / 'backups')})
            trace = (root / 'trace').read_text()
            self.assertNotEqual(result.returncode, 0)
            for task in ('one', 'two'):
                self.assertLess(trace.index(f'tasks pause {task}'), trace.index('pg_dump'))
                self.assertGreater(trace.index(f'tasks resume {task}'), trace.index('pg_dump'))
            self.assertNotIn('docker', trace)
            self.assertFalse(list((root / 'backups').glob('*/COMPLETE')))


if __name__ == '__main__':
    unittest.main()
