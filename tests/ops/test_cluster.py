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
        self.running = 'gateway\nauth\nhaproxy\npostgres\nchat-postgres\nmedia-postgres\ncalls-postgres\n'
        self.compose_running = self.running

        def record(name, result=None):
            def call(*arguments, **_):
                text = ' '.join(str(a) for a in arguments if isinstance(a, str))
                self.events.append(f'{name} {text}'.rstrip())
                if name == 'compose':
                    if arguments[:2] == ('ps', '--services'):
                        return self.compose_running
                    if arguments[:1] == ('stop',):
                        self.compose_running = ''
                return result
            return call
        for name, result in (('check_images', None), ('stage_base', None), ('pull_images', None),
                             ('data_layer', None), ('render', 'image: x@sha256:1'), ('run', ''),
                             ('copy_from_compose', None), ('application_layer', None), ('internal_ready', None),
                             ('edge_layer', None), ('ready', None), ('kubectl', ''), ('compose', ''), ('unit', None),
                             ('edge_pods', []), ('application_pods', []), ('job_pods', []), ('data_pods', []),
                             ('host_ports_free', True)):
            patcher = mock.patch.object(cluster, name, side_effect=record(name, result))
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)

    def reset(self):
        self.events.clear()
        (self.root / '.env.cluster').unlink(missing_ok=True)
        self.compose_running = self.running

    def test_success_stops_compose_and_marks_before_edge(self):
        marker = self.root / '.env.cluster'
        internal_seen, edge_seen = [], []
        internal, edge = self.internal_ready.side_effect, self.edge_layer.side_effect

        def check_internal(values):
            internal_seen.append(marker.exists())
            return internal(values)

        def check_edge(values):
            edge_seen.append(marker.exists())
            return edge(values)
        self.internal_ready.side_effect, self.edge_layer.side_effect = check_internal, check_edge
        cluster.migrate(self.values)
        self.assertEqual(internal_seen, [False])
        self.assertEqual(edge_seen, [True])
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual(marker.read_text(), 'VAULT_RUNTIME=k3s\n')
        stop = self.events.index('compose stop gateway auth haproxy')
        backup = self.events.index('run')
        self.assertLess(self.events.index('stage_base'), backup)
        self.assertLess(self.events.index('pull_images'), backup)
        self.assertLess(backup, stop)
        self.assertLess(stop, self.events.index('data_layer'))
        self.assertEqual(self.events.count('data_layer'), 1)
        self.assertLess(self.events.index('data_layer'), self.events.index('copy_from_compose'))
        self.assertLess(self.events.index('copy_from_compose'), self.events.index('compose stop'))
        self.assertLess(self.events.index('compose stop'), self.events.index('unit disable --now vault-chat.service'))
        self.assertLess(self.events.index('unit disable --now vault-chat.service'), self.events.index('internal_ready'))
        self.assertLess(self.events.index('internal_ready'), self.events.index('edge_layer'))
        self.assertLess(self.events.index('edge_layer'), self.events.index('ready'))
        self.assertEqual(self.events[-1], 'ready')
        self.assertFalse([event for event in self.events if 'down' in event or 'volume' in event])

    def test_failure_before_marker_returns_to_verified_compose(self):
        for broken in ('data_layer', 'copy_from_compose', 'application_layer', 'internal_ready'):
            for error in (RuntimeError('synthetic'), KeyboardInterrupt(), SystemExit(143)):
                with self.subTest(broken=broken, error=error):
                    self.reset()
                    step = getattr(self, broken)
                    working, step.side_effect = step.side_effect, error
                    with self.assertRaises(type(error)):
                        cluster.migrate(self.values)
                    step.side_effect = working
                    self.assertFalse((self.root / '.env.cluster').exists())
                    self.assertEqual(self.events[-1], 'unit enable vault-chat.service')
                    up = self.events.index('compose up -d --no-build --wait')
                    for layer in ('edge_pods', 'application_pods', 'job_pods', 'data_pods'):
                        self.assertLess(self.events.index(layer), up)
                    self.assertLess(self.events.index('host_ports_free'), up)
                    self.assertFalse([event for event in self.events if event.startswith('edge_layer')])

    def test_failure_writing_marker_returns_to_compose(self):
        with mock.patch.object(cluster, 'write_marker', side_effect=RuntimeError('disk full')):
            with self.assertRaisesRegex(RuntimeError, 'disk full'):
                cluster.migrate(self.values)
        self.assertFalse((self.root / '.env.cluster').exists())
        self.assertIn('compose up -d --no-build --wait', self.events)
        self.assertFalse([event for event in self.events if event.startswith('edge_layer')])

    def test_failure_at_or_after_exposure_never_starts_compose(self):
        for broken in ('edge_layer', 'ready'):
            for error in (RuntimeError('synthetic'), KeyboardInterrupt(), SystemExit(143)):
                with self.subTest(broken=broken, error=error):
                    self.reset()
                    step = getattr(self, broken)
                    working, step.side_effect = step.side_effect, error
                    with self.assertRaisesRegex(RuntimeError, 'scripts/vps.sh up'):
                        cluster.migrate(self.values)
                    step.side_effect = working
                    self.assertTrue((self.root / '.env.cluster').exists())
                    self.assertEqual(self.compose_running, '')
                    self.assertFalse([event for event in self.events if event.startswith(('compose up', 'unit enable'))])
                    self.assertIn('unit disable --now vault-chat.service', self.events)
                    self.assertFalse([event for event in self.events if 'down' in event or 'volume' in event])

    def test_unable_to_remove_edge_fails_closed(self):
        self.internal_ready.side_effect = RuntimeError('not ready')
        self.kubectl.side_effect = RuntimeError('no API server')
        with self.assertRaisesRegex(RuntimeError, 'rollback also failed: refusing to start Compose'):
            cluster.migrate(self.values)
        self.assertFalse((self.root / '.env.cluster').exists())
        self.assertFalse([event for event in self.events if event.startswith(('compose up', 'unit enable'))])

    def test_edge_pods_must_be_gone_before_compose(self):
        self.internal_ready.side_effect = RuntimeError('not ready')
        self.edge_pods.side_effect = lambda: ['pod/haproxy-x']
        with self.assertRaisesRegex(RuntimeError, 'still has Pods'):
            cluster.migrate(self.values)
        self.assertFalse((self.root / '.env.cluster').exists())
        self.assertFalse([event for event in self.events if event.startswith(('compose up', 'unit enable'))])

    def test_ports_must_be_free_before_compose(self):
        self.internal_ready.side_effect = RuntimeError('not ready')
        self.host_ports_free.side_effect = lambda: False
        with self.assertRaisesRegex(RuntimeError, 'still in use'):
            cluster.migrate(self.values)
        self.assertFalse((self.root / '.env.cluster').exists())
        self.assertFalse([event for event in self.events if event.startswith(('compose up', 'unit enable'))])

    def test_application_removal_failure_fails_closed(self):
        marker = self.root / '.env.cluster'
        marker.write_text('VAULT_RUNTIME=k3s\n')
        original = self.kubectl.side_effect
        calls = 0

        def fail_application(*arguments, **options):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError('application delete failed')
            return original(*arguments, **options)
        self.kubectl.side_effect = fail_application
        with self.assertRaisesRegex(RuntimeError, 'application could not be removed'):
            cluster.rollback(self.values, True)
        self.assertTrue(marker.exists())
        self.assertEqual(self.compose_running, self.running)
        self.assertFalse([event for event in self.events if event.startswith(('compose up', 'unit enable'))])
        self.assertNotIn('application_pods', self.events)

    def test_remaining_application_pods_fail_closed(self):
        marker = self.root / '.env.cluster'
        marker.write_text('VAULT_RUNTIME=k3s\n')
        self.application_pods.side_effect = lambda: ['pod/gateway-x']
        with self.assertRaisesRegex(RuntimeError, 'application still has Pods'):
            cluster.rollback(self.values, True)
        self.assertTrue(marker.exists())
        self.assertEqual(self.compose_running, self.running)
        self.assertFalse([event for event in self.events if event.startswith(('compose up', 'unit enable'))])

    def test_remaining_job_or_data_pods_fail_closed(self):
        for layer in ('job_pods', 'data_pods'):
            with self.subTest(layer=layer):
                self.reset()
                marker = self.root / '.env.cluster'
                marker.write_text('VAULT_RUNTIME=k3s\n')
                active = getattr(self, layer)
                original = active.side_effect
                active.side_effect = lambda: ['pod/staged-workload']
                try:
                    with self.assertRaisesRegex(RuntimeError, 'still have Pods'):
                        cluster.rollback(self.values, True)
                finally:
                    active.side_effect = original
                self.assertTrue(marker.exists())
                self.assertFalse([event for event in self.events if event.startswith(('compose up', 'unit enable'))])

    def test_restore_marks_before_exposure(self):
        marker = self.root / '.env.cluster'
        def edge(values):
            self.assertTrue(marker.exists())
            raise RuntimeError('edge failed')
        self.edge_layer.side_effect = edge
        with mock.patch.object(cluster, 'load') as load:
            with self.assertRaisesRegex(RuntimeError, 'edge failed'):
                cluster.restore(self.values, self.root)
            load.assert_called_once()
        self.assertTrue(marker.exists())
        self.assertIn('internal_ready', self.events)
        self.assertNotIn('compose up -d --no-build --wait', self.events)
        with self.assertRaisesRegex(RuntimeError, 'cluster is in use'):
            cluster.restore(self.values, self.root)

    def test_configured_monitoring_refuses_migration_before_cutover(self):
        (self.root / '.env.monitoring').write_text('CHAT_METRICS_SUBNET=172.31.240.0/29\n')
        with self.assertRaisesRegex(RuntimeError, 'monitoring'):
            cluster.migrate(self.values)
        self.assertFalse((self.root / '.env.cluster').exists())
        self.assertEqual(self.compose_running, self.running)
        self.assertEqual(self.events, [])

    def test_automatic_return_to_compose_refuses_marker(self):
        marker = self.root / '.env.cluster'
        marker.write_text('VAULT_RUNTIME=k3s\n')
        with self.assertRaisesRegex(RuntimeError, 'automatic rollback to Compose is disabled'):
            cluster.return_to_compose(self.values)
        self.assertTrue(marker.exists())
        self.assertEqual(self.events, [])

    def test_rollback_lose_changes_verifies_edge_and_enables_compose(self):
        marker = self.root / '.env.cluster'
        marker.write_text('VAULT_RUNTIME=k3s\n')
        cluster.rollback(self.values, True)
        self.assertFalse(marker.exists())
        delete = 'kubectl delete -f - --ignore-not-found --cascade=foreground --timeout=120s'
        self.assertEqual(self.events.count(delete), 4)
        up = self.events.index('compose up -d --no-build --wait')
        self.assertLess(self.events.index('edge_pods'), up)
        self.assertLess(self.events.index('application_pods'), up)
        self.assertLess(self.events.index('job_pods'), up)
        self.assertLess(self.events.index('data_pods'), up)
        self.assertLess(self.events.index('host_ports_free'), up)
        self.assertEqual(self.events[-1], 'unit enable vault-chat.service')
        self.assertFalse([event for event in self.events if 'down' in event or 'volume' in event])

    def test_rollback_fails_closed_when_edge_cannot_be_removed(self):
        marker = self.root / '.env.cluster'
        marker.write_text('VAULT_RUNTIME=k3s\n')
        self.kubectl.side_effect = RuntimeError('no API server')
        with self.assertRaisesRegex(RuntimeError, 'refusing to start Compose'):
            cluster.rollback(self.values, True)
        self.assertTrue(marker.exists())
        self.assertFalse([event for event in self.events if event.startswith(('compose up', 'unit enable'))])
        self.assertFalse([event for event in self.events if 'down' in event or 'volume' in event])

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


class HostPorts(unittest.TestCase):
    HEADER = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.net = Path(temporary.name)
        patcher = mock.patch.object(cluster, 'PROC_NET', self.net)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ('tcp', 'udp', 'tcp6', 'udp6'):
            self.table(name)

    def table(self, name, *rows):
        path = self.net / name
        path.write_text(self.HEADER + ''.join(row + '\n' for row in rows))
        return path

    def row(self, port, state='0A', address='0100007F'):
        return (f'   0: {address}:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 '
                '00000000 0 0 12345 1 0000000000000000 100 0 0 10 0')

    def test_mandatory_tables_fail_closed_when_missing_unreadable_or_malformed(self):
        for name in ('tcp', 'udp'):
            with self.subTest(name=name, problem='missing'):
                path = self.net / name
                path.unlink()
                with self.assertRaisesRegex(RuntimeError, 'missing'):
                    cluster.host_ports_free()
                self.table(name)
            with self.subTest(name=name, problem='unreadable'):
                path = self.net / name
                path.unlink()
                path.mkdir()
                with self.assertRaisesRegex(RuntimeError, 'cannot be read'):
                    cluster.host_ports_free()
                path.rmdir()
                self.table(name)
            for content in ('not a socket table\n', self.HEADER + 'bad line\n',
                            self.HEADER + self.row(443, state='ZZ') + '\n'):
                with self.subTest(name=name, problem='malformed', content=content):
                    (self.net / name).write_text(content)
                    with self.assertRaisesRegex(RuntimeError, 'malformed'):
                        cluster.host_ports_free()
                    self.table(name)

    def test_ipv6_tables_are_optional_only_when_absent(self):
        for name in ('tcp6', 'udp6'):
            (self.net / name).unlink()
        self.assertTrue(cluster.host_ports_free())
        self.table('tcp6')
        self.assertTrue(cluster.host_ports_free())
        self.table('tcp6', 'garbage')
        with self.assertRaisesRegex(RuntimeError, 'malformed'):
            cluster.host_ports_free()
        self.table('tcp6')
        path = self.net / 'udp6'
        path.mkdir()
        with self.assertRaisesRegex(RuntimeError, 'cannot be read'):
            cluster.host_ports_free()
        path.rmdir()
        self.table('udp6')

    def test_occupied_public_ports_are_not_free(self):
        self.table('tcp', self.row(443))
        self.assertFalse(cluster.host_ports_free())
        self.table('tcp')
        self.table('udp', self.row(3478, state='07'))
        self.assertFalse(cluster.host_ports_free())
        self.table('udp')
        self.table('tcp6', self.row(11, state='07', address='0' * 32))
        self.assertTrue(cluster.host_ports_free())
        self.table('tcp6', self.row(443, state='0A', address='0' * 32))
        self.assertFalse(cluster.host_ports_free())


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


class ApplicationMetricsConnectivity(unittest.TestCase):
    @staticmethod
    def documents(*texts):
        return [doc for text in texts for doc in re.split(r'(?m)^---\s*$', text) if doc.strip()]

    def services(self):
        found = {}
        for text in (*FILES.values(), *SHARED.values()):
            for doc in self.documents(text):
                if not re.search(r'(?m)^kind: Service\s*$', doc):
                    continue
                name = re.search(r'metadata: \{name: ([a-z0-9-]+)\}', doc)
                if name:
                    found.setdefault(name[1], []).append(doc)
        return found

    def monitoring_policies(self):
        return [doc for text in FILES.values() for doc in self.documents(text)
                if re.search(r'(?m)^kind: NetworkPolicy\s*$', doc)
                and 'kubernetes.io/metadata.name: vault-chat-monitoring' in doc]

    def test_metrics_services_are_dedicated_private_services(self):
        expected = {
            'auth-metrics': ('auth', 9100, False),
            'chat-metrics': ('chat', 9100, False),
            'media-metrics': ('media', 9100, False),
            'calls-metrics': ('calls', 50056, False),
            'gateway-metrics': ('gateway', 9100, True),
        }
        services = self.services()
        for name, (workload, port, headless) in expected.items():
            with self.subTest(service=name):
                self.assertEqual(len(services[name]), 1)
                doc = services[name][0]
                self.assertIn('type: ClusterIP', doc)
                self.assertIn(f'selector: {{app: {workload}}}', doc)
                self.assertIn(f'ports: [{{port: {port}}}]', doc)
                if headless:
                    self.assertIn('clusterIP: None', doc)
                else:
                    self.assertNotIn('clusterIP:', doc)

    def test_original_rpc_and_gateway_services_are_not_replaced(self):
        services = self.services()
        for name, port in (('auth', 50051), ('chat', 50052), ('media', 50053), ('calls', 50054)):
            with self.subTest(service=name):
                self.assertEqual(len(services[name]), 1)
                doc = services[name][0]
                self.assertIn(f'selector: {{app: {name}}}', doc)
                self.assertIn(f'ports: [{{port: {port}}}]', doc)
        gateway = services['gateway'][0]
        self.assertIn('type: NodePort', gateway)
        self.assertIn('ports: [{port: 8080, nodePort: 30080}]', gateway)
        self.assertIn('value: {clusterIP: None, selector: {app: gateway}, ports: [{port: 8080}]}',
                      FILES['app/kustomization.yaml'])

    def test_application_metrics_listeners_match_service_ports(self):
        for path, variable, value in (
            ('app/auth.yaml', 'AUTH_METRICS_ADDR', '":9100"'),
            ('app/chat.yaml', 'CHAT_METRICS_ADDR', '":9100"'),
            ('app/media.yaml', 'MEDIA_METRICS_ADDR', '":9100"'),
            ('app/gateway.yaml', 'GATEWAY_METRICS_ADDR', '":9100"'),
            ('app/calls.yaml', 'CALLS_METRICS_ADDR', '"0.0.0.0:50056"'),
        ):
            with self.subTest(variable=variable):
                self.assertIn(f'{{name: {variable}, value: {value}}}', FILES[path])
        calls = FILES['app/calls.yaml']
        self.assertIn('{name: CALLS_PRODUCTION, value: "true"}', calls)
        self.assertIn('{name: CALLS_MONITOR_ENABLED, value: "true"}', calls)
        self.assertIn('{name: CALLS_METRICS_ENABLED, value: "true"}', calls)
        kustomization = FILES['app/kustomization.yaml']
        for patch in ('auth.yaml', 'chat.yaml', 'media.yaml', 'gateway.yaml'):
            self.assertIn(f'- path: {patch}', kustomization)

    def test_renderer_targets_match_services_and_probes(self):
        spec = importlib.util.spec_from_file_location('k3s_metrics', ROOT / 'scripts/monitoring/k3s.py')
        k3s = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(k3s)
        services = self.services()
        for job_name, service_name, port in k3s.METRICS_SERVICES:
            with self.subTest(service=service_name):
                self.assertEqual(len(services[service_name]), 1)
                doc = services[service_name][0]
                self.assertIn(f'selector: {{app: {job_name}}}', doc)
                self.assertIn(f'ports: [{{port: {port}}}]', doc)
                if job_name == 'gateway':
                    self.assertIn('clusterIP: None', doc)
        self.assertEqual([target.split('.', 1)[0] for target in k3s.DATA_TCP_TARGETS], [
            'redis', 'auth-postgres', 'chat-postgres', 'media-postgres', 'calls-postgres',
        ])
        for target in k3s.DATA_TCP_TARGETS:
            service, port = target.rsplit(':', 1)
            suffix = '.' + k3s.SERVICE_DOMAIN
            self.assertTrue(service.endswith(suffix), target)
            name = service[:-len(suffix)]
            self.assertEqual(len(services[name]), 1)
            doc = services[name][0]
            self.assertIn(f'selector: {{app: {name}}}', doc)
            self.assertIn(f'ports: [{{port: {port}}}]', doc)

    def test_monitoring_ingress_policies_are_narrow_and_per_destination(self):
        expected = {
            'auth': 9100, 'chat': 9100, 'media': 9100, 'gateway': 9100, 'calls': 50056,
            'minio': 9000, 'redis': 6379, 'auth-postgres': 5432,
            'chat-postgres': 5432, 'media-postgres': 5432, 'calls-postgres': 5432,
        }
        identity = ('from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: '
                    'vault-chat-monitoring}}, podSelector: {matchLabels: {app: monitoring}}}]')
        found = {}
        for doc in self.monitoring_policies():
            selector = re.search(r'(?m)^  podSelector: \{matchLabels: \{app: ([a-z0-9-]+)\}\}$', doc)
            self.assertIsNotNone(selector)
            app = selector[1]
            self.assertNotIn(app, found)
            found[app] = doc
        self.assertEqual(set(found), set(expected))
        for app, port in expected.items():
            with self.subTest(destination=app):
                doc = found[app]
                self.assertIn('policyTypes: [Ingress]', doc)
                self.assertIsNone(re.search(r'(?m)^  egress:', doc))
                self.assertEqual(doc.count(identity), 1)
                self.assertEqual(doc.count('from:'), 1)
                self.assertIn(f'ports: [{{port: {port}}}]', doc)
                self.assertEqual(doc.count('ports:'), 1)

    def test_metrics_ports_are_not_open_to_other_application_pods(self):
        metrics = {'auth': 9100, 'chat': 9100, 'media': 9100, 'gateway': 9100, 'calls': 50056}
        policies = [doc for text in (*FILES.values(), *SHARED.values())
                    for doc in self.documents(text)
                    if re.search(r'(?m)^kind: NetworkPolicy\s*$', doc)]
        for app, port in metrics.items():
            matching = []
            for doc in policies:
                selector = re.search(r'(?m)^  podSelector: \{matchLabels: \{app: ([a-z0-9-]+)\}\}$', doc)
                if selector and selector[1] == app and f'ports: [{{port: {port}}}]' in doc:
                    matching.append(doc)
            with self.subTest(app=app, port=port):
                self.assertEqual(len(matching), 1)
                self.assertIn('kubernetes.io/metadata.name: vault-chat-monitoring', matching[0])
                self.assertIn('podSelector: {matchLabels: {app: monitoring}}', matching[0])


if __name__ == '__main__':
    unittest.main()
