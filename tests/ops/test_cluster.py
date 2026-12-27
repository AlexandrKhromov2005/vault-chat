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
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('cluster', ROOT / 'scripts/vps/cluster.py')
cluster = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cluster)

VPS = ROOT / 'deployments/k8s/vps'
# The unactivated push-ha experimental overlay has separate focused source
# checks in tests/ops/test_push_ha.py and is not part of the active/standalone
# inventory aggregated here.
FILES = {path.relative_to(VPS).as_posix(): path.read_text()
         for path in VPS.rglob('*') if path.is_file()
         and not path.relative_to(VPS).as_posix().startswith('push-ha/')}
SHARED = {path.relative_to(ROOT / 'deployments/k8s').as_posix(): path.read_text()
          for name in ('data', 'jobs', 'app') for path in (ROOT / 'deployments/k8s' / name).glob('*.yaml')}
VALUES = {key: f'synthetic-{key.lower()}' for key in (
    *(f'{service}_{kind}' for service in ('AUTH', 'CHAT', 'MEDIA', 'CALLS') for kind in ('DB_PASSWORD', 'RUNTIME_DB_PASSWORD', 'DB_MONITOR_PASSWORD')),
    'REDIS_PASSWORD', 'REDIS_METRICS_PASSWORD', 'PROFILE_CACHE_PASSWORD', 'S3_ROOT_ACCESS_KEY',
    'S3_ROOT_SECRET_KEY', 'S3_ACCESS_KEY', 'S3_SECRET_KEY')}
VALUES.update(S3_METRICS_ACCESS_KEY='synthetic-metrics-access-key',
              S3_METRICS_SECRET_KEY='synthetic-metrics-secret-key-0123456789')
MONITORING_PORTS = {
    'PROMETHEUS_PORT': 29090,
    'ALERTMANAGER_PORT': 29093,
    'GRAFANA_PORT': 23000,
    'NODE_EXPORTER_PORT': 29100,
    'BLACKBOX_PORT': 29115,
    'ALERT_JOURNAL_PORT': 29080,
}
MONITORING_ENV = ''.join(f'{key}={value}\n' for key, value in MONITORING_PORTS.items())
REDIS_EXPORTER_IMAGE = (
    'oliver006/redis_exporter:v1.100.0@sha256:'
    '726d1dfe7f19aba7118541081a4991e367f6e6fda012756ab3cea3a3a9852ea9'
)


def redis_deployment(text):
    documents = [doc for doc in re.split(r'(?m)^---\s*$', text) if doc.strip()]
    for doc in documents:
        if (re.search(r'(?m)^kind: Deployment\s*$', doc)
                and re.search(r'(?m)^metadata: \{name: redis\}$', doc)):
            return doc
    raise AssertionError('Redis Deployment not found')


def container_blocks(document):
    section = document.split('      containers:\n', 1)[1]
    next_entry = re.search(r'(?m)^      [^\s-]', section)
    if next_entry is not None:
        section = section[:next_entry.start()]
    blocks = {}
    for chunk in re.split(r'(?m)^      - name: ', section)[1:]:
        name, _, body = chunk.partition('\n')
        blocks[name.strip()] = body
    return blocks


def parse_container(body):
    image = re.search(r'(?m)^        image: (\S+)$', body)
    env = {}
    for name, secret, key in re.findall(
        r'(?m)^        - name: ([A-Z0-9_]+)\n'
        r'          valueFrom: \{secretKeyRef: \{name: ([\w-]+), key: ([\w-]+)\}\}$',
        body,
    ):
        env[name] = {'secret': secret, 'key': key}
    security = {}
    for key in ('runAsNonRoot', 'allowPrivilegeEscalation', 'readOnlyRootFilesystem'):
        match = re.search(rf'(?m)^          {key}: (true|false)$', body)
        if match:
            security[key] = match.group(1) == 'true'
    for key in ('runAsUser', 'runAsGroup'):
        match = re.search(rf'(?m)^          {key}: (\d+)$', body)
        if match:
            security[key] = int(match.group(1))
    if re.search(r'(?m)^          capabilities: \{drop: \[ALL\]\}$', body):
        security['drop'] = ['ALL']
    return {
        'image': image.group(1) if image else None,
        'env': env,
        'ports': tuple(int(port) for port in re.findall(r'containerPort: (\d+)', body)),
        'security': security,
    }


def merged_redis_containers():
    base = redis_deployment((ROOT / 'deployments/k8s/data/redis.yaml').read_text())
    patch = redis_deployment(FILES['data/redis.yaml'])
    merged = {}
    for name, body in container_blocks(base).items():
        data = parse_container(body)
        data['env'] = dict(data['env'])
        data['security'] = dict(data['security'])
        merged[name] = data
    for name, body in container_blocks(patch).items():
        override = parse_container(body)
        target = merged.setdefault(name, {
            'image': None, 'env': {}, 'ports': (), 'security': {},
        })
        if override['image'] is not None:
            target['image'] = override['image']
        target['env'].update(override['env'])
        if override['ports']:
            target['ports'] = override['ports']
        target['security'].update(override['security'])
    return merged, base, patch


class Manifests(unittest.TestCase):
    def test_images_are_pinned_or_of_the_release(self):
        preview_release = 'vault-chat/preview:PREVIEW_RELEASE'
        for name, text in FILES.items():
            for image in re.findall(r'^\s+image: (\S+)$', text, re.M):
                if name == 'preview/workers.yaml':
                    self.assertEqual(image, preview_release, name)
                    continue
                self.assertRegex(image, r'@sha256:[0-9a-f]{64}$|^vault-chat/calls:k8s-demo$', name)
            if 'PREVIEW_RELEASE' in text:
                self.assertEqual(name, 'preview/workers.yaml', 'placeholder only in opt-in preview workers')
        self.assertEqual(
            re.findall(r'^\s+image: (\S+)$', FILES['preview/workers.yaml'], re.M),
            [preview_release, preview_release],
        )
        self.assertNotIn('vault-chat/preview:RELEASE', FILES['preview/workers.yaml'])
        # What Compose runs, so that the move changes no version. The optional
        # NATS exporter sidecar exists only in the pinned push manifest.
        exporter = ('natsio/prometheus-nats-exporter:0.20.2@sha256:'
                    'c623b608e148e31e1c1c878673a197f1828e58ce90de4f01d22f1baa84c8fee9')
        compose = ''.join((ROOT / 'deployments' / name).read_text()
                          for name in ('docker-compose.vps.yml', 'docker-compose.push.yml'))
        compose_images = re.findall(r'(?:image: |x-nats-image: &nats-image )(\S+@sha256:\S+)', compose)
        redis_exporter_locations = []
        postgres_exporter_locations = []
        postgres_exporter = ('quay.io/prometheuscommunity/postgres-exporter:v0.21.1@sha256:'
                             'a88794758ad461c75f3825b51cde4bde730bdff04b3b24d00efe14217e41f615')
        for name, text in FILES.items():
            for image in re.findall(r'image: (\S+@sha256:\S+)', text):
                if image == exporter:
                    self.assertEqual(name, 'push/nats.yaml')
                elif image == REDIS_EXPORTER_IMAGE:
                    redis_exporter_locations.append(name)
                    self.assertEqual(name, 'data/redis.yaml')
                elif image == postgres_exporter:
                    postgres_exporter_locations.append(name)
                else:
                    self.assertIn(image, compose_images)
        self.assertEqual(redis_exporter_locations, ['data/redis.yaml'])
        self.assertCountEqual(postgres_exporter_locations, [f'data/{d}-postgres-exporter.yaml' for d in ('auth', 'chat', 'media', 'calls')])
        release_files = ''.join(text for name, text in FILES.items() if name != 'preview/workers.yaml')
        built = set(re.findall(r'image: vault-chat/([a-z]+):', ''.join([release_files, *SHARED.values()])))
        tagged = set(re.findall(r'name: vault-chat/([a-z]+), newTag: RELEASE', ''.join(FILES.values())))
        self.assertEqual(built, tagged)
        self.assertEqual(built, set(cluster.IMAGES))
        self.assertNotIn('preview', built | tagged | set(cluster.IMAGES))

    def test_only_the_edge_uses_the_host_network(self):
        self.assertEqual(sorted(name for name, text in FILES.items() if 'hostNetwork' in text),
                         ['edge/coturn.yaml', 'edge/haproxy.yaml'])
        for word in ('nodePort', 'hostPort', 'LoadBalancer', 'externalIPs', 'hostPath', 'privileged: true'):
            self.assertFalse([name for name, text in FILES.items() if word in text], word)

    def test_workloads_are_unprivileged_and_limited(self):
        for name, text in FILES.items():
            if name == 'data/redis.yaml':
                # A strategic merge patch; its merged containers are checked separately.
                continue
            workloads = len(re.findall(r'^    metadata: \{labels: \{app: ', text, re.M))
            containers = len(re.findall(r'^        image: \S+', text, re.M))
            # Only NATS adds a pinned exporter sidecar in the same Pod.
            expected_containers = workloads + (1 if name == 'push/nats.yaml' else 0)
            self.assertEqual(containers, expected_containers, name)
            for setting in ('readOnlyRootFilesystem: true', 'allowPrivilegeEscalation: false'):
                self.assertEqual(text.count(setting), containers, f'{name}: {setting}')
            for setting in ('automountServiceAccountToken: false', 'enableServiceLinks: false'):
                self.assertEqual(text.count(setting), workloads, f'{name}: {setting}')
            self.assertEqual(len(re.findall(r'limits: \{.*memory: ', text)), containers, name)
            if workloads and name != 'edge/haproxy.yaml':
                # The coturn binary does not start without the one it names.
                added = ', add: [NET_BIND_SERVICE]' if name == 'edge/coturn.yaml' else ''
                self.assertEqual(text.count(f'capabilities: {{drop: [ALL]{added}}}'), containers, name)
                self.assertEqual(text.count('runAsNonRoot: true'), workloads, name)
        self.assertIn('capabilities: {drop: [ALL], add: [NET_BIND_SERVICE, SETGID, SETUID]}', FILES['edge/haproxy.yaml'])
        self.assertRegex(FILES['edge/haproxy.cfg'], r'(?m)^    user haproxy\n    group haproxy$')

    def test_redis_metrics_patch_renders_isolated_secret_and_restricted_exporter(self):
        kustomization = FILES['data/kustomization.yaml']
        self.assertIn(
            'resources:\n- ../../data\n- calls-postgres.yaml\n- redis-metrics.yaml\n',
            kustomization,
        )
        self.assertIn('patches:\n- path: redis.yaml\n', kustomization)
        merged, base, patch = merged_redis_containers()
        self.assertEqual(set(merged), {'redis', 'redis-exporter'})
        redis = merged['redis']
        exporter = merged['redis-exporter']
        self.assertEqual(
            redis['image'],
            'redis:7-alpine@sha256:'
            '858f009f9709ce576febc734aa78b8f6d624b82571f9ddb6bda4377c833b3499',
        )
        self.assertEqual(exporter['image'], REDIS_EXPORTER_IMAGE)
        self.assertEqual(redis['ports'], (6379,))
        self.assertEqual(exporter['ports'], (9121,))
        self.assertEqual(redis['env'], {
            'REDIS_PASSWORD': {'secret': 'redis', 'key': 'password'},
            'REDIS_METRICS_PASSWORD': {'secret': 'redis-metrics', 'key': 'password'},
        })
        self.assertEqual(exporter['env'], {
            'REDIS_PASSWORD': {'secret': 'redis-metrics', 'key': 'password'},
        })
        self.assertNotEqual(exporter['env']['REDIS_PASSWORD']['secret'], 'redis')
        exporter_patch = container_blocks(patch)['redis-exporter']
        self.assertNotIn('secretKeyRef: {name: redis,', exporter_patch)
        self.assertNotIn('--redis.password', exporter_patch)
        self.assertIn('limits: {cpu: 100m, memory: 64Mi}', exporter_patch)
        self.assertEqual(exporter['security']['runAsNonRoot'], True)
        self.assertEqual(exporter['security']['runAsUser'], 59000)
        self.assertEqual(exporter['security']['runAsGroup'], 59000)
        for name, container in merged.items():
            with self.subTest(container=name):
                self.assertEqual(container['security']['allowPrivilegeEscalation'], False)
                self.assertEqual(container['security']['readOnlyRootFilesystem'], True)
                self.assertEqual(container['security']['drop'], ['ALL'])
        self.assertIn('runAsNonRoot: true', base)
        self.assertIn('seccompProfile: {type: RuntimeDefault}', base)
        base_text = (ROOT / 'deployments/k8s/data/redis.yaml').read_text()
        self.assertNotIn('redis-exporter', base_text)
        self.assertNotIn('REDIS_METRICS_PASSWORD', base_text)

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

    def test_turn_tls_profile_is_render_driven_and_optional(self):
        coturn = FILES['edge/coturn.yaml']
        self.assertIn('- {name: TURN_TLS_ENABLED, value: "@TURN_TLS_ENABLED@"}', coturn)
        self.assertIn('- {name: turn-tls, mountPath: /run/secrets/turn_tls, readOnly: true}', coturn)
        self.assertIn('- {name: turn-tls, secret: {secretName: turn-tls, optional: true, defaultMode: 0440}}', coturn)
        self.assertIn('- {name: CALLS_TURN_URIS, value: "@CALLS_TURN_URIS@"}', FILES['app/calls.yaml'])
        self.assertEqual([name for name, text in FILES.items() if 'secretName: turn-tls' in text],
                         ['edge/coturn.yaml'])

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

    def test_fresh_vps_installer_does_not_install_compose_runtime_or_unit(self):
        installer = (ROOT / 'scripts/vps/install.sh').read_text()
        packages = next(line for line in installer.splitlines() if line.startswith('apt-get install -y '))
        self.assertNotIn('docker-compose', packages)
        units = next(line for line in installer.splitlines() if line.startswith('for name in vault-certbot.service '))
        self.assertNotIn('vault-chat.service', units)
        self.assertIn('vault-chat-backup.service vault-chat-backup.timer', units)
        self.assertNotIn('deployments/vps/*.service', installer)

    def test_current_backup_unit_is_native_k3s(self):
        unit = (ROOT / 'deployments/vps/vault-chat-backup.service').read_text()
        self.assertIn('Requires=k3s.service', unit)
        self.assertIn('After=k3s.service network-online.target', unit)
        self.assertNotIn('docker.service', unit)
        self.assertIn('ExecStart=/opt/vault-chat/scripts/vps.sh backup', unit)

    def test_the_installed_binary_and_the_tested_one_are_the_same_release(self):
        installer = (ROOT / 'scripts/vps/cluster-install.sh').read_text()
        version = re.search(r'^K3S_VERSION=(v[\d.]+)\+(k3s\d)$', installer, re.M)
        self.assertIn(f"K3S_IMAGE = 'rancher/k3s:{version[1]}-{version[2]}@sha256:",
                      (ROOT / 'tests/ops/cluster_acceptance.py').read_text())
        self.assertEqual(len(re.findall(r'sha256=[0-9a-f]{64}', installer)), 2)

    def test_preview_runtime_installation_is_guarded_managed_and_before_restart(self):
        k3s_config = FILES['k3s.yaml']
        self.assertIn('- fail-swap-on=false\n', k3s_config)
        self.assertIn('default NoSwap', k3s_config)
        installer = (ROOT / 'scripts/vps/cluster-install.sh').read_text()
        for required in (
            '/sys/fs/cgroup/cgroup.controllers',
            'cgroup v2 (unified hierarchy) is required',
            'config-v3.toml.tmpl',
            'vault-preview-oci.json',
            '/var/lib/rancher/k3s/agent/etc/containerd',
            'Refusing to overwrite unmanaged file',
            'grep -Fq -- "$marker"',
            'cmp -s -- "$expected" "$path"',
            'mktemp "$dest.XXXXXX"',
            'mv -f -- "$tmp" "$dest"',
            'install_atomic "$containerd_template_src" "$containerd_template" 600',
            'install_atomic "$containerd_spec_src" "$containerd_spec" 600',
        ):
            self.assertIn(required, installer)
        restart = installer.index('systemctl restart k3s.service')
        self.assertLess(
            installer.index('install_atomic "$containerd_template_src"'),
            restart,
        )
        self.assertLess(
            installer.index('install_atomic "$containerd_spec_src"'),
            restart,
        )
        template = FILES['containerd/config-v3.toml.tmpl']
        self.assertIn('Managed by scripts/vps/cluster-install.sh', template)
        spec = json.loads(FILES['containerd/vault-preview-oci.json'])
        self.assertEqual(spec['linux']['resources']['pids']['limit'], 16)
        self.assertEqual(spec['linux']['resources']['memory']['swap'], 201326592)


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
        self.assertIn('turn-tls', mounts)
        mounts.discard('turn-tls')  # Optional EDGE-only profile, absent while disabled.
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
        with self.assertRaisesRegex(RuntimeError, 'REDIS_METRICS_PASSWORD'):
            cluster.secret_data({**VALUES, 'REDIS_METRICS_PASSWORD': ''})

    def test_minio_monitor_secret_is_separate_and_only_job_receives_it(self):
        data = cluster.secret_data(VALUES)
        self.assertEqual(data[('vault-chat', 's3-metrics')], {
            'access-key': VALUES['S3_METRICS_ACCESS_KEY'].encode(),
            'secret-key': VALUES['S3_METRICS_SECRET_KEY'].encode(),
        })
        refs = [name for name, manifest in FILES.items() if 'name: s3-metrics, key:' in manifest]
        self.assertEqual(refs, ['jobs/s3-metrics.yaml'])
        with self.assertRaises(RuntimeError):
            cluster.secret_data({**VALUES, 'S3_METRICS_SECRET_KEY': ''})

    def test_postgres_metrics_secrets_are_domain_specific(self):
        data = cluster.secret_data(VALUES)
        passwords = []
        for domain in ('auth', 'chat', 'media', 'calls'):
            password = VALUES[f'{domain.upper()}_DB_MONITOR_PASSWORD'].encode()
            self.assertEqual(data[('vault-chat', f'{domain}-postgres-metrics')],
                             {'user': b'vaultmetrics', 'password': password})
            self.assertNotEqual(password, VALUES[f'{domain.upper()}_DB_PASSWORD'].encode())
            self.assertNotEqual(password, VALUES[f'{domain.upper()}_RUNTIME_DB_PASSWORD'].encode())
            passwords.append(password)
        self.assertEqual(len(set(passwords)), 4)
        with self.assertRaisesRegex(RuntimeError, 'AUTH_DB_MONITOR_PASSWORD'):
            cluster.secret_data({**VALUES, 'AUTH_DB_MONITOR_PASSWORD': ''})

    def test_redis_metrics_password_is_a_separate_secret(self):
        data = cluster.secret_data(VALUES)
        self.assertEqual(data[('vault-chat', 'redis')], {
            'password': b'synthetic-redis_password',
        })
        self.assertEqual(data[('vault-chat', 'redis-metrics')], {
            'password': b'synthetic-redis_metrics_password',
        })
        self.assertNotEqual(data[('vault-chat', 'redis')]['password'],
                            data[('vault-chat', 'redis-metrics')]['password'])


class TurnTls(Installation):
    IP = '203.0.113.10'

    def values(self, **extra):
        return {**VALUES, 'PUBLIC_IP': self.IP, **extra}

    def render_template(self, values):
        template = FILES['edge/coturn.yaml'] + '\n---\n' + FILES['app/calls.yaml']
        with mock.patch.object(cluster, 'kubectl', return_value=template) as kubectl:
            result = cluster.render(VPS / 'edge', values)
            kubectl.assert_called_once()
        return result

    @staticmethod
    def openssl_result(command, *, returncode=0, stdout=''):
        return subprocess.CompletedProcess([str(part) for part in command], returncode, stdout, '')

    def fake_openssl(self, *, expired=False, san=None, cert_key='same', key_key=None):
        def fake(command, **_options):
            args = [str(part) for part in command]
            if args[:1] != ['openssl']:
                raise AssertionError(f'unexpected command {args[:1]}')
            if '-checkend' in args:
                return self.openssl_result(command, returncode=1 if expired else 0)
            if '-ext' in args:
                return self.openssl_result(command, stdout=(
                    f'X509v3 Subject Alternative Name:\n    IP Address:{self.IP}\n' if san is None else san))
            if '-pubkey' in args:
                return self.openssl_result(command, stdout=f'-----BEGIN PUBLIC KEY-----\n{cert_key}\n')
            if args[:2] == ['openssl', 'pkey']:
                return self.openssl_result(command, stdout=f'-----BEGIN PUBLIC KEY-----\n{key_key or cert_key}\n')
            raise AssertionError(f'unexpected openssl arguments: {args}')
        return fake

    def test_render_defaults_false_and_keeps_only_plain_turn(self):
        for values in (
                {'PUBLIC_IP': self.IP, 'VAULT_IMAGE_TAG': 'v1'},
                {'PUBLIC_IP': self.IP, 'VAULT_IMAGE_TAG': 'v1', 'TURN_TLS_ENABLED': 'false'}):
            with self.subTest(values=values):
                rendered = self.render_template(values)
                self.assertIn('{name: TURN_TLS_ENABLED, value: "false"}', rendered)
                self.assertIn(f'CALLS_TURN_URIS, value: "turn:{self.IP}:3478?transport=udp,'
                              f'turn:{self.IP}:3478?transport=tcp"', rendered)
                self.assertNotIn(f'turns:{self.IP}', rendered)
                self.assertNotIn('@TURN_TLS_ENABLED@', rendered)
                self.assertNotIn('@CALLS_TURN_URIS@', rendered)

    def test_render_enabled_adds_tcp_tls_uri_and_retains_plain_turn(self):
        rendered = self.render_template({
            'PUBLIC_IP': self.IP, 'VAULT_IMAGE_TAG': 'v1', 'TURN_TLS_ENABLED': 'true'})
        self.assertIn('{name: TURN_TLS_ENABLED, value: "true"}', rendered)
        self.assertIn(f'CALLS_TURN_URIS, value: "turn:{self.IP}:3478?transport=udp,'
                      f'turn:{self.IP}:3478?transport=tcp,turns:{self.IP}:5349?transport=tcp"', rendered)

    def test_render_strict_toggle_and_ip_validation(self):
        template = '@TURN_TLS_ENABLED@ @CALLS_TURN_URIS@ @PUBLIC_IP@'
        for bad in ('', '1', 'yes', 'TRUE', ' true', 'False', None):
            values = {'PUBLIC_IP': self.IP, 'VAULT_IMAGE_TAG': 'v1', 'TURN_TLS_ENABLED': bad}
            with self.subTest(toggle=bad), mock.patch.object(cluster, 'kubectl', return_value=template) as kubectl:
                with self.assertRaisesRegex(RuntimeError, 'TURN_TLS_ENABLED must be true or false'):
                    cluster.render(VPS / 'edge', values)
                kubectl.assert_not_called()
        for bad in ('', 'example.com', '203.0.113.10,evil', '203.0.113.999'):
            values = {'PUBLIC_IP': bad, 'VAULT_IMAGE_TAG': 'v1'}
            with self.subTest(ip=bad), mock.patch.object(cluster, 'kubectl', return_value=template) as kubectl:
                with self.assertRaisesRegex(RuntimeError, 'PUBLIC_IP must be an IPv4 address'):
                    cluster.render(VPS / 'edge', values)
                kubectl.assert_not_called()

    def test_secret_data_default_disabled_has_no_turn_tls_or_validation(self):
        def forbidden(*_args, **_options):
            raise AssertionError('openssl must not run while TURN_TLS_ENABLED is off')
        for extra in ({}, {'TURN_TLS_ENABLED': 'false'}):
            with self.subTest(extra=extra), mock.patch.object(cluster.subprocess, 'run', side_effect=forbidden):
                data = cluster.secret_data({**VALUES, **extra})
                self.assertNotIn(('vault-chat', 'turn-tls'), data)
                self.assertNotIn(('vault-chat-edge', 'turn-tls'), data)

    def test_secret_data_enabled_adds_edge_only_turn_tls_pair(self):
        with mock.patch.object(cluster.subprocess, 'run') as forbidden:
            baseline = cluster.secret_data(self.values(TURN_TLS_ENABLED='false'))
        forbidden.assert_not_called()
        with mock.patch.object(cluster.subprocess, 'run', side_effect=self.fake_openssl()) as openssl:
            data = cluster.secret_data(self.values(TURN_TLS_ENABLED='true'))
        self.assertEqual(openssl.call_count, 4)
        self.assertEqual(set(data) - set(baseline), {('vault-chat-edge', 'turn-tls')})
        self.assertEqual(data['vault-chat-edge', 'turn-tls'], {
            'tls.crt': (self.root / 'secrets/tls/fullchain.pem').read_bytes(),
            'tls.key': (self.root / 'secrets/tls/privkey.pem').read_bytes(),
        })

    def test_secret_data_rejects_invalid_toggle_without_subprocess(self):
        with mock.patch.object(cluster.subprocess, 'run') as openssl:
            with self.assertRaisesRegex(RuntimeError, 'TURN_TLS_ENABLED must be true or false'):
                cluster.secret_data(self.values(TURN_TLS_ENABLED='yes'))
        openssl.assert_not_called()

    def test_turn_tls_certificate_validation_rejects_expired_wrong_san_and_key_mismatch(self):
        cert = self.root / 'secrets/tls/fullchain.pem'
        key = self.root / 'secrets/tls/privkey.pem'
        cases = (
            ('expired', self.fake_openssl(expired=True), 'unexpired'),
            ('IP prefix not exact', self.fake_openssl(
                san='X509v3 Subject Alternative Name:\n    IP Address:203.0.113.100\n'), 'IP SAN'),
            ('DNS only', self.fake_openssl(
                san=f'X509v3 Subject Alternative Name:\n    DNS:{self.IP}\n'), 'IP SAN'),
            ('key mismatch', self.fake_openssl(cert_key='cert-key', key_key='other-key'), 'private key'),
        )
        for name, fake, expected in cases:
            with self.subTest(name=name), mock.patch.object(cluster.subprocess, 'run', side_effect=fake):
                with self.assertRaisesRegex(RuntimeError, expected):
                    cluster.validate_turn_tls_certificate(cert, key, self.IP)

    def test_turn_tls_certificate_validation_requires_files_and_hides_key_material(self):
        cert = self.root / 'secrets/tls/fullchain.pem'
        key = self.root / 'secrets/tls/privkey.pem'
        key.unlink()
        with mock.patch.object(cluster.subprocess, 'run') as openssl:
            with self.assertRaisesRegex(RuntimeError, 'secrets/tls'):
                cluster.validate_turn_tls_certificate(cert, key, self.IP)
        openssl.assert_not_called()
        key.write_text('synthetic-sentinel-private-key')
        sentinel = 'synthetic-sentinel-cert-public'
        fake = self.fake_openssl(cert_key=sentinel, key_key='different')
        with mock.patch.object(cluster.subprocess, 'run', side_effect=fake):
            with self.assertRaises(RuntimeError) as caught:
                cluster.validate_turn_tls_certificate(cert, key, self.IP)
        self.assertNotIn(sentinel, str(caught.exception))

    def test_tls_renewal_updates_turn_tls_and_restarts_coturn_only_when_enabled(self):
        for toggle, expected_apply, expected_restarts in (
                (None, 'gateway-tls', [mock.call('gateway')]),
                ('false', 'gateway-tls', [mock.call('gateway')]),
                ('true', ('gateway-tls', 'turn-tls'),
                 [mock.call('gateway'), mock.call('coturn', namespace=cluster.EDGE)])):
            values = self.values(**({} if toggle is None else {'TURN_TLS_ENABLED': toggle}))
            with self.subTest(toggle=toggle), \
                    mock.patch.object(cluster, 'apply_secrets') as apply_secrets, \
                    mock.patch.object(cluster, 'restart') as restart, \
                    mock.patch.object(cluster, 'ready') as ready:
                cluster.renew_tls(values)
                apply_secrets.assert_called_once_with(values, only=expected_apply)
                self.assertEqual(restart.call_args_list, expected_restarts)
                ready.assert_called_once_with(values)

    def test_tls_renewal_fails_closed_when_coturn_restart_fails(self):
        values = self.values(TURN_TLS_ENABLED='true')
        with mock.patch.object(cluster, 'apply_secrets'), \
                mock.patch.object(cluster, 'restart', side_effect=[None, RuntimeError('synthetic')]), \
                mock.patch.object(cluster, 'ready') as ready:
            with self.assertRaisesRegex(RuntimeError, 'coturn restart failed'):
                cluster.renew_tls(values)
            ready.assert_not_called()

    def test_apply_secrets_selects_gateway_tls_and_edge_turn_tls(self):
        captured = []
        with mock.patch.object(cluster.subprocess, 'run', side_effect=self.fake_openssl()), \
                mock.patch.object(cluster, 'apply', side_effect=captured.append):
            cluster.apply_secrets(self.values(TURN_TLS_ENABLED='true'), only=('gateway-tls', 'turn-tls'))
        items = json.loads(captured[0])['items']
        self.assertEqual([(item['metadata']['namespace'], item['metadata']['name']) for item in items],
                         [('vault-chat', 'gateway-tls'), ('vault-chat-edge', 'turn-tls')])
        self.assertEqual(set(items[1]['data']), {'tls.crt', 'tls.key'})


class MigrationFixture(Installation):
    def setUp(self):
        super().setUp()
        self.events = []
        self.values = {'VAULT_IMAGE_TAG': 'v1', 'PUBLIC_IP': '192.0.2.1'}
        self.running = 'gateway\nauth\nhaproxy\npostgres\nchat-postgres\nmedia-postgres\ncalls-postgres\n'
        self.configured = (
            'gateway\ngateway-2\nauth\nchat\nmedia\ncalls\nhaproxy\npostgres\nchat-postgres\nmedia-postgres\n'
            'calls-postgres\nredis\nprofile-cache\nminio\nauth-migrate\nchat-migrate\nmedia-migrate\ncalls-migrate\n'
            's3-init\ncoturn\n')
        self.compose_running = self.running
        self.compose_configured = self.configured

        def record(name, result=None):
            def call(*arguments, **_):
                text = ' '.join(str(a) for a in arguments if isinstance(a, str))
                self.events.append(f'{name} {text}'.rstrip())
                if name == 'compose':
                    if arguments[:2] == ('ps', '--services'):
                        return self.compose_running
                    if arguments[:2] == ('config', '--services'):
                        return self.compose_configured
                    if arguments[:1] == ('stop',):
                        self.compose_running = ''
                return result
            return call
        for name, result in (('check_images', None), ('stage_base', None), ('pull_images', None),
                             ('data_layer', None), ('render', 'image: x@sha256:1'), ('run', ''),
                             ('copy_from_compose', None), ('application_layer', None), ('internal_ready', None),
                             ('edge_layer', None), ('ready', None), ('kubectl', ''), ('compose', ''), ('unit', None),
                             ('edge_pods', []), ('application_pods', []), ('job_pods', []), ('data_pods', []),
                             ('host_ports_free', True), ('private_edge_ports_free', True)):
            patcher = mock.patch.object(cluster, name, side_effect=record(name, result))
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)

    def reset(self):
        self.events.clear()
        (self.root / '.env.cluster').unlink(missing_ok=True)
        self.compose_running = self.running
        self.compose_configured = self.configured



class Migration(MigrationFixture):
    def test_active_cnpg_up_uses_only_guarded_plan_and_orders_mutations(self):
        (self.root / '.env.cluster').write_text('VAULT_RUNTIME=k3s\n')
        plan = {'apply': {'data': 'filtered data', 'app': 'filtered app', 'jobs': 'filtered jobs'}}
        with mock.patch.object(cluster, '_active_cnpg_plan', return_value=plan) as selected:
            cluster.up(self.values)
        selected.assert_called_once_with(self.values, None)
        self.data_layer.assert_called_once_with(self.values, plan=plan)
        self.application_layer.assert_called_once_with(self.values, plan=plan)
        self.assertLess(self.events.index('data_layer'), self.events.index('application_layer'))
        self.assertLess(self.events.index('application_layer'), self.events.index('edge_layer'))

    def test_active_cnpg_guard_failure_refuses_any_reconcile(self):
        (self.root / '.env.cluster').write_text('VAULT_RUNTIME=k3s\n')
        with mock.patch.object(cluster, '_active_cnpg_plan', side_effect=RuntimeError('CNPG guard failed')):
            with self.assertRaisesRegex(RuntimeError, 'guard failed'):
                cluster.up(self.values)
        self.data_layer.assert_not_called()
        self.application_layer.assert_not_called()
        self.edge_layer.assert_not_called()

    def test_pending_cnpg_blocks_up_restart_and_legacy_load(self):
        journal = self.root / '.env.cnpg-transition'
        for kind in ('malformed', 'dangling-symlink'):
            with self.subTest(kind=kind):
                if kind == 'malformed':
                    journal.write_text('broken')
                else:
                    journal.symlink_to(self.root / 'absent')
                try:
                    for command, args in ((cluster.up, (self.values,)),
                                          (cluster.restart_cluster, (self.values,)),
                                          (cluster.load, (None, None))):
                        with self.assertRaisesRegex(RuntimeError, 'CNPG transition pending'):
                            command(*args)
                    self.data_layer.assert_not_called()
                    self.application_layer.assert_not_called()
                    self.kubectl.assert_not_called()
                finally:
                    journal.unlink()

    def test_active_cnpg_legacy_data_load_is_refused_before_mutation(self):
        with mock.patch.object(cluster, '_active_cnpg', return_value=object()):
            with self.assertRaisesRegex(RuntimeError, 'refusing singleton or Compose fallback'):
                cluster.load(None, None)
        self.kubectl.assert_not_called()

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

    def assert_migration_refused_without_mutation(self, error):
        with self.assertRaisesRegex(RuntimeError, error):
            cluster.migrate(self.values)
        self.assertFalse((self.root / '.env.cluster').exists())
        self.assertFalse([event for event in self.events if event.startswith(
            ('stage_base', 'pull_images', 'run ', 'compose stop', 'data_layer', 'copy_from_compose'))])
        self.assertNotIn('compose up -d --no-build --wait', self.events)

    def test_running_unknown_service_is_refused_without_mutation(self):
        self.compose_running = self.running + 'stray-worker\n'
        self.assert_migration_refused_without_mutation(
            'not in the current Compose configuration.*stray-worker')
        self.assertEqual(self.compose_running, self.running + 'stray-worker\n')

    def test_running_configured_but_unsupported_service_is_refused(self):
        self.compose_running = self.running + 'extra-configured-service\n'
        self.compose_configured = self.configured + 'extra-configured-service\n'
        self.assert_migration_refused_without_mutation(
            'no verified k3s counterpart.*extra-configured-service')

    def test_live_preview_workers_are_refused_when_orphaned_or_configured(self):
        for configured in (False, True):
            with self.subTest(configured=configured):
                self.reset()
                self.compose_running = self.running + 'media-preview-1\nmedia-preview-2\n'
                if configured:
                    self.compose_configured = self.configured + 'media-preview-1\nmedia-preview-2\n'
                self.assert_migration_refused_without_mutation(
                    r'preview workers are running \(media-preview-1, media-preview-2\)')
                self.assertEqual(self.compose_running, self.running + 'media-preview-1\nmedia-preview-2\n')

    def test_explicit_preview_preflight_stages_before_stop_and_starts_before_application(self):
        for enabled in (False, True):
            with self.subTest(media_enabled=enabled):
                self.reset()
                (self.root / '.env.preview').write_text(
                    f'PREVIEW_IMAGE_TAG=v1\nPREVIEW_MEDIA_ENABLED={int(enabled)}\n')
                self.compose_running = self.running + 'media-preview-1\nmedia-preview-2\n'
                self.compose_configured = self.configured + 'media-preview-1\nmedia-preview-2\n'
                cfg = cluster.preview.PreviewConfig('v1', enabled)
                self.assertEqual(cluster.application().name, 'app-preview' if enabled else 'app')
                def start(config, image):
                    self.assertEqual(config, cfg)
                    self.assertEqual(image, 'verified')
                    self.assertEqual(self.compose_running, '')
                    self.events.append('preview start')
                with mock.patch.object(cluster, 'preflight_preview', side_effect=lambda: (
                        self.events.append('preview preflight') or cfg)), \
                     mock.patch.object(cluster, 'stage_preview_layer', side_effect=lambda _: (
                        self.events.append('preview stage') or 'verified')), \
                     mock.patch.object(cluster, 'start_preview_layer', side_effect=start):
                    cluster.migrate(self.values)
                self.assertLess(self.events.index('preview preflight'), self.events.index('stage_base'))
                self.assertLess(self.events.index('preview stage'), self.events.index('run'))
                self.assertLess(self.events.index('compose stop'), self.events.index('preview start'))
                self.assertLess(self.events.index('preview start'), self.events.index('application_layer'))
                self.assertLess(self.events.index('preview start'), self.events.index('edge_layer'))

    def test_preview_preflight_failure_and_existing_pods_abort_before_cutover(self):
        (self.root / '.env.preview').write_text('PREVIEW_IMAGE_TAG=v1\nPREVIEW_MEDIA_ENABLED=0\n')
        self.compose_running = self.running + 'media-preview-1\nmedia-preview-2\n'
        self.compose_configured = self.configured + 'media-preview-1\nmedia-preview-2\n'
        with mock.patch.object(cluster, 'preflight_preview', side_effect=RuntimeError('preview refused')):
            self.assert_migration_refused_without_mutation('preview refused')
        self.events.clear()
        with mock.patch.object(cluster, 'preflight_preview', return_value=cluster.preview.PreviewConfig('v1', False)), \
             mock.patch.object(cluster, 'preview_workloads', return_value=['pod/existing']):
            with self.assertRaisesRegex(RuntimeError, 'already exist'):
                cluster.migrate(self.values)
        self.assertNotIn('compose stop', self.events)
        self.assertFalse((self.root / '.env.cluster').exists())

    def test_failed_or_empty_compose_config_is_refused_without_mutation(self):
        original = self.compose.side_effect

        def fail_config(*arguments, **options):
            if arguments[:1] == ('config',):
                raise RuntimeError('compose config failed')
            return original(*arguments, **options)
        self.compose.side_effect = fail_config
        self.assert_migration_refused_without_mutation('could not read the current Compose configuration')
        self.compose.side_effect = original
        self.events.clear()
        self.compose_configured = ''
        self.assert_migration_refused_without_mutation('lists no services')
        self.assertEqual(self.compose_running, self.running)

    def test_valid_stack_with_extra_configured_services_still_migrates(self):
        self.compose_configured += 'extra-configured-service\n'
        cluster.migrate(self.values)
        self.assertEqual(self.compose_running, '')
        self.assertTrue((self.root / '.env.cluster').exists())
        self.assertIn('compose stop gateway auth haproxy', self.events)
        self.assertFalse([event for event in self.events if event in (
            'preflight', 'start_cluster', 'monitoring_check post_edge=True')])

    def test_up_without_monitoring_keeps_the_plain_stack_path(self):
        (self.root / '.env.cluster').write_text('VAULT_RUNTIME=k3s\n')
        cluster.up(self.values)
        for event in ('check_images v1', 'data_layer', 'application_layer', 'edge_layer', 'ready'):
            self.assertIn(event, self.events)
        self.assertLess(self.events.index('data_layer'), self.events.index('application_layer'))
        self.assertLess(self.events.index('application_layer'), self.events.index('edge_layer'))
        self.assertLess(self.events.index('edge_layer'), self.events.index('ready'))
        self.assertFalse([event for event in self.events if event in (
            'preflight', 'start_cluster', 'monitoring_check post_edge=True') or event.startswith('run install')])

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
        with self.assertRaisesRegex(RuntimeError, 'still in use') as caught:
            cluster.migrate(self.values)
        self.assertIn('5349/tcp', str(caught.exception))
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
        with mock.patch.object(cluster, 'load') as load, \
                mock.patch.object(cluster, 'require_fresh_restore_target') as fresh, \
                mock.patch.object(cluster, 'reconcile_postgres_metrics'):
            with self.assertRaisesRegex(RuntimeError, 'edge failed'):
                cluster.restore(self.values, self.root)
            load.assert_called_once()
            fresh.assert_called_once()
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

    def test_monitored_restore_validates_before_data_and_installs_after_edge(self):
        (self.root / '.env.monitoring').write_text('PROMETHEUS_PORT=9090\n')
        marker = self.root / '.env.cluster'
        def install(values):
            self.assertTrue(marker.exists())
            self.events.append('monitoring_install')
        with mock.patch.object(cluster, 'require_fresh_restore_target') as fresh, \
                mock.patch.object(cluster, 'validate_restored_monitoring',
                                  side_effect=lambda *a: self.events.append('monitoring_validate')), \
                mock.patch.object(cluster.k3s_transition, 'preflight',
                                  side_effect=lambda *a, **kw: self.events.append('monitoring_preflight')), \
                mock.patch.object(cluster, 'load', side_effect=lambda *a: self.events.append('load')), \
                mock.patch.object(cluster, 'reconcile_postgres_metrics',
                                  side_effect=lambda *a: self.events.append('reconcile_roles')), \
                mock.patch.object(cluster, 'monitoring_install', side_effect=install):
            cluster.restore(self.values, self.root)
            fresh.assert_called_once()
        for left, right in zip(('monitoring_validate', 'monitoring_preflight', 'data_layer', 'load',
                                 'reconcile_roles', 'application_layer', 'internal_ready', 'edge_layer', 'ready'),
                                ('monitoring_preflight', 'data_layer', 'load', 'reconcile_roles',
                                 'application_layer', 'internal_ready', 'edge_layer', 'ready', 'monitoring_install')):
            self.assertLess(self.events.index(left), self.events.index(right))
        self.assertFalse(any(event.startswith('compose up') for event in self.events))

    def test_monitored_restore_preflight_failure_does_not_touch_data(self):
        (self.root / '.env.monitoring').write_text('PROMETHEUS_PORT=9090\n')
        with mock.patch.object(cluster, 'require_fresh_restore_target'), \
                mock.patch.object(cluster, 'validate_restored_monitoring', side_effect=RuntimeError('invalid credential')):
            with self.assertRaisesRegex(RuntimeError, 'invalid credential'):
                cluster.restore(self.values, self.root)
        self.assertFalse((self.root / '.env.cluster').exists())
        self.assertNotIn('data_layer', self.events)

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


class FreshMonitoringInstall(Installation):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(cluster, 'legacy_docker_available', return_value=True))
        (self.root / '.env.vps').write_text('PUBLIC_IP=192.0.2.1\n')
        (self.root / '.env.cluster').write_text('VAULT_RUNTIME=k3s\n')
        self.events = []
        self.running = ''
        self.forward = 'LoadState=not-found\nActiveState=inactive\n'
        self.ports_available = True
        self.fail_legacy = None
        def run(command, **_):
            command = tuple(str(part) for part in command)
            self.events.append(command)
            if command[:2] == ('docker', 'ps'):
                return self.running
            if command[:2] == ('systemctl', 'show'):
                return self.forward
            return ''
        def guard(name):
            self.events.append(('guard', name))
            if self.fail_legacy == name:
                raise RuntimeError('legacy service active')
        for name, effect in (
                ('require_standard_monitor_root', lambda: self.events.append(('standard',))),
                ('require_initialized_k3s', lambda: self.events.append(('k3s',))),
                ('require_legacy_service_stopped', lambda: self.events.append(('legacy-app',))),
                ('require_legacy_containers_stopped', lambda: self.events.append(('legacy-app-containers',))),
                ('require_legacy_unit_stopped', guard), ('run', run),
                ('ports_free', lambda: self.ports_available),
                ('monitoring_up', lambda values: self.events.append(('monitoring_up', values['PUBLIC_IP']))),
                ('unit', lambda *args: self.events.append(('unit', *args)))):
            self.enterContext(mock.patch.object(cluster, name, side_effect=effect))

    def test_fresh_install_creates_credentials_and_only_k3s_units(self):
        values = {'PUBLIC_IP': '192.0.2.1'}
        cluster.monitoring_install(values)
        env = self.root / '.env.monitoring'
        password = self.root / 'secrets/grafana_admin_password'
        self.assertEqual(env.stat().st_mode & 0o777, 0o600)
        self.assertEqual(password.stat().st_mode & 0o777, 0o600)
        initial = password.read_bytes()
        self.assertGreater(len(initial), 32)
        self.assertLess(self.events.index(('monitoring_up', '192.0.2.1')),
                        self.events.index(('unit', 'enable', '--now', 'vault-operations.timer')))
        self.assertFalse(any('compose' in e or 'vault-monitoring.service' in e and e[0] == 'install' for e in self.events))
        self.assertFalse((self.root / 'deployments/monitoring/runtime').exists())
        self.forward = 'LoadState=loaded\nActiveState=active\n'
        self.ports_available = False  # Existing owned port-forward.
        cluster.monitoring_install(values)
        self.assertEqual(password.read_bytes(), initial)

    def test_refuses_legacy_active_or_busy_ports_before_creating_credentials(self):
        for failure in ('legacy', 'containers', 'ports', 'unknown-forward'):
            with self.subTest(failure=failure):
                self.fail_legacy = 'vault-monitoring.service' if failure == 'legacy' else None
                self.running = 'synthetic-legacy-monitor\n' if failure == 'containers' else ''
                self.ports_available = failure != 'ports'
                self.forward = '' if failure == 'unknown-forward' else 'LoadState=not-found\nActiveState=inactive\n'
                self.events.clear()
                with self.assertRaises(RuntimeError):
                    cluster.monitoring_install({'PUBLIC_IP': '192.0.2.1'})
                self.assertFalse((self.root / '.env.monitoring').exists())
                self.assertFalse(any(e[0] in ('monitoring_up', 'install') for e in self.events))

    def test_refuses_invalid_marker_and_symlink_config(self):
        marker = self.root / '.env.cluster'
        marker.write_text('invalid\n')
        with self.assertRaisesRegex(RuntimeError, 'valid k3s marker'):
            cluster.monitoring_install({'PUBLIC_IP': '192.0.2.1'})
        marker.write_text('VAULT_RUNTIME=k3s\n')
        (self.root / '.env.monitoring').symlink_to(self.root / '.env.vps')
        with self.assertRaisesRegex(RuntimeError, 'unsafe monitoring configuration'):
            cluster.monitoring_install({'PUBLIC_IP': '192.0.2.1'})
        self.assertFalse(any(e[0] in ('monitoring_up', 'install') for e in self.events))


class Bootstrap(Installation):
    """Fresh-install marker ordering and refusal behavior of cluster bootstrap."""

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(cluster, 'legacy_docker_available', return_value=True))
        self.events = []
        self.values = {'VAULT_IMAGE_TAG': 'v1', 'PUBLIC_IP': '192.0.2.1'}
        self.containers = ''
        self.volumes = ''
        self.running_containers = ''
        self.service_status = 'LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n'
        self.k3s_ready = True
        self.namespaces = ''
        self.claims = ''
        self.persistent_volumes = ''
        self.image_error = None
        self.up_error = None
        self.public_ports_free = True
        self.private_ports_free = True
        self.original_marker = cluster.write_marker

        def run(command, **_):
            text = ' '.join(str(part) for part in command)
            if command[:1] == ['docker']:
                if command[1:2] == ['ps']:
                    if '-a' in command:
                        self.events.append('docker ps')
                        return self.containers
                    self.events.append('docker ps running')
                    return self.running_containers
                if command[1:3] == ['volume', 'ls']:
                    self.events.append('docker volume ls')
                    return self.volumes
            if command[:1] == ['systemctl']:
                self.events.append('systemctl ' + ' '.join(str(part) for part in command[1:]))
                if command[1:2] == ['show']:
                    return self.service_status
                return ''
            self.events.append('run ' + text)
            return ''

        def kubectl(*arguments, **options):
            self.events.append('kubectl ' + ' '.join(map(str, arguments)))
            if arguments[:2] == ('get', 'node'):
                if not self.k3s_ready:
                    raise RuntimeError('connection refused')
                return 'node/vault-chat'
            if arguments[:2] == ('get', 'namespace'):
                return self.namespaces
            if arguments[:2] == ('get', 'pvc'):
                return self.claims
            if arguments[:2] == ('get', 'pv'):
                return self.persistent_volumes
            return ''

        def check_images(tag):
            self.events.append(f'check_images {tag}')
            if self.image_error is not None:
                raise self.image_error

        def write_marker():
            self.events.append('write_marker')
            self.original_marker()

        def up(values):
            self.events.append(f'up marker={self.marker().exists()}')
            if self.up_error is not None:
                raise self.up_error

        def record(name):
            def call(*arguments, **options):
                self.events.append(name + (' ' + ' '.join(str(a) for a in arguments) if arguments else ''))
                return ''
            return call

        for name, value in (
            ('run', run), ('kubectl', kubectl), ('check_images', check_images),
            ('write_marker', write_marker), ('up', up), ('compose', record('compose')),
            ('unit', record('unit')),
            ('host_ports_free', lambda: self.public_ports_free),
            ('private_edge_ports_free', lambda: self.private_ports_free),
        ):
            patcher = mock.patch.object(cluster, name, side_effect=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def marker(self):
        return self.root / '.env.cluster'

    def test_fresh_restore_refuses_existing_data_ports_and_marker(self):
        for attribute, bad in (('namespaces', 'namespace/vault-chat-monitoring'),
                               ('claims', 'persistentvolumeclaim/old'),
                               ('persistent_volumes', 'persistentvolume/retained'),
                               ('containers', 'old-container'), ('volumes', 'old-volume'),
                               ('public_ports_free', False), ('private_ports_free', False),
                               ('k3s_ready', False)):
            with self.subTest(attribute=attribute):
                old = getattr(self, attribute)
                setattr(self, attribute, bad)
                try:
                    with self.assertRaises(RuntimeError):
                        cluster.require_fresh_restore_target()
                    self.assertFalse(self.marker().exists())
                finally:
                    setattr(self, attribute, old)
        self.marker().symlink_to(self.root / 'absent')
        with self.assertRaisesRegex(RuntimeError, 'cluster is in use'):
            cluster.require_fresh_restore_target()

    def test_fresh_restore_target_is_read_only(self):
        cluster.require_fresh_restore_target()
        self.assertFalse(self.marker().exists())
        self.assertFalse(any(e.startswith(('write_marker', 'up ', 'compose ', 'unit ')) for e in self.events))

    def test_restore_archive_validates_same_grafana_secret_without_extracting_live_files(self):
        archive = self.root / 'config.tar.gz'
        entries = {'.env.vps': b'PUBLIC_IP=192.0.2.1\nVAULT_IMAGE_TAG=v1\n',
                   '.env.monitoring': MONITORING_ENV.encode(),
                   'secrets/grafana_admin_password': b'synthetic-restored-password'}
        def write_archive():
            with tarfile.open(archive, 'w:gz') as out:
                for name, content in entries.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(content)
                    out.addfile(member, io.BytesIO(content))
        with mock.patch.object(cluster, 'require_standard_monitor_root'), \
                mock.patch.object(cluster, 'ports_free', return_value=True):
            write_archive()
            cluster.check_restore_archive(archive)
            self.assertFalse((self.root / '.env.monitoring').exists())
            self.assertFalse((self.root / 'secrets/grafana_admin_password').exists())
            del entries['secrets/grafana_admin_password']
            write_archive()
            with self.assertRaisesRegex(RuntimeError, 'Grafana password file is missing'):
                cluster.check_restore_archive(archive)
            entries['secrets/grafana_admin_password'] = b'old-password'
            entries['.env.monitoring'] = b'GRAFANA_PORT=19101\n'
            write_archive()
            with self.assertRaisesRegex(RuntimeError, 'collide'):
                cluster.check_restore_archive(archive)
            entries['.env.monitoring'] = b'GRAFANA_PORT=3000\n'
            entries['secrets/monitoring/telegram_token'] = b'fake-token'
            write_archive()
            with self.assertRaisesRegex(ValueError, 'requires both'):
                cluster.check_restore_archive(archive)
            self.assertFalse((self.root / '.env.vps').exists())

    def test_preview_stopped_guard_uses_docker_label_without_compose(self):
        cluster.require_compose_stopped()
        self.assertFalse(any(e.startswith('compose ') for e in self.events))
        self.running_containers = 'rogue'
        with self.assertRaisesRegex(RuntimeError, 'running legacy Compose containers'):
            cluster.require_compose_stopped()

    def test_fresh_bootstrap_checks_then_writes_marker_before_up(self):
        cluster.bootstrap(self.values)
        events = self.events
        self.assertTrue(events[0].startswith('kubectl get node'), events)
        self.assertLess(events.index('docker ps'), events.index('check_images v1'))
        self.assertLess(events.index('docker volume ls'), events.index('check_images v1'))
        self.assertLess(events.index('check_images v1'), events.index('write_marker'))
        self.assertLess(events.index('write_marker'), events.index('up marker=True'))
        marker = self.marker()
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual(marker.read_text(), 'VAULT_RUNTIME=k3s\n')
        self.assertFalse([event for event in events
                          if event.startswith('compose') or event.startswith('unit')])

    def test_fresh_bootstrap_refuses_busy_public_or_private_metrics_ports(self):
        for public, private, error in ((False, True, 'public edge ports'),
                                       (True, False, 'private metrics ports')):
            with self.subTest(public=public, private=private):
                self.events.clear()
                self.public_ports_free, self.private_ports_free = public, private
                with self.assertRaisesRegex(RuntimeError, error):
                    cluster.bootstrap(self.values)
                self.assertFalse(self.marker().exists())
                self.assertNotIn('write_marker', self.events)
                self.assertFalse(any(event.startswith('up') for event in self.events))

    def test_existing_marker_repairs_without_rewriting_or_legacy_start(self):
        marker = self.marker()
        marker.write_text('VAULT_RUNTIME=k3s\n')
        self.public_ports_free = self.private_ports_free = False  # own live listeners
        self.containers = 'stopped-compose-container\n'
        self.volumes = 'stopped-compose-volume\n'
        self.namespaces = 'namespace/vault-chat\nnamespace/vault-chat-edge\n'
        self.claims = 'persistentvolumeclaim/data-auth-postgres-0\n'
        self.persistent_volumes = 'persistentvolume/pvc-old\n'
        cluster.bootstrap(self.values)
        self.assertEqual(marker.read_text(), 'VAULT_RUNTIME=k3s\n')
        self.assertIn('check_images v1', self.events)
        self.assertIn('up marker=True', self.events)
        self.assertNotIn('write_marker', self.events)
        self.assertIn('docker ps running', self.events)
        self.assertNotIn('docker ps', self.events)
        self.assertNotIn('docker volume ls', self.events)
        self.assertFalse([event for event in self.events
                          if event.startswith('compose') or event.startswith('unit')])

    def test_legacy_containers_and_volumes_are_refused_before_mutation(self):
        for containers, volumes in (('stray-container\n', ''), ('', 'stray-volume\n')):
            with self.subTest(containers=containers, volumes=volumes):
                self.events.clear()
                self.marker().unlink(missing_ok=True)
                self.containers, self.volumes = containers, volumes
                with self.assertRaisesRegex(RuntimeError, 'legacy Compose containers/volumes'):
                    cluster.bootstrap(self.values)
                self.assertFalse(self.marker().exists())
                self.assertNotIn('write_marker', self.events)
                self.assertNotIn('check_images v1', self.events)
                self.assertFalse([event for event in self.events if event.startswith('up')])

    def test_active_legacy_service_is_refused_without_cluster_changes(self):
        self.service_status = 'LoadState=loaded\nActiveState=active\nUnitFileState=disabled\n'
        with self.assertRaisesRegex(RuntimeError, 'legacy vault-chat.service is active'):
            cluster.bootstrap(self.values)
        self.assertFalse(self.marker().exists())
        self.assertNotIn('write_marker', self.events)
        self.assertFalse([event for event in self.events if event.startswith('up')])

    def test_marked_repair_refuses_running_compose(self):
        self.marker().write_text('VAULT_RUNTIME=k3s\n')
        self.running_containers = 'running-compose-container\n'
        with self.assertRaisesRegex(RuntimeError, 'running legacy Compose'):
            cluster.bootstrap(self.values)
        self.assertNotIn('check_images v1', self.events)
        self.assertFalse(any(event.startswith('up') for event in self.events))

    def test_marked_repair_refuses_enabled_or_unknown_legacy_unit(self):
        self.marker().write_text('VAULT_RUNTIME=k3s\n')
        for status in ('LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n', ''):
            with self.subTest(status=status):
                self.service_status = status
                with self.assertRaisesRegex(RuntimeError, 'legacy vault-chat.service'):
                    cluster.bootstrap(self.values)
        self.assertFalse(any(event.startswith('up') for event in self.events))

    def test_invalid_regular_marker_is_refused(self):
        self.marker().write_text('VAULT_RUNTIME=compose\n')
        with self.assertRaisesRegex(RuntimeError, 'invalid contents'):
            cluster.bootstrap(self.values)
        self.assertFalse(any(event.startswith('up') for event in self.events))

    def test_uninitialized_k3s_is_refused_before_other_preflight_or_mutation(self):
        self.k3s_ready = False
        with self.assertRaisesRegex(RuntimeError, 'k3s is not initialized'):
            cluster.bootstrap(self.values)
        self.assertFalse(self.marker().exists())
        self.assertEqual(self.events, ['kubectl get node'])

    def test_preexisting_namespace_or_data_is_refused_without_marker(self):
        for namespaces, claims, persistent in (
            ('namespace/vault-chat\n', '', ''),
            ('', 'persistentvolumeclaim/data-auth-postgres-0\n', ''),
            ('', '', 'persistentvolume/pvc-old\n'),
        ):
            with self.subTest(namespaces=namespaces, claims=claims, persistent=persistent):
                self.events.clear()
                self.marker().unlink(missing_ok=True)
                self.namespaces, self.claims, self.persistent_volumes = namespaces, claims, persistent
                with self.assertRaisesRegex(RuntimeError, 'preexisting namespace/data'):
                    cluster.bootstrap(self.values)
                self.assertFalse(self.marker().exists())
                self.assertNotIn('write_marker', self.events)
                self.assertFalse([event for event in self.events if event.startswith('up')])

    def test_imported_images_are_required_before_marker(self):
        self.image_error = RuntimeError('images of v1 are not in the cluster')
        with self.assertRaisesRegex(RuntimeError, 'images of v1'):
            cluster.bootstrap(self.values)
        self.assertFalse(self.marker().exists())
        self.assertNotIn('write_marker', self.events)
        self.assertFalse([event for event in self.events if event.startswith('up')])

    def test_nonregular_marker_is_refused(self):
        self.marker().mkdir()
        with self.assertRaisesRegex(RuntimeError, 'marker is not a regular file'):
            cluster.bootstrap(self.values)
        self.assertTrue(self.marker().is_dir())
        self.assertFalse([event for event in self.events if event.startswith('up')])

    def test_failure_after_marker_keeps_marker_without_legacy_fallback(self):
        self.up_error = RuntimeError('up failed')
        with self.assertRaisesRegex(RuntimeError, 'up failed'):
            cluster.bootstrap(self.values)
        marker = self.marker()
        self.assertTrue(marker.exists())
        self.assertEqual(marker.read_text(), 'VAULT_RUNTIME=k3s\n')
        self.assertIn('write_marker', self.events)
        self.assertIn('up marker=True', self.events)
        self.assertFalse([event for event in self.events
                          if event.startswith('compose') or event.startswith('unit')])
        self.assertFalse([event for event in self.events if 'unlink' in event or 'down' in event])

    def test_marker_retry_repairs_after_previous_failure(self):
        self.up_error = RuntimeError('first up failed')
        with self.assertRaises(RuntimeError):
            cluster.bootstrap(self.values)
        self.events.clear()
        self.up_error = None
        self.namespaces = 'namespace/vault-chat\n'
        cluster.bootstrap(self.values)
        self.assertNotIn('write_marker', self.events)
        self.assertIn('up marker=True', self.events)
        self.assertTrue(self.marker().is_file())
        self.assertFalse([event for event in self.events
                          if event.startswith('compose') or event.startswith('unit')])


class MonitoredMigration(MigrationFixture):
    MONITORING_PORTS = MONITORING_PORTS
    MONITORING_ENV = MONITORING_ENV
    PASSWORD = b'synthetic-grafana-password-sentinel\n'

    def setUp(self):
        super().setUp()
        (self.root / '.env.monitoring').write_text(self.MONITORING_ENV)
        (self.root / 'secrets/grafana_admin_password').write_bytes(self.PASSWORD)
        self.marker_seen = {}
        self.check_calls = []
        self.transition = {}
        for name in ('preflight', 'stop_legacy', 'restore_legacy', 'start_cluster',
                     'temporary_forward', 'stop_cluster'):
            patcher = mock.patch.object(cluster.k3s_transition, name, side_effect=self.record_monitor(name))
            self.addCleanup(patcher.stop)
            self.transition[name] = patcher.start()

        def check(settings, password, **options):
            marker = self.root / '.env.cluster'
            self.events.append(f"monitoring_check post_edge={options.get('post_edge')}")
            self.marker_seen['monitoring_check'] = marker.exists()
            self.check_calls.append((settings, password, options))
            return None

        patcher = mock.patch.object(cluster.k3s_check, 'check', side_effect=check)
        self.addCleanup(patcher.stop)
        self.monitoring_check = patcher.start()

        def run_command(command, **options):
            self.events.append('run ' + ' '.join(str(part) for part in command))
            return ''

        self.run.side_effect = run_command
        for attribute, value in (('STANDARD_ROOT', self.root),
                                 ('SYSTEMD_UNITS', self.root / 'systemd')):
            patcher = mock.patch.object(cluster, attribute, value)
            self.addCleanup(patcher.stop)
            patcher.start()

    def record_monitor(self, name):
        def call(*arguments, **options):
            self.events.append(name)
            return None
        return call

    def reset(self):
        super().reset()
        self.marker_seen.clear()
        self.check_calls.clear()
        for patched in self.transition.values():
            patched.reset_mock()

    def watch_marker(self, name, marker):
        target = self.transition.get(name, getattr(self, name, None))
        working = target.side_effect

        def call(*arguments, **options):
            self.marker_seen[name] = marker.exists()
            return working(*arguments, **options)
        target.side_effect = call
        return target, working

    def test_public_migrate_never_enables_monitoring_and_private_requires_keyword(self):
        with self.assertRaisesRegex(RuntimeError, 'monitoring is configured'):
            cluster.migrate(self.values)
        self.assertEqual(self.events, [])
        with self.assertRaises(TypeError):
            cluster._migrate(self.values, True)
        calls = []
        with mock.patch.object(cluster, '_migrate',
                               side_effect=lambda values, *, monitor: calls.append(monitor)):
            cluster.migrate(self.values)
        self.assertEqual(calls, [False])

    def test_public_cli_explicit_monitoring_flag_and_config_required(self):
        for args, configured, expected in (
                (['cluster', 'migrate'], True, False),
                (['cluster', 'migrate', '--with-monitoring'], True, True)):
            with self.subTest(args=args), mock.patch('sys.argv', args), \
                 mock.patch.object(cluster, 'environment', return_value=self.values), \
                 mock.patch.object(cluster, 'monitoring_configured', return_value=configured), \
                 mock.patch.object(cluster, '_migrate') as migrate:
                cluster.main()
                migrate.assert_called_once_with(self.values, monitor=expected)
        with mock.patch('sys.argv', ['cluster', 'migrate', '--with-monitoring']), \
             mock.patch.object(cluster, 'environment', return_value=self.values), \
             mock.patch.object(cluster, 'monitoring_configured', return_value=False), \
             mock.patch.object(cluster, '_migrate') as migrate:
            with self.assertRaisesRegex(RuntimeError, 'monitoring is not configured'):
                cluster.main()
            migrate.assert_not_called()

    def test_monitored_migration_orders_preflight_legacy_marker_and_post_edge_check(self):
        marker = self.root / '.env.cluster'
        watched = {}
        for name in ('start_cluster', 'temporary_forward', 'edge_layer', 'ready'):
            watched[name] = self.watch_marker(name, marker)
        unit_working = self.unit.side_effect
        enable_marker = []

        def watch_unit(*arguments, **options):
            if arguments[:3] == ('enable', '--now', cluster.k3s_transition.FORWARD_UNIT):
                enable_marker.append(marker.exists())
            return unit_working(*arguments, **options)

        self.unit.side_effect = watch_unit
        try:
            cluster._migrate(self.values, monitor=True)
        finally:
            self.unit.side_effect = unit_working
            for name, (target, working) in watched.items():
                target.side_effect = working
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual(marker.read_text(), 'VAULT_RUNTIME=k3s\n')
        self.assertFalse(self.marker_seen['start_cluster'])
        self.assertFalse(self.marker_seen['temporary_forward'])
        self.assertTrue(self.marker_seen['edge_layer'])
        self.assertTrue(self.marker_seen['ready'])
        self.assertTrue(self.marker_seen['monitoring_check'])
        self.assertEqual(enable_marker, [True])

        events = self.events
        preflight = events.index('preflight')
        install = next(i for i, event in enumerate(events) if event.startswith('run install -m 644'))
        daemon = events.index('unit daemon-reload')
        backup = events.index(f'run {self.root}/scripts/vps.sh backup')
        legacy = events.index('stop_legacy')
        stop = events.index('compose stop gateway auth haproxy')
        self.assertLess(events.index('stage_base'), preflight)
        self.assertLess(events.index('pull_images'), preflight)
        self.assertLess(preflight, install)
        self.assertLess(install, daemon)
        self.assertLess(daemon, backup)
        self.assertLess(backup, legacy)
        self.assertLess(legacy, stop)
        self.assertLess(stop, events.index('data_layer'))
        self.assertLess(events.index('data_layer'), events.index('copy_from_compose'))
        self.assertLess(events.index('copy_from_compose'), events.index('compose stop'))
        self.assertLess(events.index('compose stop'), events.index('unit disable --now vault-chat.service'))
        self.assertLess(events.index('unit disable --now vault-chat.service'), events.index('application_layer'))
        self.assertLess(events.index('application_layer'), events.index('internal_ready'))
        self.assertLess(events.index('internal_ready'), events.index('start_cluster'))
        self.assertLess(events.index('start_cluster'), events.index('temporary_forward'))
        enable_forward = events.index('unit enable --now vault-k3s-monitoring-forward.service')
        self.assertLess(events.index('temporary_forward'), enable_forward)
        self.assertLess(enable_forward, events.index('edge_layer'))
        self.assertLess(events.index('edge_layer'), events.index('ready'))
        check = events.index('monitoring_check post_edge=True')
        self.assertLess(events.index('ready'), check)
        self.assertEqual(check, len(events) - 1)
        self.assertEqual(events.count('unit enable --now vault-k3s-monitoring-forward.service'), 1)
        self.assertNotIn('unit enable vault-chat.service', events)
        self.assertNotIn('restore_legacy', events)

        source = self.root / 'deployments/monitoring/vault-k3s-monitoring-forward.service'
        target = self.root / 'systemd/vault-k3s-monitoring-forward.service'
        self.assertEqual(events[install], f'run install -m 644 {source} {target}')
        self.assertEqual(self.transition['preflight'].call_args.args[0], self.root)
        self.assertEqual(self.transition['preflight'].call_args.args[1], self.values['PUBLIC_IP'])
        self.assertIs(self.transition['preflight'].call_args.args[2], self.run)
        self.assertIs(self.transition['stop_legacy'].call_args.args[3], cluster.ports_free)
        self.assertIs(self.transition['start_cluster'].call_args.args[2], self.kubectl)
        self.assertIs(self.transition['temporary_forward'].call_args.args[2], subprocess.Popen)
        self.assertEqual(len(self.check_calls), 1)
        settings, password, options = self.check_calls[0]
        self.assertEqual(settings['PROMETHEUS_PORT'], self.MONITORING_PORTS['PROMETHEUS_PORT'])
        self.assertEqual(password, self.PASSWORD)
        self.assertEqual(options, {'public_ip': self.values['PUBLIC_IP'], 'post_edge': True})
        joined = '\n'.join(events)
        self.assertNotIn(self.PASSWORD.decode().strip(), joined)

    def test_monitored_edge_failure_keeps_forward_enabled_and_never_rolls_back(self):
        target = self.edge_layer
        working = target.side_effect

        def fail(*arguments, **options):
            working(*arguments, **options)
            raise RuntimeError('edge failed')

        target.side_effect = fail
        try:
            with self.assertRaisesRegex(RuntimeError, 'scripts/vps.sh up'):
                cluster._migrate(self.values, monitor=True)
        finally:
            target.side_effect = working
        self.assertTrue((self.root / '.env.cluster').exists())
        enable = self.events.index('unit enable --now vault-k3s-monitoring-forward.service')
        self.assertLess(enable, self.events.index('edge_layer'))
        self.assertNotIn('monitoring_check post_edge=True', self.events)
        self.assertNotIn('stop_cluster', self.events)
        self.assertNotIn('restore_legacy', self.events)
        self.assertFalse([event for event in self.events if event.startswith('compose up')])

    def test_up_recovers_application_before_reconciling_monitoring(self):
        marker = self.root / '.env.cluster'
        marker.write_text('VAULT_RUNTIME=k3s\n')
        target = self.unit
        working = target.side_effect
        enable_marker = []

        def watch_unit(*arguments, **options):
            if arguments[:3] == ('enable', '--now', cluster.k3s_transition.FORWARD_UNIT):
                enable_marker.append(marker.exists())
            return working(*arguments, **options)

        target.side_effect = watch_unit
        try:
            cluster.up(self.values)
        finally:
            target.side_effect = working
        events = self.events
        preflight = events.index('preflight')
        start = events.index('start_cluster')
        install = next(i for i, event in enumerate(events) if event.startswith('run install -m 644'))
        daemon = events.index('unit daemon-reload')
        enable = events.index('unit enable --now vault-k3s-monitoring-forward.service')
        ready = events.index('ready')
        check = events.index('monitoring_check post_edge=True')
        self.assertEqual(enable_marker, [True])
        self.assertLess(events.index('check_images v1'), preflight)
        self.assertLess(preflight, start)
        self.assertLess(start, install)
        self.assertLess(install, daemon)
        self.assertLess(daemon, enable)
        self.assertLess(ready, preflight)
        self.assertLess(events.index('check_images v1'), events.index('data_layer'))
        self.assertLess(events.index('application_layer'), events.index('edge_layer'))
        self.assertLess(events.index('edge_layer'), ready)
        self.assertLess(ready, check)
        self.assertEqual(check, len(events) - 1)
        self.assertEqual(len(self.check_calls), 1)
        self.assertEqual(self.check_calls[0][1], self.PASSWORD)
        self.assertEqual(self.check_calls[0][2], {'public_ip': self.values['PUBLIC_IP'], 'post_edge': True})
        self.assertIs(self.transition['preflight'].call_args.args[2], self.run)
        self.assertIs(self.transition['start_cluster'].call_args.args[2], self.kubectl)

    def test_up_monitoring_preflight_failure_preserves_app_recovery(self):
        (self.root / '.env.cluster').write_text('VAULT_RUNTIME=k3s\n')
        target = self.transition['preflight']
        working = target.side_effect

        def fail(*arguments, **options):
            working(*arguments, **options)
            raise RuntimeError('preflight failed')

        target.side_effect = fail
        try:
            with self.assertRaisesRegex(RuntimeError, 'preflight failed'):
                cluster.up(self.values)
        finally:
            target.side_effect = working
        self.assertIn('preflight', self.events)
        for event in ('data_layer', 'application_layer', 'edge_layer', 'ready'):
            self.assertIn(event, self.events)
        for event in ('start_cluster', 'monitoring_check post_edge=True'):
            self.assertNotIn(event, self.events)
        self.assertFalse([event for event in self.events if event.startswith('run install')])
        self.assertFalse([event for event in self.events if 'enable' in event and 'forward' in event])

    def test_monitoring_up_and_stop_use_cluster_transition(self):
        (self.root / '.env.cluster').write_text('VAULT_RUNTIME=k3s\n')
        cluster.monitoring_up(self.values)
        events = self.events
        enable = events.index('unit enable --now vault-k3s-monitoring-forward.service')
        check = events.index('monitoring_check post_edge=True')
        self.assertLess(events.index('preflight'), events.index('start_cluster'))
        self.assertLess(events.index('start_cluster'), enable)
        self.assertLess(enable, check)
        self.assertEqual(check, len(events) - 1)
        self.assertEqual(len(self.check_calls), 1)
        self.assertEqual(self.check_calls[0][2], {'public_ip': self.values['PUBLIC_IP'], 'post_edge': True})

        self.events.clear()
        cluster.monitoring_stop()
        self.assertEqual(self.events, ['stop_cluster'])
        self.assertIs(self.transition['stop_cluster'].call_args.args[3], cluster.ports_free)

    def test_monitoring_up_without_configuration_fails_closed(self):
        (self.root / '.env.monitoring').unlink()
        with self.assertRaisesRegex(RuntimeError, 'not configured'):
            cluster.monitoring_up(self.values)
        self.assertEqual(self.events, [])

    def test_rollback_stops_monitoring_before_compose_and_restores_legacy_after_ready(self):
        marker = self.root / '.env.cluster'
        marker.write_text('VAULT_RUNTIME=k3s\n')
        target, working = self.watch_marker('restore_legacy', marker)
        try:
            cluster.rollback(self.values, True)
        finally:
            target.side_effect = working
        events = self.events
        stop = events.index('stop_cluster')
        up = events.index('compose up -d --no-build --wait')
        enable = events.index('unit enable vault-chat.service')
        restore = events.index('restore_legacy')
        self.assertLess(stop, up)
        self.assertLess(up, enable)
        self.assertLess(enable, restore)
        self.assertEqual(restore, len(events) - 1)
        self.assertFalse(marker.exists())
        self.assertFalse(self.marker_seen['restore_legacy'])
        self.assertIs(self.transition['stop_cluster'].call_args.args[3], cluster.ports_free)
        self.assertNotIn('stop_legacy', events)

    def test_rollback_monitoring_stop_failure_keeps_marker_and_compose_stopped(self):
        marker = self.root / '.env.cluster'
        marker.write_text('VAULT_RUNTIME=k3s\n')
        target = self.transition['stop_cluster']
        working = target.side_effect

        def fail(*arguments, **options):
            working(*arguments, **options)
            raise RuntimeError('monitoring stop failed')

        target.side_effect = fail
        try:
            with self.assertRaisesRegex(RuntimeError, 'monitoring stop failed'):
                cluster.rollback(self.values, True)
        finally:
            target.side_effect = working
        self.assertTrue(marker.exists())
        self.assertIn('stop_cluster', self.events)
        self.assertFalse([event for event in self.events
                          if event.startswith('compose up') or event in (
                              'unit enable vault-chat.service', 'restore_legacy')])

    def test_monitor_preflight_failure_stops_before_downtime_and_unit_install(self):
        target = self.transition['preflight']
        working = target.side_effect

        def fail(*arguments, **options):
            working(*arguments, **options)
            raise RuntimeError('preflight failed')

        target.side_effect = fail
        try:
            with self.assertRaisesRegex(RuntimeError, 'preflight failed'):
                cluster._migrate(self.values, monitor=True)
        finally:
            target.side_effect = working
        self.assertEqual(self.compose_running, self.running)
        self.assertIn('preflight', self.events)
        self.assertNotIn('compose stop gateway auth haproxy', self.events)
        self.assertFalse([event for event in self.events if event.startswith('run install')])
        self.assertNotIn('unit daemon-reload', self.events)
        self.assertNotIn('stop_legacy', self.events)
        self.assertNotIn('restore_legacy', self.events)
        self.assertNotIn('stop_cluster', self.events)
        self.assertFalse((self.root / '.env.cluster').exists())

    def test_legacy_stop_failure_restores_legacy_without_stopping_application(self):
        target = self.transition['stop_legacy']
        working = target.side_effect

        def fail(*arguments, **options):
            working(*arguments, **options)
            raise RuntimeError('legacy stop failed')

        target.side_effect = fail
        try:
            with self.assertRaisesRegex(RuntimeError, 'legacy stop failed'):
                cluster._migrate(self.values, monitor=True)
        finally:
            target.side_effect = working
        self.assertEqual(self.compose_running, self.running)
        self.assertFalse((self.root / '.env.cluster').exists())
        self.assertLess(self.events.index('stop_legacy'), self.events.index('restore_legacy'))
        self.assertNotIn('compose stop gateway auth haproxy', self.events)
        self.assertNotIn('compose stop', self.events)
        self.assertNotIn('unit disable --now vault-chat.service', self.events)
        self.assertNotIn('data_layer', self.events)
        self.assertNotIn('compose up -d --no-build --wait', self.events)
        self.assertNotIn('stop_cluster', self.events)
        self.assertFalse([event for event in self.events if 'enable' in event and 'vault-k3s-monitoring-forward' in event])

    def test_legacy_stop_and_restore_failure_reports_both_without_app_stop(self):
        stop, restore = self.transition['stop_legacy'], self.transition['restore_legacy']
        stop_working, restore_working = stop.side_effect, restore.side_effect
        stop.side_effect = RuntimeError('legacy stop failed')
        restore.side_effect = RuntimeError('legacy restore failed')
        try:
            with self.assertRaisesRegex(RuntimeError, 'legacy stop failed.*legacy restore failed'):
                cluster._migrate(self.values, monitor=True)
        finally:
            stop.side_effect, restore.side_effect = stop_working, restore_working
        self.assertEqual(self.compose_running, self.running)
        self.assertNotIn('compose stop gateway auth haproxy', self.events)

    def test_monitored_pre_marker_failure_stops_monitoring_then_recovers_compose_and_legacy(self):
        for broken in ('application_layer', 'internal_ready', 'start_cluster', 'temporary_forward'):
            with self.subTest(broken=broken):
                self.reset()
                target = self.transition.get(broken, getattr(self, broken, None))
                working = target.side_effect

                def fail(*arguments, **options):
                    working(*arguments, **options)
                    raise RuntimeError('synthetic failure')

                target.side_effect = fail
                try:
                    with self.assertRaisesRegex(RuntimeError, 'synthetic failure'):
                        cluster._migrate(self.values, monitor=True)
                finally:
                    target.side_effect = working
                self.assertFalse((self.root / '.env.cluster').exists())
                stop_cluster = self.events.index('stop_cluster')
                up = self.events.index('compose up -d --no-build --wait')
                enable = self.events.index('unit enable vault-chat.service')
                restore = self.events.index('restore_legacy')
                self.assertLess(stop_cluster, up)
                self.assertLess(up, enable)
                self.assertLess(enable, restore)
                self.assertEqual(restore, len(self.events) - 1)
                self.assertIs(self.transition['stop_cluster'].call_args.args[3], cluster.ports_free)
                self.assertNotIn('monitoring_check post_edge=True', self.events)
                self.assertNotIn('unit enable --now vault-k3s-monitoring-forward.service', self.events)

    def test_pre_marker_monitor_cleanup_failure_blocks_compose_start(self):
        internal_working = self.internal_ready.side_effect
        self.internal_ready.side_effect = RuntimeError('not ready')
        target = self.transition['stop_cluster']
        working = target.side_effect
        target.side_effect = RuntimeError('monitor cleanup failed')
        try:
            with self.assertRaisesRegex(RuntimeError, 'stopping cluster monitoring failed'):
                cluster._migrate(self.values, monitor=True)
        finally:
            target.side_effect = working
            self.internal_ready.side_effect = internal_working
        self.assertFalse((self.root / '.env.cluster').exists())
        self.assertNotIn('compose up -d --no-build --wait', self.events)
        self.assertNotIn('unit enable vault-chat.service', self.events)
        self.assertNotIn('restore_legacy', self.events)

    def test_post_marker_monitoring_failure_never_falls_back(self):
        for broken in ('ready', 'monitoring_check'):
            with self.subTest(broken=broken):
                self.reset()
                target = self.monitoring_check if broken == 'monitoring_check' else getattr(self, broken)
                working = target.side_effect

                def fail(*arguments, **options):
                    working(*arguments, **options)
                    raise RuntimeError('post-marker failure')

                target.side_effect = fail
                try:
                    with self.assertRaisesRegex(RuntimeError, 'scripts/vps.sh up'):
                        cluster._migrate(self.values, monitor=True)
                finally:
                    target.side_effect = working
                self.assertTrue((self.root / '.env.cluster').exists())
                self.assertEqual(self.compose_running, '')
                self.assertFalse([event for event in self.events
                                  if event.startswith('compose up') or event == 'unit enable vault-chat.service'])
                self.assertNotIn('stop_cluster', self.events)
                self.assertNotIn('restore_legacy', self.events)


class ForwardUnit(Installation):
    def test_native_units_work_on_fresh_standard_root_without_legacy_service(self):
        with mock.patch.object(cluster, 'run') as run, \
                mock.patch.object(cluster, 'STANDARD_ROOT', self.root), \
                mock.patch.object(cluster, 'SYSTEMD_UNITS', self.root / 'systemd'):
            cluster.unit('daemon-reload')
            cluster.unit('enable', '--now', cluster.k3s_transition.FORWARD_UNIT)
            cluster.unit('enable', '--now', 'vault-operations.timer')
            cluster.unit('enable', 'vault-chat.service')
            self.assertEqual(run.call_args_list, [
                mock.call(['systemctl', 'daemon-reload']),
                mock.call(['systemctl', 'enable', '--now', cluster.k3s_transition.FORWARD_UNIT]),
                mock.call(['systemctl', 'enable', '--now', 'vault-operations.timer']),
            ])

    def test_native_units_never_touch_nonstandard_checkout(self):
        with mock.patch.object(cluster, 'run') as run:
            cluster.unit('daemon-reload')
            cluster.unit('enable', '--now', cluster.k3s_transition.FORWARD_UNIT)
            run.assert_not_called()

    def test_persistent_unit_is_installed_only_on_standard_root_without_enable(self):
        calls = []

        def record(name):
            def call(*arguments, **options):
                calls.append((name, arguments, options))
                return ''
            return call

        with mock.patch.object(cluster, 'run', side_effect=record('run')), \
                mock.patch.object(cluster, 'unit', side_effect=record('unit')):
            cluster.install_forward_unit()
            self.assertEqual(calls, [])
            with mock.patch.object(cluster, 'STANDARD_ROOT', self.root), \
                    mock.patch.object(cluster, 'SYSTEMD_UNITS', self.root / 'systemd'):
                cluster.install_forward_unit()
        source = self.root / 'deployments/monitoring/vault-k3s-monitoring-forward.service'
        target = self.root / 'systemd/vault-k3s-monitoring-forward.service'
        self.assertEqual(calls, [
            ('run', (['install', '-m', '644', source, target],), {}),
            ('unit', ('daemon-reload',), {}),
        ])
        self.assertFalse([call for call in calls if call[0] == 'unit' and 'enable' in call[1]])


class MonitoringRouting(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / 'scripts/vps').mkdir(parents=True)
        for name in ('common.sh', 'cluster.sh'):
            source = ROOT / 'scripts/vps' / name
            target = self.root / 'scripts/vps' / name
            target.write_bytes(source.read_bytes())
            target.chmod(source.stat().st_mode & 0o777)
        self.trace = self.root / 'trace'
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        scripts = {
            'id': '#!/bin/sh\necho 0\n',
            'flock': '#!/bin/sh\necho "flock $*" >> "$TRACE"\nexit 0\n',
            'docker': '#!/bin/sh\necho "docker $*" >> "$TRACE"\nexit 0\n',
            'python3': '#!/bin/sh\necho "python3 $*" >> "$TRACE"\nexit 0\n',
        }
        for name, body in scripts.items():
            path = self.bin / name
            path.write_text(body)
            path.chmod(0o700)
        self.env = dict(os.environ, VAULT_ROOT=str(self.root), VAULT_PROJECT='vault-chat',
                        TRACE=str(self.trace), PATH=f'{self.bin}:{os.environ["PATH"]}')
        self.env.pop('VAULT_LOCK_HELD', None)

    def run_monitoring(self, action):
        self.trace.write_text('')
        return subprocess.run(
            ['sh', str(ROOT / 'scripts/vps.sh'), 'monitoring', action],
            env=self.env, capture_output=True, text=True)

    def test_marker_routes_monitoring_install_up_stop_and_status_to_cluster_with_cluster_locks(self):
        (self.root / '.env.cluster').write_text('VAULT_RUNTIME=k3s\n')
        for action in ('install', 'up', 'stop', 'status'):
            with self.subTest(action=action):
                result = self.run_monitoring(action)
                self.assertEqual(result.returncode, 0, result.stderr)
                trace = self.trace.read_text()
                self.assertIn(f'python3 {self.root}/scripts/vps/cluster.py monitoring-{action}', trace)
                self.assertNotIn('docker ', trace)
                if action == 'status':
                    self.assertNotIn('flock ', trace)
                else:
                    self.assertIn('flock -n 8', trace)

    def test_without_marker_monitoring_commands_keep_the_compose_route(self):
        for action, suffix in (('up', ' up -d --no-build --force-recreate'),
                               ('stop', ' stop'), ('status', ' ps')):
            with self.subTest(action=action):
                result = self.run_monitoring(action)
                self.assertEqual(result.returncode, 0, result.stderr)
                trace = self.trace.read_text()
                self.assertIn('docker compose -p vault-chat-monitoring', trace)
                self.assertIn(suffix, trace)
                self.assertNotIn('cluster.py', trace)
                self.assertNotIn('flock ', trace)

    def test_install_without_k3s_marker_fails_closed_before_any_change(self):
        result = self.run_monitoring('install')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('requires a marked k3s cluster', result.stderr)
        self.assertEqual(self.trace.read_text(), '')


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
        header = self.HEADER.replace('rem_address', 'remote_address') if name.endswith('6') else self.HEADER
        path.write_text(header + ''.join(row + '\n' for row in rows))
        return path

    def row(self, port, state='0A', address='0100007F'):
        return (f'   0: {address}:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 '
                '00000000 0 0 12345 1 0000000000000000 100 0 0 10 0')

    def test_private_edge_ports_are_checked_separately_from_public_ports(self):
        with mock.patch.object(cluster, '_ports_in', return_value={19101}):
            self.assertFalse(cluster.private_edge_ports_free())
        with mock.patch.object(cluster, '_ports_in', return_value={19641}):
            self.assertFalse(cluster.private_edge_ports_free())
        with mock.patch.object(cluster, '_ports_in', return_value={443}):
            self.assertTrue(cluster.private_edge_ports_free())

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
        self.table('tcp', self.row(5349))
        self.assertFalse(cluster.host_ports_free())
        self.table('tcp')
        self.table('udp', self.row(3478, state='07'))
        self.assertFalse(cluster.host_ports_free())
        self.table('udp')
        self.table('tcp6', self.row(11, state='07', address='0' * 32))
        self.assertTrue(cluster.host_ports_free())
        self.table('tcp6', self.row(443, state='0A', address='0' * 32))
        self.assertFalse(cluster.host_ports_free())


class MonitoringPorts(HostPorts):
    PORTS = MonitoredMigration.MONITORING_PORTS
    ENV = MonitoredMigration.MONITORING_ENV

    def setUp(self):
        super().setUp()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / '.env.monitoring').write_text(self.ENV)
        patcher = mock.patch.object(cluster, 'ROOT', self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_ports_free_uses_all_configured_tcp_listeners_on_ipv4_and_ipv6(self):
        self.assertTrue(cluster.ports_free())
        for key in cluster.k3s_check.PORT_KEYS:
            with self.subTest(key=key):
                self.table('tcp', self.row(self.PORTS[key]))
                self.assertFalse(cluster.ports_free())
                self.table('tcp')
        self.table('tcp6', self.row(self.PORTS['GRAFANA_PORT'], address='0' * 32))
        self.assertFalse(cluster.ports_free())
        self.table('tcp6', self.row(self.PORTS['GRAFANA_PORT'], state='07', address='0' * 32))
        self.assertTrue(cluster.ports_free())
        self.table('tcp', self.row(9090))
        self.assertTrue(cluster.ports_free())
        self.table('tcp')
        self.table('udp', self.row(self.PORTS['PROMETHEUS_PORT'], state='07'))
        self.assertTrue(cluster.ports_free())

    def test_ports_free_fails_closed_for_missing_or_malformed_tcp_tables(self):
        (self.net / 'tcp').unlink()
        with self.assertRaisesRegex(RuntimeError, 'missing'):
            cluster.ports_free()
        self.table('tcp')
        (self.net / 'tcp6').unlink()
        self.assertTrue(cluster.ports_free())
        (self.net / 'tcp6').write_text('garbage\n')
        with self.assertRaisesRegex(RuntimeError, 'malformed'):
            cluster.ports_free()


class InternalReadiness(unittest.TestCase):
    def test_waits_until_every_desired_replica_is_ready(self):
        calls = []
        checks = 0

        def kubectl(*args, **kwargs):
            nonlocal checks
            if args[:2] == ('get', 'deployment'):
                return '3'
            if args[:2] == ('get', 'pods'):
                return 'pod/gateway-a pod/gateway-b pod/gateway-c'
            calls.append(args[1])
            checks += 1
            if checks == 1:
                raise RuntimeError('transient HTTP 503')
            return ''

        with mock.patch.object(cluster, 'kubectl', side_effect=kubectl), \
                mock.patch.object(cluster.time, 'sleep') as sleep:
            cluster.internal_ready({'PUBLIC_IP': '192.0.2.1'})
        self.assertEqual(calls, ['pod/gateway-a', 'pod/gateway-a', 'pod/gateway-b', 'pod/gateway-c'])
        sleep.assert_called_once()

    def test_deadline_and_missing_replicas_fail_closed(self):
        for result in ('pod/gateway-a', 'pod/gateway-a pod/gateway-b pod/gateway-c'):
            with self.subTest(pods=result), mock.patch.object(cluster, 'kubectl', side_effect=[
                    '3', result, RuntimeError('HTTP 503')]), \
                    mock.patch.object(cluster.time, 'monotonic', side_effect=[0, 1]):
                with self.assertRaisesRegex(RuntimeError, 'readiness did not succeed'):
                    cluster.internal_ready({'PUBLIC_IP': '192.0.2.1'}, timeout=0)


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
    def test_owner_sql_targets_postgres_not_exporter_sidecar(self):
        with mock.patch.object(cluster, 'kubectl') as kubectl:
            for domain in cluster.SERVICES:
                cluster.psql(domain, 'postgres', 'SELECT 1;')
                args, options = kubectl.call_args
                self.assertEqual(args[:7], ('exec', '-i', f'{domain}-postgres-0', '-c', 'postgres', '--', 'psql'))
                self.assertEqual(options['stdin'], 'SELECT 1;')

    def test_restore_targets_postgres_not_exporter_sidecar(self):
        with mock.patch.object(cluster, 'kubectl'), mock.patch.object(cluster, 'psql'), \
                mock.patch.object(cluster, 'objects') as objects, \
                mock.patch.object(cluster, 'run', return_value=''), \
                mock.patch.object(cluster, 'rollout'), mock.patch.object(cluster, 'pipe') as pipe:
            objects.return_value.__enter__.return_value = ['kubectl', 'exec', 'objects', '--']
            cluster.load(lambda domain: ['dump', domain], ['media'])
        for domain, call in zip(cluster.SERVICES, pipe.call_args_list[:4], strict=True):
            command = call.args[1]
            self.assertEqual(command[4:11], ['exec', '-i', f'{domain}-postgres-0', '-c', 'postgres', '--', 'pg_restore'])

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
            self.assertIn('exec auth-postgres-0 -c postgres -- pg_dump', trace)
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
            'nats-metrics': ('nats', 7777, False),
            'redis-metrics': ('redis', 9121, False),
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

    def test_nats_push_manifest_keeps_pinned_exporter_sidecar_and_private_policy(self):
        docs = self.documents(FILES['push/nats.yaml'])
        stateful = next(doc for doc in docs if re.search(r'(?m)^kind: StatefulSet\s*$', doc))
        containers = re.findall(
            r'(?m)^      - name: ([a-z0-9-]+)\n        image: (\S+)$', stateful,
        )
        self.assertEqual([name for name, _ in containers], ['nats', 'nats-exporter'])
        self.assertEqual(dict(containers), {
            'nats': ('nats:2.15.4-alpine@sha256:'
                     'fa092d225d8f01cf6a2e8dd0cb51f2dc9457a4cabc47996c18eb1c0bd79aa523'),
            'nats-exporter': ('natsio/prometheus-nats-exporter:0.20.2@sha256:'
                              'c623b608e148e31e1c1c878673a197f1828e58ce90de4f01d22f1baa84c8fee9'),
        })
        self.assertEqual(stateful.count('@sha256:'), 2)
        exporter = stateful[stateful.index('      - name: nats-exporter'):]
        self.assertIn('ports: [{containerPort: 7777}]', exporter)
        self.assertIn('-varz, -jsz=all, -healthz_js_enabled_only, "http://127.0.0.1:8222"',
                      exporter)
        service = next(doc for doc in docs
                       if re.search(r'(?m)^kind: Service\s*$', doc)
                       and 'metadata: {name: nats-metrics}' in doc)
        self.assertIn('type: ClusterIP', service)
        self.assertIn('selector: {app: nats}', service)
        self.assertIn('ports: [{port: 7777}]', service)
        self.assertNotIn('nodePort', service)
        policy = next(doc for doc in docs
                      if re.search(r'(?m)^kind: NetworkPolicy\s*$', doc))
        self.assertIn('metadata: {name: nats-metrics}', policy)
        self.assertIn('podSelector: {matchLabels: {app: nats}}', policy)
        self.assertIn('policyTypes: [Ingress]', policy)
        self.assertNotIn('egress:', policy)
        self.assertEqual(policy.count('from:'), 1)
        self.assertIn('kubernetes.io/metadata.name: vault-chat-monitoring', policy)
        self.assertIn('podSelector: {matchLabels: {app: monitoring}}', policy)
        self.assertEqual(policy.count('ports:'), 1)
        self.assertIn('ports: [{port: 7777}]', policy)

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
            ('auth', 9100), ('chat', 9100), ('media', 9100), ('gateway', 9100),
            ('calls', 50056), ('nats', 7777), ('minio', 9000),
            ('redis', 6379), ('redis', 9121), ('auth-postgres', 5432),
            ('chat-postgres', 5432), ('media-postgres', 5432), ('calls-postgres', 5432),
            *[(f'{d}-postgres', 9187) for d in ('auth', 'chat', 'media', 'calls')],
        }
        identity = ('from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: '
                    'vault-chat-monitoring}}, podSelector: {matchLabels: {app: monitoring}}}]')
        found = {}
        for doc in self.monitoring_policies():
            selector = re.search(r'(?m)^  podSelector: \{matchLabels: \{app: ([a-z0-9-]+)\}\}$', doc)
            self.assertIsNotNone(selector)
            ports = re.search(r'(?m)^    ports: \[\{port: (\d+)\}\]$', doc)
            self.assertIsNotNone(ports)
            app = selector[1]
            key = (app, int(ports[1]))
            self.assertNotIn(key, found)
            found[key] = doc
        self.assertEqual(set(found), expected)
        for (app, port) in sorted(expected):
            with self.subTest(destination=app, port=port):
                doc = found[(app, port)]
                self.assertIn('policyTypes: [Ingress]', doc)
                self.assertIsNone(re.search(r'(?m)^  egress:', doc))
                self.assertEqual(doc.count(identity), 1)
                self.assertEqual(doc.count('from:'), 1)
                self.assertIn(f'ports: [{{port: {port}}}]', doc)
                self.assertEqual(doc.count('ports:'), 1)

    def test_metrics_ports_are_not_open_to_other_application_pods(self):
        metrics = {
            'auth': 9100, 'chat': 9100, 'media': 9100, 'gateway': 9100,
            'calls': 50056, 'nats': 7777, 'redis': 9121,
        }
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


class CnpgMonitoringStabilizationTests(unittest.TestCase):
    def test_strict_cnpg_verification_has_bounded_stabilization_and_second_sample(self):
        values={'PUBLIC_IP':'203.0.113.10'}
        with mock.patch.object(cluster,'_active_cnpg',return_value=object()),                 mock.patch.object(cluster.config,'settings',return_value=MONITORING_PORTS),                 mock.patch.object(cluster.k3s_runtime,'_read_secret',return_value=b'fixture-password'),                 mock.patch.object(cluster.k3s_check,'check') as check,                 mock.patch.object(cluster.time,'sleep') as sleep:
            cluster.verify_monitoring(values,post_edge=True)
            self.assertEqual(check.call_args_list,[
                mock.call(MONITORING_PORTS,b'fixture-password',public_ip=values['PUBLIC_IP'],post_edge=True,cnpg=True,timeout=600),
                mock.call(MONITORING_PORTS,b'fixture-password',public_ip=values['PUBLIC_IP'],post_edge=True,cnpg=True,timeout=120),
            ])
            sleep.assert_called_once_with(20)
            check.reset_mock();check.side_effect=cluster.k3s_check.CheckError('bad target');sleep.reset_mock()
            with self.assertRaises(cluster.k3s_check.CheckError):
                cluster.verify_monitoring(values,post_edge=True)
            self.assertEqual(check.call_count,1);sleep.assert_not_called()


if __name__ == '__main__':
    unittest.main()
