"""Pure k3s monitoring workload renderer tests; no cluster or secret files."""
import importlib.util
import json
import re
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


k3s_workloads = load_module('monitoring_k3s_workloads', ROOT / 'scripts/monitoring/k3s_workloads.py')
k3s = load_module('monitoring_k3s', ROOT / 'scripts/monitoring/k3s.py')

PUBLIC_IP = '203.0.113.10'
TELEGRAM_EGRESS = ['149.154.167.220']
SECRET_REFS = {
    'grafana': {'name': 'vault-monitoring-secrets', 'key': 'grafana_admin_password'},
}


def monitoring_settings(**overrides):
    result = {
        'PROMETHEUS_PORT': 19090,
        'ALERTMANAGER_PORT': 19093,
        'GRAFANA_PORT': 13000,
        'NODE_EXPORTER_PORT': 19100,
        'BLACKBOX_PORT': 19115,
        'ALERT_JOURNAL_PORT': 19080,
        # Legacy Compose addresses present in validated settings must be ignored.
        'AUTH_METRICS_IPV4_ADDRESS': '172.31.240.2',
        'CHAT_METRICS_IPV4_ADDRESS': '172.31.240.10',
        'MEDIA_METRICS_IPV4_ADDRESS': '172.31.240.18',
        'GATEWAY_METRICS_IPV4_ADDRESS': '172.31.240.26',
        'GATEWAY_2_METRICS_IPV4_ADDRESS': '172.31.240.27',
        'CALLS_METRICS_IPV4_ADDRESS': '172.31.240.74',
        'REDIS_IPV4_ADDRESS': '172.31.240.98',
        'POSTGRES_IPV4_ADDRESS': '172.31.240.34',
        'CHAT_POSTGRES_IPV4_ADDRESS': '172.31.240.42',
        'MEDIA_POSTGRES_IPV4_ADDRESS': '172.31.240.50',
        'MINIO_IPV4_ADDRESS': '172.31.240.66',
    }
    result.update(overrides)
    return result


def config_texts():
    return {
        'alerts.yml': (
            'groups:\n'
            '  - name: vault-chat\n'
            '    rules:\n'
            '      - alert: ExampleAvailability\n'
            '        expr: up == 0\n'
        ),
        'blackbox.yml': 'modules:\n  tcp:\n    prober: tcp\n',
        'consoles/index.html': '<a data-query="node_load15">consoles index</a>\n',
        'consoles/operations.html': '<section data-query="node_load15">operations</section>\n',
        'consoles/realtime.html': '<section>realtime console</section>\n',
        'consoles/services.html': '<section>services console</section>\n',
        'user/dashboards.css': '.panel { color: inherit; }\n',
        'user/dashboards.js': 'window.vaultDashboards = true;\n',
        'grafana/provisioning/dashboards/default.yml': (
            'apiVersion: 1\nproviders:\n  - name: Vault Chat\n'
        ),
        'grafana/dashboards/overview.json': '{"title":"Overview","query":"node_load15"}\n',
        'grafana/dashboards/operations.json': '{"title":"Operations","query":"node_load15"}\n',
        'grafana/dashboards/realtime.json': '{"title":"Realtime"}\n',
        'grafana/dashboards/services.json': '{"title":"Services"}\n',
        'alerts.py': "print('synthetic alert receiver')\n",
    }


def render(settings=None, ip=PUBLIC_IP, texts=None, refs=None, **kwargs):
    return k3s_workloads.render(
        monitoring_settings() if settings is None else settings,
        ip,
        config_texts() if texts is None else texts,
        SECRET_REFS if refs is None else refs,
        **kwargs,
    )


def items_of(result, kind):
    return [item for item in result['items'] if item['kind'] == kind]


def one_item(result, kind):
    found = items_of(result, kind)
    assert len(found) == 1, (kind, len(found))
    return found[0]


def deployment(result):
    return one_item(result, 'Deployment')


def pod_spec(result):
    return deployment(result)['spec']['template']['spec']


def containers_by_name(result):
    return {container['name']: container for container in pod_spec(result)['containers']}


def config_maps(result):
    return {item['metadata']['name']: item['data'] for item in items_of(result, 'ConfigMap')}


def walk_mappings(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from walk_mappings(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_mappings(item)


def memory_bytes(quantity):
    if quantity.endswith('Mi'):
        return int(quantity[:-2]) * 1024 * 1024
    if quantity.endswith('Gi'):
        return int(quantity[:-2]) * 1024 * 1024 * 1024
    if quantity.endswith('Ki'):
        return int(quantity[:-2]) * 1024
    raise AssertionError(f'Unexpected memory quantity: {quantity}')


def cpu_millis(quantity):
    if quantity.endswith('m'):
        return int(quantity[:-1])
    return int(float(quantity) * 1000)


class K3sWorkloadRendererTests(unittest.TestCase):
    def test_renders_a_json_list_without_services_or_host_exposure(self):
        result = render()
        self.assertEqual(result['apiVersion'], 'v1')
        self.assertEqual(result['kind'], 'List')
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertEqual(
            sorted(item['kind'] for item in result['items']),
            sorted([
                'Namespace', 'ConfigMap', 'ConfigMap', 'ConfigMap', 'ConfigMap', 'ConfigMap',
                'PersistentVolumeClaim', 'PersistentVolumeClaim', 'PersistentVolumeClaim',
                'Deployment', 'NetworkPolicy', 'NetworkPolicy',
            ]),
        )
        namespace = one_item(result, 'Namespace')
        self.assertEqual(namespace['metadata']['name'], 'vault-chat-monitoring')
        self.assertEqual(namespace['metadata']['labels'], {
            'pod-security.kubernetes.io/enforce': 'privileged',
            'pod-security.kubernetes.io/audit': 'restricted',
            'pod-security.kubernetes.io/warn': 'restricted',
        })

        dep = deployment(result)
        self.assertEqual(dep['metadata']['namespace'], 'vault-chat-monitoring')
        self.assertEqual(dep['spec']['replicas'], 1)
        self.assertEqual(dep['spec']['strategy'], {'type': 'Recreate'})
        self.assertEqual(dep['spec']['selector'], {'matchLabels': {'app': 'monitoring'}})
        template_metadata = dep['spec']['template']['metadata']
        self.assertEqual(template_metadata['labels'], {'app': 'monitoring'})
        self.assertRegex(template_metadata['annotations']['vault-chat/config-sha256'], r'^[0-9a-f]{64}$')
        self.assertEqual(set(containers_by_name(result)), {
            'prometheus', 'alertmanager', 'grafana', 'node-exporter', 'blackbox', 'alert-journal',
        })

        spec = pod_spec(result)
        self.assertIs(spec['automountServiceAccountToken'], False)
        self.assertEqual(spec['securityContext']['runAsNonRoot'], True)
        self.assertEqual(spec['securityContext']['seccompProfile'], {'type': 'RuntimeDefault'})
        for mapping in walk_mappings(result):
            for forbidden in ('hostNetwork', 'hostPID', 'hostPort', 'nodePort', 'externalIPs'):
                self.assertNotIn(forbidden, mapping)
        self.assertEqual(items_of(result, 'Service'), [])
        self.assertEqual(items_of(result, 'Ingress'), [])

    def test_configuration_changes_trigger_monitoring_rollout_but_noop_is_stable(self):
        def checksum(result):
            return deployment(result)['spec']['template']['metadata']['annotations']['vault-chat/config-sha256']

        baseline = render()
        self.assertEqual(checksum(baseline), checksum(render()))
        reversed_texts = dict(reversed(list(config_texts().items())))
        self.assertEqual(checksum(baseline), checksum(render(texts=reversed_texts)))

        for name, suffix in (('blackbox.yml', '# fresh CA/config\n'),
                             ('alerts.yml', '# updated alerts\n'),
                             ('grafana/dashboards/overview.json', '\n'),
                             ('alerts.py', '# updated journal\n')):
            with self.subTest(config=name):
                changed = config_texts()
                changed[name] += suffix
                self.assertNotEqual(checksum(baseline), checksum(render(texts=changed)))

        self.assertNotEqual(checksum(baseline), checksum(render(ip='203.0.113.11')))
        cnpg_texts = config_texts()
        cnpg_texts['grafana/dashboards/services.json'] = (ROOT / 'deployments/monitoring/grafana/dashboards/services.json').read_text()
        self.assertNotEqual(checksum(render(texts=cnpg_texts)), checksum(render(texts=cnpg_texts, cnpg=True)))

    def test_configmap_keys_and_volume_references_are_valid(self):
        result = render()
        maps = config_maps(result)
        for data in maps.values():
            for key in data:
                self.assertRegex(key, r'^[A-Za-z0-9._-]+$')
                self.assertNotIn(key, ('.', '..'))
        for volume in pod_spec(result)['volumes']:
            if 'configMap' in volume:
                source = volume['configMap']
                for item in source['items']:
                    self.assertIn(item['key'], maps[source['name']])
                    self.assertRegex(item['path'], r'^[A-Za-z0-9._-]+$')
        env = {item['name']: item['value'] for item in containers_by_name(result)['grafana']['env']}
        self.assertEqual(env['GF_PLUGINS_PREINSTALL_DISABLED'], 'true')
        self.assertEqual(env['GF_PLUGINS_PREINSTALL_AUTO_UPDATE'], 'false')
        for bad in ('../bad', 'unsafe/key', '..', 'a\n'):
            with self.assertRaises(ValueError):
                k3s_workloads._config_map_key(bad)

    def test_no_fake_pod_ip_health_probes_or_exposed_ports(self):
        result = render()
        for name, container in containers_by_name(result).items():
            if name == 'alert-journal':
                probe = container['readinessProbe']
                command = probe['exec']['command']
                self.assertEqual(command[:2], ['python3', '-c'])
                self.assertIn("socket.create_connection(('127.0.0.1', int(port))", command[2])
                self.assertEqual(set(command[3:]), {str(value) for key, value in monitoring_settings().items()
                                                     if key in k3s.PORT_KEYS})
                compile(command[2], '<monitor readiness probe>', 'exec')
                self.assertEqual(probe['failureThreshold'], 1)
            else:
                self.assertNotIn('readinessProbe', container)
            self.assertNotIn('livenessProbe', container)
            self.assertNotIn('startupProbe', container)
            self.assertNotIn('ports', container)
        for mapping in walk_mappings(result):
            self.assertNotIn('tcpSocket', mapping)
            self.assertNotIn('httpGet', mapping)

    def test_images_match_compose_pins_and_receiver_digest(self):
        expected = {
            'prometheus': 'prom/prometheus@sha256:fa3302279710be2f21a8301ec17a8b4f2301fd829bd113839b3b6b02b6f191a2',
            'alertmanager': 'prom/alertmanager@sha256:e9733bafb1bdef9b00e25a21f8f99dc26a22224bf16641ad754d1649f4c3357a',
            'grafana': 'grafana/grafana:13.2.4@sha256:dbbc38ea21103cefb50396340cd88afec779c7e070b0a7bf5a75b4ce46651d3f',
            'node-exporter': 'prom/node-exporter@sha256:1b4e4438faca4dd7e001dd445d161a4a2091b0fededa84093b3a8dfeae1f1be0',
            'blackbox': 'prom/blackbox-exporter@sha256:ea1c7aa3ef3f307cd03e85f34abb604478ccb90b567fc690da0cd9776da76b13',
            'alert-journal': 'python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e',
        }
        containers = containers_by_name(render())
        for name, image in expected.items():
            with self.subTest(container=name):
                self.assertEqual(containers[name]['image'], image)
                self.assertIn('@sha256:', containers[name]['image'])

    def test_listeners_bind_loopback_with_custom_distinct_ports(self):
        settings = monitoring_settings(
            PROMETHEUS_PORT=29090,
            ALERTMANAGER_PORT=29093,
            GRAFANA_PORT=23000,
            NODE_EXPORTER_PORT=29100,
            BLACKBOX_PORT=29115,
            ALERT_JOURNAL_PORT=29080,
        )
        containers = containers_by_name(render(settings=settings))
        self.assertIn('--web.listen-address=127.0.0.1:29090', containers['prometheus']['args'])
        self.assertIn('--web.listen-address=127.0.0.1:29093', containers['alertmanager']['args'])
        self.assertIn('--cluster.listen-address=', containers['alertmanager']['args'])
        self.assertIn('--web.listen-address=127.0.0.1:29115', containers['blackbox']['args'])
        self.assertIn('--web.listen-address=127.0.0.1:29100', containers['node-exporter']['args'])
        grafana_env = {entry['name']: entry['value'] for entry in containers['grafana']['env']}
        self.assertEqual(grafana_env['GF_SERVER_HTTP_ADDR'], '127.0.0.1')
        self.assertEqual(grafana_env['GF_SERVER_HTTP_PORT'], '23000')
        receiver_env = {
            entry['name']: entry['value'] for entry in containers['alert-journal']['env']
        }
        self.assertEqual(receiver_env['ALERT_JOURNAL_PORT'], '29080')
        self.assertEqual(set(containers['alert-journal']['readinessProbe']['exec']['command'][3:]),
                         {'29090', '29093', '23000', '29100', '29115', '29080'})
        rendered = json.dumps(render(settings=settings))
        self.assertNotIn('0.0.0.0:', rendered)
        self.assertNotIn('172.31.240.', rendered)

    def test_invalid_settings_and_public_ip_are_rejected(self):
        bad_settings = [
            {},
            monitoring_settings(PROMETHEUS_PORT=80),
            monitoring_settings(PROMETHEUS_PORT=65536),
            monitoring_settings(PROMETHEUS_PORT=True),
            monitoring_settings(PROMETHEUS_PORT='19090'),
            monitoring_settings(ALERTMANAGER_PORT=19090),
        ]
        for settings in bad_settings:
            with self.subTest(settings=settings):
                with self.assertRaises(ValueError):
                    render(settings=settings)
        for ip in ('not-an-ip', '2001:db8::1', 3232235777):
            with self.subTest(ip=ip):
                with self.assertRaises(ValueError):
                    render(ip=ip)

    def test_configmaps_preserve_assets_alerts_and_k3s_render(self):
        settings = monitoring_settings()
        texts = config_texts()
        original_settings = dict(settings)
        original_texts = dict(texts)
        result = k3s_workloads.render(settings, PUBLIC_IP, texts, SECRET_REFS)
        self.assertEqual(settings, original_settings)
        self.assertEqual(texts, original_texts)

        rendered_prometheus = k3s.render(settings, PUBLIC_IP)
        maps = config_maps(result)
        prometheus_data = maps['vault-monitoring-prometheus']
        prometheus = json.loads(prometheus_data['prometheus.yml'])
        self.assertEqual(prometheus, rendered_prometheus['prometheus'])
        self.assertEqual(prometheus['rule_files'], ['/etc/prometheus/alerts.yml'])
        self.assertEqual([job['job_name'] for job in prometheus['scrape_configs']], [
            'auth', 'chat', 'media', 'gateway', 'calls', 'nats', 'redis', 'minio',
            'postgres-auth', 'postgres-chat', 'postgres-media', 'postgres-calls',
            'node', 'alertmanager', 'grafana', 'blackbox', 'prometheus',
            'gateway-ready', 'storage-ready', 'data-tcp',
        ])
        self.assertNotIn('172.31.240.', json.dumps(result))

        alerts = prometheus_data['alerts.yml']
        self.assertTrue(alerts.startswith(texts['alerts.yml'].rstrip() + '\n'))
        self.assertEqual(alerts.count('  - name: vault-chat-probe-presence'), 1)
        rules = rendered_prometheus['presence_alert_group']['rules']
        self.assertEqual(len(rules), 7)
        seen = set()
        for rule in rules:
            key = tuple(sorted(rule['labels'].items()))
            self.assertNotIn(key, seen)
            seen.add(key)
            self.assertIn(f'labels: {json.dumps(rule["labels"])}', alerts)
            self.assertIn(f'for: {rule["for"]}', alerts)
        for name in ('index.html', 'operations.html', 'realtime.html', 'services.html'):
            self.assertEqual(prometheus_data[f'consoles-{name}'], texts[f'consoles/{name}'])
        for name in ('dashboards.css', 'dashboards.js'):
            self.assertEqual(prometheus_data[f'user-{name}'], texts[f'user/{name}'])
        self.assertIn('node_load15', prometheus_data['consoles-operations.html'])

        grafana_data = maps['vault-monitoring-grafana']
        datasources = json.loads(grafana_data['datasources-default.yml'])
        self.assertEqual(datasources, rendered_prometheus['datasources'])
        self.assertEqual(
            grafana_data['provisioning-dashboards-default.yml'],
            texts['grafana/provisioning/dashboards/default.yml'],
        )
        for name in ('overview.json', 'operations.json', 'realtime.json', 'services.json'):
            self.assertEqual(
                grafana_data[f'dashboards-{name}'],
                texts[f'grafana/dashboards/{name}'],
            )
        self.assertIn('node_load15', grafana_data['dashboards-overview.json'])

        alertmanager = json.loads(maps['vault-monitoring-alertmanager']['alertmanager.yml'])
        self.assertEqual(alertmanager, rendered_prometheus['alertmanager'])
        self.assertEqual(maps['vault-monitoring-blackbox']['blackbox.yml'], texts['blackbox.yml'])
        self.assertEqual(maps['vault-monitoring-alert-journal']['alerts.py'], texts['alerts.py'])

    def test_config_aliases_and_absolute_path_mapping_are_accepted(self):
        texts = config_texts()
        alias_texts = {}
        for key, value in texts.items():
            if key.startswith('consoles/'):
                alias = key.rsplit('/', 1)[-1]
            elif key.startswith('user/'):
                alias = key.rsplit('/', 1)[-1]
            elif key.startswith('grafana/dashboards/'):
                alias = key.rsplit('/', 1)[-1]
            elif key == 'grafana/provisioning/dashboards/default.yml':
                alias = 'default.yml'
            elif key == 'alerts.py':
                alias = '/synthetic/scripts/monitoring/alerts.py'
            else:
                alias = '/synthetic/deployments/monitoring/' + key
            alias_texts[alias] = value
        result = render(texts=alias_texts)
        maps = config_maps(result)
        self.assertEqual(maps['vault-monitoring-blackbox']['blackbox.yml'], texts['blackbox.yml'])
        self.assertIn(
            texts['grafana/dashboards/overview.json'],
            maps['vault-monitoring-grafana'].values(),
        )

    def test_resources_and_security_contexts_stay_within_budget(self):
        compose_limits = {
            'prometheus': '256Mi',
            'alertmanager': '96Mi',
            'grafana': '384Mi',
            'node-exporter': '64Mi',
            'blackbox': '64Mi',
            'alert-journal': '32Mi',
        }
        expected_uids = {
            'prometheus': 65534,
            'alertmanager': 65534,
            'grafana': 472,
            'node-exporter': 65534,
            'blackbox': 65534,
            'alert-journal': 65534,
        }
        containers = containers_by_name(render())
        for name, container in containers.items():
            with self.subTest(container=name):
                resources = container['resources']
                self.assertEqual(set(resources), {'requests', 'limits'})
                for section in ('requests', 'limits'):
                    self.assertEqual(set(resources[section]), {'cpu', 'memory'})
                    self.assertGreater(cpu_millis(resources[section]['cpu']), 0)
                    self.assertGreater(memory_bytes(resources[section]['memory']), 0)
                self.assertLessEqual(
                    cpu_millis(resources['requests']['cpu']),
                    cpu_millis(resources['limits']['cpu']),
                )
                self.assertLessEqual(
                    memory_bytes(resources['requests']['memory']),
                    memory_bytes(resources['limits']['memory']),
                )
                self.assertLessEqual(
                    memory_bytes(resources['limits']['memory']),
                    memory_bytes(compose_limits[name]),
                )
                self.assertEqual(resources['limits']['memory'], compose_limits[name])

                context = container['securityContext']
                self.assertIs(context['runAsNonRoot'], True)
                self.assertEqual(context['runAsUser'], expected_uids[name])
                self.assertEqual(context['runAsGroup'], expected_uids[name])
                self.assertGreater(context['runAsUser'], 0)
                self.assertIs(context['allowPrivilegeEscalation'], False)
                self.assertIs(context['readOnlyRootFilesystem'], True)
                self.assertEqual(context['capabilities'], {'drop': ['ALL']})
                self.assertEqual(context['seccompProfile'], {'type': 'RuntimeDefault'})
                self.assertNotIn('privileged', context)

    def test_grafana_secret_is_mounted_only_in_grafana_with_only_its_key(self):
        result = render()
        containers = containers_by_name(result)
        spec = pod_spec(result)
        secret_volumes = {
            volume['name']: volume['secret']
            for volume in spec['volumes'] if 'secret' in volume
        }
        self.assertEqual(set(secret_volumes), {
            'grafana-secret', 'prometheus-minio-metrics',
        })
        self.assertEqual(secret_volumes['grafana-secret']['secretName'], 'vault-monitoring-secrets')
        self.assertEqual(secret_volumes['grafana-secret']['items'], [{
            'key': 'grafana_admin_password',
            'path': 'grafana_admin_password',
        }])
        minio_secret = secret_volumes['prometheus-minio-metrics']
        self.assertEqual(minio_secret['secretName'], 'vault-minio-metrics-token')
        self.assertEqual(minio_secret['items'], [{'key': 'token', 'path': 'token'}])
        mounted_by = {
            name: [mount['name'] for mount in container.get('volumeMounts', [])]
            for name, container in containers.items()
        }
        self.assertIn('grafana-secret', mounted_by['grafana'])
        self.assertIn('prometheus-minio-metrics', mounted_by['prometheus'])
        for name in containers:
            if name != 'grafana':
                self.assertNotIn('grafana-secret', mounted_by[name])
            if name != 'prometheus':
                self.assertNotIn('prometheus-minio-metrics', mounted_by[name])
        prometheus_mounts = {
            mount['name']: mount for mount in containers['prometheus']['volumeMounts']
        }
        token_mount = prometheus_mounts['prometheus-minio-metrics']
        self.assertEqual(token_mount['mountPath'], '/run/secrets/minio-metrics')
        self.assertIs(token_mount['readOnly'], True)
        self.assertNotIn('subPath', token_mount)
        grafana_env = {entry['name']: entry['value'] for entry in containers['grafana']['env']}
        self.assertEqual(
            grafana_env['GF_SECURITY_ADMIN_PASSWORD__FILE'],
            '/run/secrets/grafana_admin_password',
        )
        self.assertNotIn('GF_SECURITY_ADMIN_PASSWORD', grafana_env)
        alertmanager = json.loads(
            config_maps(result)['vault-monitoring-alertmanager']['alertmanager.yml']
        )
        self.assertNotIn('telegram_configs', alertmanager['receivers'][0])
        rendered = json.dumps(result)
        for forbidden in ('s3-root', 's3-media', 'MINIO_ROOT_USER', 'MINIO_ROOT_PASSWORD',
                          'S3_ROOT_ACCESS_KEY', 'S3_ROOT_SECRET_KEY', 'S3_ACCESS_KEY', 'S3_SECRET_KEY'):
            self.assertNotIn(forbidden, rendered)

    def test_telegram_requires_both_parts_and_fails_closed_without_restricted_egress(self):
        token_ref = {'name': 'vault-monitoring-secrets', 'key': 'telegram_token'}
        partial_refs = [
            {**SECRET_REFS, 'telegram': {'token': token_ref}},
            {**SECRET_REFS, 'telegram': {'token': {'name': 'vault-monitoring-secrets'}, 'chat_id': 12345}},
            {**SECRET_REFS, 'telegram': {'chat_id': 12345}},
            {**SECRET_REFS, 'telegram_token': token_ref},
            {**SECRET_REFS, 'telegram_chat_id': 12345},
        ]
        for refs in partial_refs:
            with self.subTest(refs=refs):
                with self.assertRaises(ValueError):
                    render(refs=refs)
        for chat_id in (0, True, '12345', 2 ** 63):
            with self.subTest(chat_id=chat_id):
                with self.assertRaises(ValueError):
                    render(
                        refs={**SECRET_REFS, 'telegram': {
                            'token': token_ref, 'chat_id': chat_id,
                        }},
                        telegram_egress_cidrs=TELEGRAM_EGRESS,
                    )

        valid_refs = {
            **SECRET_REFS,
            'telegram': {'token': token_ref, 'chat_id': 12345},
        }
        with self.assertRaisesRegex(ValueError, 'egress'):
            render(refs=valid_refs)
        for bad_egress in (
            ['0.0.0.0/0'],
            ['10.0.0.1/32'],
            ['149.154.167.0/24'],
            ['not-an-ip'],
            '149.154.167.220',
        ):
            with self.subTest(egress=bad_egress):
                with self.assertRaises(ValueError):
                    render(refs=valid_refs, telegram_egress_cidrs=bad_egress)

        result = render(refs=valid_refs, telegram_egress_cidrs=TELEGRAM_EGRESS)
        maps = config_maps(result)
        alertmanager = json.loads(maps['vault-monitoring-alertmanager']['alertmanager.yml'])
        receiver = alertmanager['receivers'][0]
        self.assertEqual(receiver['telegram_configs'], [{
            'bot_token_file': '/run/secrets/monitoring/telegram_token',
            'chat_id': 12345,
            'send_resolved': True,
            'message': '{{ .Status }}: {{ .CommonLabels.alertname }}\n'
                       '{{ .CommonAnnotations.summary }}',
        }])
        spec = pod_spec(result)
        telegram_volumes = [
            volume for volume in spec['volumes']
            if volume['name'] == 'alertmanager-telegram'
        ]
        self.assertEqual(len(telegram_volumes), 1)
        self.assertEqual(telegram_volumes[0]['secret']['secretName'], 'vault-monitoring-secrets')
        self.assertEqual(telegram_volumes[0]['secret']['items'], [{
            'key': 'telegram_token',
            'path': 'telegram_token',
        }])
        for name, container in containers_by_name(result).items():
            mounts = [mount['name'] for mount in container.get('volumeMounts', [])]
            if name == 'alertmanager':
                self.assertIn('alertmanager-telegram', mounts)
            else:
                self.assertNotIn('alertmanager-telegram', mounts)
            if name == 'grafana':
                self.assertIn('grafana-secret', mounts)
            else:
                self.assertNotIn('grafana-secret', mounts)

        policies = items_of(result, 'NetworkPolicy')
        egress = next(p for p in policies if p['metadata']['name'] == 'monitoring-egress')
        telegram_rules = [
            rule for rule in egress['spec']['egress']
            if any(
                peer.get('ipBlock', {}).get('cidr') == '149.154.167.220/32'
                for peer in rule.get('to', [])
            )
        ]
        self.assertEqual(len(telegram_rules), 1)
        self.assertEqual(telegram_rules[0]['ports'], [{'port': 443, 'protocol': 'TCP'}])
        self.assertNotIn('0.0.0.0/0', json.dumps(result))

    def test_flat_secret_reference_shape_also_works(self):
        refs = {
            'name': 'vault-monitoring-secrets',
            'grafana_key': 'grafana_admin_password',
        }
        result = render(refs=refs)
        containers = containers_by_name(result)
        self.assertIn('grafana-secret', [
            mount['name'] for mount in containers['grafana']['volumeMounts']
        ])

    def test_persistent_claims_are_separate_retained_and_do_not_reuse_docker_volumes(self):
        result = render()
        claims = items_of(result, 'PersistentVolumeClaim')
        self.assertEqual(len(claims), 3)
        claim_names = set()
        for claim in claims:
            self.assertEqual(claim['metadata']['namespace'], 'vault-chat-monitoring')
            self.assertEqual(claim['spec']['storageClassName'], 'vault-retain')
            self.assertEqual(claim['spec']['accessModes'], ['ReadWriteOnce'])
            self.assertGreater(
                memory_bytes(claim['spec']['resources']['requests']['storage']),
                0,
            )
            claim_names.add(claim['metadata']['name'])
        self.assertEqual(len(claim_names), 3)
        spec = pod_spec(result)
        pvc_volumes = {
            volume['name']: volume['persistentVolumeClaim']['claimName']
            for volume in spec['volumes'] if 'persistentVolumeClaim' in volume
        }
        self.assertEqual(set(pvc_volumes.values()), claim_names)
        containers = containers_by_name(result)
        prometheus_mounts = {
            mount['name']: mount['mountPath'] for mount in containers['prometheus']['volumeMounts']
        }
        alertmanager_mounts = {
            mount['name']: mount['mountPath'] for mount in containers['alertmanager']['volumeMounts']
        }
        grafana_mounts = {
            mount['name']: mount['mountPath'] for mount in containers['grafana']['volumeMounts']
        }
        self.assertEqual(prometheus_mounts['prometheus-data'], '/prometheus')
        self.assertEqual(alertmanager_mounts['alertmanager-data'], '/alertmanager')
        self.assertEqual(grafana_mounts['grafana-data'], '/var/lib/grafana')
        self.assertEqual(len({
            pvc_volumes['prometheus-data'],
            pvc_volumes['alertmanager-data'],
            pvc_volumes['grafana-data'],
        }), 3)

        prometheus_args = containers['prometheus']['args']
        self.assertIn('--storage.tsdb.path=/prometheus', prometheus_args)
        self.assertIn('--storage.tsdb.retention.time=3d', prometheus_args)
        self.assertIn('--storage.tsdb.retention.size=512MB', prometheus_args)
        for volume in spec['volumes']:
            if 'hostPath' in volume:
                self.assertFalse(volume['hostPath'].get('path', '').startswith('/var/lib/docker'))

    def test_tmp_empty_dir_is_only_grafana_tmp(self):
        result = render()
        spec = pod_spec(result)
        empty = [volume for volume in spec['volumes'] if 'emptyDir' in volume]
        self.assertEqual(len(empty), 1)
        self.assertEqual(empty[0]['name'], 'grafana-tmp')
        for name, container in containers_by_name(result).items():
            for mount in container.get('volumeMounts', []):
                if mount['name'] == 'grafana-tmp':
                    self.assertEqual(name, 'grafana')
                    self.assertEqual(mount['mountPath'], '/tmp')
                else:
                    self.assertNotEqual(mount.get('mountPath'), '/tmp')
        allowed_types = {'configMap', 'secret', 'persistentVolumeClaim', 'emptyDir', 'hostPath'}
        for volume in spec['volumes']:
            self.assertTrue(set(volume) & allowed_types, volume)

    def test_node_exporter_is_only_hostpath_exception_with_readonly_recursive_mounts(self):
        result = render()
        containers = containers_by_name(result)
        spec = pod_spec(result)
        host_volumes = {
            volume['name']: volume['hostPath']
            for volume in spec['volumes'] if 'hostPath' in volume
        }
        self.assertEqual(set(host_volumes), {
            'host-root', 'host-proc', 'host-sys', 'host-textfile',
        })
        self.assertEqual(host_volumes['host-root'], {'path': '/', 'type': 'Directory'})
        self.assertEqual(host_volumes['host-proc'], {'path': '/proc', 'type': 'Directory'})
        self.assertEqual(host_volumes['host-sys'], {'path': '/sys', 'type': 'Directory'})
        self.assertEqual(
            host_volumes['host-textfile'],
            {'path': '/var/lib/vault-chat/metrics', 'type': 'Directory'},
        )
        for path in host_volumes.values():
            self.assertNotIn('DirectoryOrCreate', path['type'])

        node_mounts = {
            mount['mountPath']: mount
            for mount in containers['node-exporter']['volumeMounts']
            if mount['name'] in host_volumes
        }
        self.assertEqual(set(node_mounts), {
            '/host/root', '/host/proc', '/host/sys', '/textfile',
        })
        for mount in node_mounts.values():
            self.assertIs(mount['readOnly'], True)
            self.assertEqual(mount['recursiveReadOnly'], 'Enabled')
            self.assertEqual(mount['mountPropagation'], 'None')
        for name, container in containers.items():
            if name == 'node-exporter':
                continue
            for mount in container.get('volumeMounts', []):
                self.assertNotIn(mount['name'], host_volumes)

        args = containers['node-exporter']['args']
        self.assertIn('--path.rootfs=/host/root', args)
        self.assertIn('--path.procfs=/host/proc', args)
        self.assertIn('--path.sysfs=/host/sys', args)
        self.assertIn('--collector.textfile.directory=/textfile', args)
        self.assertEqual(
            containers['node-exporter']['securityContext']['runAsUser'],
            65534,
        )
        self.assertNotIn('hostPID', spec)
        self.assertNotIn('hostNetwork', spec)

    def test_network_policies_are_split_direction_and_exact(self):
        result = render()
        policies = items_of(result, 'NetworkPolicy')
        self.assertEqual(len(policies), 2)
        ingress_deny = next(p for p in policies if p['metadata']['name'] == 'default-deny-ingress')
        egress_policy = next(p for p in policies if p['metadata']['name'] == 'monitoring-egress')
        for policy in policies:
            self.assertEqual(policy['metadata']['namespace'], 'vault-chat-monitoring')
            policy_types = policy['spec']['policyTypes']
            self.assertEqual(len(policy_types), 1)
            self.assertNotIn('ingress', policy['spec'])
            if policy is ingress_deny:
                self.assertNotIn('egress', policy['spec'])
        self.assertEqual(ingress_deny['spec'], {
            'podSelector': {},
            'policyTypes': ['Ingress'],
        })
        self.assertEqual(egress_policy['spec']['podSelector'], {
            'matchLabels': {'app': 'monitoring'},
        })
        self.assertEqual(egress_policy['spec']['policyTypes'], ['Egress'])
        self.assertNotIn('ingress', egress_policy['spec'])

        expected_apps = {
            ('auth', 9100), ('chat', 9100), ('media', 9100), ('gateway', 9100),
            ('calls', 50056), ('nats', 7777), ('minio', 9000),
            ('redis', 9121), ('redis', 6379),
            ('auth-postgres', 5432), ('chat-postgres', 5432),
            ('media-postgres', 5432), ('calls-postgres', 5432),
            *[(f'{d}-postgres', 9187) for d in ('auth', 'chat', 'media', 'calls')],
        }
        app_targets = set()
        dns_targets = []
        ip_targets = []
        for rule in egress_policy['spec']['egress']:
            self.assertIn('ports', rule)
            self.assertTrue(rule['to'])
            for peer in rule['to']:
                if 'ipBlock' in peer:
                    ip_targets.append((peer['ipBlock']['cidr'], tuple(
                        (port['port'], port['protocol']) for port in rule['ports']
                    )))
                else:
                    namespace = peer['namespaceSelector']['matchLabels'][
                        'kubernetes.io/metadata.name'
                    ]
                    app = peer['podSelector']['matchLabels'].get('app')
                    if namespace == 'vault-chat':
                        self.assertEqual(len(rule['ports']), 1)
                        self.assertEqual(rule['ports'][0]['protocol'], 'TCP')
                        app_targets.add((app, rule['ports'][0]['port']))
                    elif namespace == 'kube-system':
                        self.assertEqual(
                            peer['podSelector'],
                            {'matchLabels': {'k8s-app': 'kube-dns'}},
                        )
                        dns_targets.append(tuple(
                            (port['port'], port['protocol']) for port in rule['ports']
                        ))
                    else:
                        self.fail(f'Unexpected namespace peer: {namespace}')
        self.assertEqual(app_targets, expected_apps)
        self.assertNotIn(('profile-cache', 6379), app_targets)
        self.assertNotIn(('nats', 4222), app_targets)
        self.assertEqual(dns_targets, [((53, 'UDP'), (53, 'TCP'))])
        self.assertEqual(ip_targets, [(f'{PUBLIC_IP}/32', ((443, 'TCP'),))])
        self.assertNotIn('0.0.0.0/0', json.dumps(result))
        for rule in egress_policy['spec']['egress']:
            for port in rule['ports']:
                self.assertIn(port['protocol'], {'TCP', 'UDP'})

    def test_k3s_renders_only_k3s_haproxy_nats_redis_postgres_minio_alert_rules_with_distinct_labels(self):
        shared = (ROOT / 'deployments/monitoring/alerts.yml').read_text()
        for token in ('haproxy_', 'HAProxyMetrics', 'HAProxyGateway',
                      'NATSMetrics', 'NATSHealth', 'gnatsd_',
                      'redis_', 'RedisMetrics', 'RedisHealth',
                      'minio_', 'MinIOMetrics', 'minio_cluster_'):
            self.assertNotIn(token, shared)
        result = render()
        maps = config_maps(result)
        alerts = maps['vault-monitoring-prometheus']['alerts.yml']
        expected = {
            'HAProxyMetricsUnavailable': (
                'haproxy_scrape_success{job="node"} == 0 '
                'or absent(haproxy_scrape_success{job="node"})',
                'node', 'haproxy', 'critical', 'scrape',
                'HAProxy metrics scrape failed or is absent',
            ),
            'HAProxyMetricsStale': (
                'time() - haproxy_scrape_timestamp_seconds{job="node"} > 180 '
                'or absent(haproxy_scrape_timestamp_seconds{job="node"})',
                'node', 'haproxy', 'warning', 'timestamp',
                'HAProxy scrape timestamp is older than 180 seconds or absent',
            ),
            'HAProxyGatewaySlotsUnavailable': (
                'sum(haproxy_server_status{job="node",proxy="gateways",state="UP"}) == 0 '
                'and on() (haproxy_scrape_success{job="node"} == 1)',
                'node', 'haproxy', 'critical', 'gateways',
                'All HAProxy gateway slots are unavailable while the scrape succeeded',
            ),
            'NATSMetricsUnavailable': (
                'up{job="nats"} == 0',
                'nats', 'nats', 'critical', 'up',
                'NATS metrics target is down',
            ),
            'NATSHealthUnhealthy': (
                'up{job="nats"} == 1 unless on(instance) '
                '(gnatsd_healthz_js_enabled_only_status_value{job="nats",value="ok"} == 1)',
                'nats', 'nats', 'critical', 'health',
                'NATS health check is not ok',
            ),
            'RedisMetricsUnavailable': (
                'up{job="redis"} == 0 or absent(up{job="redis"})',
                'redis', 'redis', 'critical', 'up',
                'Redis native metrics target is down',
            ),
            'RedisHealthUnhealthy': (
                'up{job="redis"} == 1 unless on(instance) (redis_up{job="redis"} == 1)',
                'redis', 'redis', 'critical', 'health',
                'Redis exporter cannot reach Redis',
            ),
            'MinIOMetricsUnavailable': (
                'up{job="minio"} == 0 or absent(up{job="minio"}) '
                'or minio_cluster_health_status{job="minio"} != 1 '
                'or absent(minio_cluster_health_status{job="minio"})',
                'minio', 'minio', 'critical', 'scrape',
                'MinIO metrics scrape or cluster health is unavailable',
            ),
        }
        seen = set()
        for name, (expr, job, service, severity, condition, summary) in expected.items():
            with self.subTest(alert=name):
                block = alerts.split(f'      - alert: {name}\n', 1)
                self.assertEqual(len(block), 2)
                rest = block[1].split('      - alert: ', 1)[0]
                self.assertIn(f'        expr: {expr}\n', rest)
                self.assertIn('        for: 2m\n', rest)
                labels = {
                    'severity': severity,
                    'job': job,
                    'service': service,
                    'condition': condition,
                }
                self.assertIn(f'        labels: {json.dumps(labels)}\n', rest)
                self.assertIn(
                    f'        annotations: {{summary: {json.dumps(summary)}}}\n',
                    rest,
                )
                key = tuple(sorted(labels.items()))
                self.assertNotIn(key, seen)
                seen.add(key)
        for metric in (
            'haproxy_scrape_success',
            'haproxy_scrape_timestamp_seconds',
            'haproxy_server_status',
            'gnatsd_healthz_js_enabled_only_status_value',
            'redis_up',
            'minio_cluster_health_status',
        ):
            self.assertIn(metric, alerts)
        self.assertEqual(alerts.count('  - name: vault-chat-probe-presence'), 1)

    def test_ha_profile_alert_is_opt_in_and_keeps_default_nats_rules(self):
        default = render()
        default_alerts = config_maps(default)['vault-monitoring-prometheus']['alerts.yml']
        self.assertNotIn('NATSHAHealthyTargetsLow', default_alerts)
        self.assertNotIn('(count((up{job="nats"} == 1) and on(instance) (gnatsd_healthz_js_enabled_only_status_value{job="nats",value="ok"} == 1)) or vector(0)) < 3',
                         default_alerts)
        self.assertEqual(default_alerts.count('      - alert: NATSMetricsUnavailable\n'), 1)
        self.assertEqual(default_alerts.count('      - alert: NATSHealthUnhealthy\n'), 1)

        ha = render(ha=True)
        ha_alerts = config_maps(ha)['vault-monitoring-prometheus']['alerts.yml']
        expected_expr = '(count((up{job="nats"} == 1) and on(instance) (gnatsd_healthz_js_enabled_only_status_value{job="nats",value="ok"} == 1)) or vector(0)) < 3'
        self.assertIn(f'      - alert: NATSHAHealthyTargetsLow\n'
                      f'        expr: {expected_expr}\n'
                      f'        for: 2m\n', ha_alerts)
        labels = {
            'severity': 'critical',
            'job': 'nats',
            'service': 'nats',
            'condition': 'ha_targets',
            'profile': 'ha',
        }
        self.assertIn(f'        labels: {json.dumps(labels)}\n', ha_alerts)
        self.assertEqual(ha_alerts.count('      - alert: NATSHAHealthyTargetsLow\n'), 1)
        self.assertEqual(ha_alerts.count('      - alert: NATSMetricsUnavailable\n'), 1)
        self.assertEqual(ha_alerts.count('      - alert: NATSHealthUnhealthy\n'), 1)
        ha_prometheus = json.loads(
            config_maps(ha)['vault-monitoring-prometheus']['prometheus.yml'])
        nats_job = next(job for job in ha_prometheus['scrape_configs']
                        if job['job_name'] == 'nats')
        self.assertEqual(nats_job['dns_sd_configs'][0]['names'],
                         [f'nats-ha-metrics.{k3s.SERVICE_DOMAIN}'])
        self.assertNotIn(f'nats-metrics.{k3s.SERVICE_DOMAIN}',
                         nats_job['dns_sd_configs'][0]['names'])

        self.assertEqual(render(ha=False), default)
        for bad in (1, 0, 'ha', 'true', None, [], {}):
            with self.subTest(ha=bad):
                with self.assertRaises(ValueError):
                    render(ha=bad)

    def test_k3s_native_alerts_are_cluster_only(self):
        shared = (ROOT / 'deployments/monitoring/alerts.yml').read_text()
        self.assertNotIn('K3sAPIMetrics', shared)
        alerts = config_maps(render())['vault-monitoring-prometheus']['alerts.yml']
        self.assertIn('alert: K3sAPIMetricsUnavailable', alerts)
        self.assertIn('k3s_api_scrape_success{job="node"} == 0 or absent(k3s_api_scrape_success{job="node"})', alerts)
        self.assertIn('alert: K3sAPIMetricsStale', alerts)
        self.assertIn('time() - k3s_api_scrape_timestamp_seconds{job="node"} > 180', alerts)

    def test_coturn_alerts_are_cluster_only_and_staleness_is_detected(self):
        shared = (ROOT / 'deployments/monitoring/alerts.yml').read_text()
        self.assertNotIn('CoturnMetrics', shared)
        alerts = config_maps(render())['vault-monitoring-prometheus']['alerts.yml']
        self.assertIn('alert: CoturnMetricsUnavailable', alerts)
        self.assertIn('coturn_scrape_success{job="node"} == 0 or absent(coturn_scrape_success{job="node"})', alerts)
        self.assertIn('alert: CoturnMetricsStale', alerts)
        self.assertIn('time() - coturn_scrape_timestamp_seconds{job="node"} > 180', alerts)

    def test_postgres_alerts_are_cluster_only_and_per_domain(self):
        shared = (ROOT / 'deployments/monitoring/alerts.yml').read_text()
        self.assertNotIn('PostgresMetricsUnavailable', shared)
        self.assertNotIn('pg_exporter_last_scrape_error', shared)
        alerts = config_maps(render())['vault-monitoring-prometheus']['alerts.yml']
        self.assertEqual(alerts.count('      - alert: PostgresMetricsUnavailable\n'), 4)
        for domain in ('auth', 'chat', 'media', 'calls'):
            job = f'postgres-{domain}'
            expected = (f'up{{job="{job}"}} == 0 or absent(up{{job="{job}"}}) '
                        f'or pg_up{{job="{job}"}} == 0 or absent(pg_up{{job="{job}"}}) '
                        f'or pg_exporter_last_scrape_error{{job="{job}"}} == 1')
            self.assertIn(f'expr: {expected}\n', alerts)
            self.assertIn(json.dumps({'severity': 'critical', 'job': job, 'service': 'postgres',
                                      'condition': 'scrape'}), alerts)

    def test_config_text_inputs_are_strictly_validated(self):
        with self.assertRaises(ValueError):
            render(texts=[])
        missing = config_texts()
        del missing['alerts.py']
        with self.assertRaises(ValueError):
            render(texts=missing)
        with self.assertRaises(ValueError):
            render(texts={**config_texts(), 'unknown.yml': 'x'})
        with self.assertRaises(ValueError):
            render(texts={**config_texts(), 'alerts.yml': ''})
        with self.assertRaises(ValueError):
            render(texts={**config_texts(), 'alerts.yml': 42})
        duplicate = config_texts()
        duplicate['/synthetic/deployments/monitoring/alerts.yml'] = duplicate['alerts.yml']
        with self.assertRaises(ValueError):
            render(texts=duplicate)

    def test_secret_reference_validation_rejects_missing_or_bad_names(self):
        for refs in (
            None,
            {'grafana': {'name': 'Bad_Name', 'key': 'grafana_admin_password'}},
            {'grafana': {'name': 'valid-secret', 'key': 'bad/key'}},
            {'grafana': {'name': 'valid-secret'}},
            {'name': 'valid-secret'},
        ):
            with self.subTest(refs=refs):
                with self.assertRaises(ValueError):
                    k3s_workloads.render(
                        monitoring_settings(), PUBLIC_IP, config_texts(), refs,
                    )


if __name__ == '__main__':
    unittest.main()

class PatroniMonitoringOptIn(unittest.TestCase):
    def test_exact_member_jobs_alerts_egress_and_grafana(self):
        texts=config_texts()
        texts['grafana/dashboards/services.json']=(ROOT/'deployments/monitoring/grafana/dashboards/services.json').read_text()
        default=render(texts=texts)
        result=render(texts=texts,ha=True,patroni=True)
        cms={x['metadata']['name']:x['data'] for x in items_of(result,'ConfigMap')}
        data=cms['vault-monitoring-prometheus']
        jobs={x['job_name']:x for x in json.loads(data['prometheus.yml'])['scrape_configs']}
        for domain in ('auth','chat','media','calls'):
            self.assertEqual(len(jobs['postgres-'+domain]['static_configs']),3)
        self.assertIn('PatroniDomainTopologyInvalid',data['alerts.yml'])
        self.assertNotIn('PostgresMetricsUnavailable',data['alerts.yml'])
        self.assertIn('member=~"0|1|2"',data['alerts.yml'])
        policies={x['metadata']['name']:x for x in items_of(result,'NetworkPolicy')}
        self.assertIn('patroni-exporter-egress',policies)
        base=json.dumps(policies['monitoring-egress'])
        self.assertNotIn('auth-postgres',base)
        self.assertNotIn('5432',base)
        dashboard=json.loads(cms['vault-monitoring-grafana']['dashboards-services.json'])
        panels={p['id']:p for p in dashboard['panels']}
        self.assertEqual(panels[34]['targets'][0]['legendFormat'],'{{job}}/{{member}}')
        self.assertIn('and on(job,instance)',panels[22]['targets'][0]['expr'])
        self.assertIn('and on(job,instance)',panels[23]['targets'][0]['expr'])
        self.assertNotIn('patroni-exporter-egress',json.dumps(default))
        with self.assertRaises(ValueError):render(texts=texts,patroni='yes')
