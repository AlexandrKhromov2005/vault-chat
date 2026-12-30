"""Monitoring secrets, alert privacy and operational signals."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts/monitoring' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Monitoring(unittest.TestCase):
    def test_grafana_uses_the_bundled_plugin_without_auto_updates(self):
        compose = (ROOT / 'deployments/docker-compose.monitoring.yml').read_text()
        self.assertIn("GF_PLUGINS_PREINSTALL_DISABLED: 'true'", compose)
        self.assertIn("GF_PLUGINS_PREINSTALL_AUTO_UPDATE: 'false'", compose)
        self.assertIn("read_only: true", compose)

    def test_dashboard_queries_are_consistent_and_focus_on_host_interfaces(self):
        dashboards = ROOT / 'deployments/monitoring/grafana/dashboards'
        for name in ('overview', 'services'):
            data = json.loads((dashboards / f'{name}.json').read_text())
            self.assertEqual(data['panels'][0]['targets'][0]['expr'],
                             'up{job=~"auth|chat|media|gateway|calls"}')
        operations = json.loads((dashboards / 'operations.json').read_text())
        queries = {panel['id']: panel['targets'][0]['expr'] for panel in operations['panels']}
        self.assertIn('veth.*|br-.*|docker.*|cni.*|flannel.*', queries[7])
        self.assertEqual(queries[10], 'count(ALERTS{alertstate="firing"}) or vector(0)')
        for dashboard in dashboards.glob('*.json'):
            for panel in json.loads(dashboard.read_text())['panels']:
                defaults = panel['fieldConfig']['defaults']
                if defaults.get('unit') == 'percentunit':
                    self.assertEqual((defaults.get('min'), defaults.get('max')), (0, 1))
        console = (ROOT / 'deployments/monitoring/consoles/operations.html').read_text()
        self.assertIn('veth.*|br-.*|docker.*|cni.*|flannel.*', console)
        self.assertIn('count(ALERTS{alertstate=&quot;firing&quot;}) or vector(0)', console)

    def test_services_dashboard_adds_k3s_native_haproxy_panels(self):
        dashboards = ROOT / 'deployments/monitoring/grafana/dashboards'
        data = json.loads((dashboards / 'services.json').read_text())
        self.assertEqual(len(data['panels']), 34)
        ids = [panel['id'] for panel in data['panels']]
        self.assertEqual(len(ids), len(set(ids)))
        positions = [
            tuple(panel['gridPos'][key] for key in ('x', 'y', 'w', 'h'))
            for panel in data['panels']
        ]
        self.assertEqual(len(positions), len(set(positions)))
        panels = {panel['id']: panel for panel in data['panels']}
        expected = {
            11: (
                'haproxy_backend_current_sessions{job="node",proxy="gateways"}',
                'short',
            ),
            12: (
                'sum(haproxy_server_status{job="node",proxy="gateways",state="UP"})',
                'short',
            ),
            13: (
                'sum(rate(haproxy_backend_connection_errors_total'
                '{job="node",proxy="gateways"}[$__rate_interval]))',
                'ops',
            ),
        }
        for panel_id, (expr, unit) in expected.items():
            with self.subTest(panel=panel_id):
                panel = panels[panel_id]
                self.assertEqual(panel['type'], 'timeseries')
                self.assertEqual(panel['datasource'], {
                    'type': 'prometheus', 'uid': 'vault-prometheus',
                })
                self.assertEqual([target['expr'] for target in panel['targets']], [expr])
                self.assertEqual(panel['fieldConfig']['defaults']['unit'], unit)
        for panel in data['panels']:
            if panel['id'] in expected:
                continue
            self.assertNotIn('haproxy_', panel['targets'][0]['expr'])
        # Native HAProxy textfile families remain exact K3s-only names.
        native = load('haproxy_native')
        self.assertEqual(native.SCRAPE_SUCCESS_METRIC, 'haproxy_scrape_success')
        self.assertEqual(native.SCRAPE_TIMESTAMP_METRIC,
                         'haproxy_scrape_timestamp_seconds')
        self.assertEqual(native.NATIVE_METRICS, (
            'haproxy_backend_current_sessions',
            'haproxy_server_status',
            'haproxy_backend_connection_errors_total',
        ))

    def test_k3s_dashboard_only_bounded_aggregate_metrics(self):
        data = json.loads((ROOT / 'deployments/monitoring/grafana/dashboards/services.json').read_text())
        panels = {p['id']: p for p in data['panels']}
        expect = {30:'rate(k3s_api_requests_total{job="node"}[$__rate_interval])',
                  31:'k3s_api_inflight_requests{job="node"}', 32:'k3s_process_resident_memory_bytes{job="node"}',
                  33:'rate(k3s_process_cpu_seconds_total{job="node"}[$__rate_interval])'}
        for pid, expr in expect.items():
            self.assertEqual([t['expr'] for t in panels[pid]['targets']], [expr])

    def test_coturn_dashboard_rates_use_only_aggregate_textfile(self):
        data = json.loads((ROOT / 'deployments/monitoring/grafana/dashboards/services.json').read_text())
        panels = {p['id']: p for p in data['panels']}
        self.assertEqual([t['expr'] for t in panels[27]['targets']], [
            f'rate(coturn_peer_{d}_bytes_total{{job="node"}}[$__rate_interval])' for d in ('received', 'sent')])
        self.assertEqual([t['expr'] for t in panels[28]['targets']], [
            f'rate(coturn_peer_{d}_packets_total{{job="node"}}[$__rate_interval])' for d in ('received', 'sent')])

    def test_minio_dashboard_only_cluster_aggregates(self):
        data = json.loads((ROOT / 'deployments/monitoring/grafana/dashboards/services.json').read_text())
        panels = {p['id']: p for p in data['panels']}
        expect = {24: ['sum(minio_cluster_capacity_usable_free_bytes{job="minio"})',
                       'sum(minio_cluster_capacity_usable_total_bytes{job="minio"})'],
                  25: [f'sum(minio_cluster_{n}_total{{job="minio"}})' for n in ('drive_online', 'drive_offline', 'nodes_online', 'nodes_offline')],
                  26: ['minio_cluster_health_status{job="minio"}']}
        for pid, expr in expect.items():
            self.assertEqual([t['expr'] for t in panels[pid]['targets']], expr)

    def test_postgres_dashboard_only_known_domain_aggregates(self):
        data = json.loads((ROOT / 'deployments/monitoring/grafana/dashboards/services.json').read_text())
        panels = {p['id']: p for p in data['panels']}
        selector = '{job=~"postgres-auth|postgres-chat|postgres-media|postgres-calls",datname=~"auth_db|chat_db|media_db|calls_db"}'
        self.assertEqual([t['expr'] for t in panels[22]['targets']],
                         [f'sum by (datname) (pg_stat_database_numbackends{selector})'])
        self.assertEqual(panels[22]['fieldConfig']['defaults']['unit'], 'short')
        self.assertEqual([t['expr'] for t in panels[23]['targets']],
                         [f'sum by (datname) (rate(pg_stat_database_xact_{m}{selector}[$__rate_interval]))' for m in ('commit', 'rollback')])
        self.assertEqual(panels[23]['fieldConfig']['defaults']['unit'], 'ops')
        self.assertEqual([t['expr'] for t in panels[34]['targets']],
                         ['pg_replication_is_replica{job=~"postgres-auth|postgres-chat|postgres-media|postgres-calls"}'])
        defaults = panels[34]['fieldConfig']['defaults']
        self.assertEqual((defaults['min'], defaults['max']), (0, 1))

    def test_services_dashboard_adds_nats_aggregate_panels(self):
        dashboards = ROOT / 'deployments/monitoring/grafana/dashboards'
        data = json.loads((dashboards / 'services.json').read_text())
        panels = {panel['id']: panel for panel in data['panels']}
        expected = {
            14: (
                ['sum(gnatsd_varz_connections{job="nats"})'],
                'short',
            ),
            15: (
                [
                    'sum(rate(gnatsd_varz_in_msgs{job="nats"}[$__rate_interval]))',
                    'sum(rate(gnatsd_varz_out_msgs{job="nats"}[$__rate_interval]))',
                ],
                'ops',
            ),
            16: (
                ['sum(gnatsd_varz_mem{job="nats"})'],
                'bytes',
            ),
            17: (
                [
                    'sum(jetstream_server_total_messages{job="nats"})',
                    'sum(jetstream_server_total_consumers{job="nats"})',
                ],
                'short',
            ),
        }
        for panel_id, (exprs, unit) in expected.items():
            with self.subTest(panel=panel_id):
                panel = panels[panel_id]
                self.assertEqual(panel['type'], 'timeseries')
                self.assertEqual(panel['datasource'], {
                    'type': 'prometheus', 'uid': 'vault-prometheus',
                })
                self.assertEqual([target['expr'] for target in panel['targets']], exprs)
                self.assertEqual(len({target['refId'] for target in panel['targets']}),
                                 len(exprs))
                self.assertEqual(panel['fieldConfig']['defaults']['unit'], unit)
        for panel in data['panels']:
            if panel['id'] in expected:
                continue
            for target in panel['targets']:
                self.assertNotIn('job="nats"', target['expr'])

    def test_services_dashboard_adds_redis_aggregate_panels(self):
        dashboards = ROOT / 'deployments/monitoring/grafana/dashboards'
        data = json.loads((dashboards / 'services.json').read_text())
        panels = {panel['id']: panel for panel in data['panels']}
        expected = {
            18: (
                [
                    'redis_memory_used_bytes{job="redis"}',
                    'redis_memory_max_bytes{job="redis"}',
                ],
                'bytes',
            ),
            19: (
                ['redis_connected_clients{job="redis"}'],
                'short',
            ),
            20: (
                [
                    'rate(redis_keyspace_hits_total{job="redis"}[$__rate_interval])',
                    'rate(redis_keyspace_misses_total{job="redis"}[$__rate_interval])',
                ],
                'ops',
            ),
            21: (
                ['rate(redis_evicted_keys_total{job="redis"}[$__rate_interval])'],
                'ops',
            ),
        }
        for panel_id, (exprs, unit) in expected.items():
            with self.subTest(panel=panel_id):
                panel = panels[panel_id]
                self.assertEqual(panel['type'], 'timeseries')
                self.assertEqual(panel['datasource'], {
                    'type': 'prometheus', 'uid': 'vault-prometheus',
                })
                self.assertEqual([target['expr'] for target in panel['targets']], exprs)
                self.assertEqual(len({target['refId'] for target in panel['targets']}),
                                 len(exprs))
                self.assertEqual(panel['fieldConfig']['defaults']['unit'], unit)
        for panel in data['panels']:
            if panel['id'] in expected:
                continue
            for target in panel['targets']:
                self.assertNotIn('redis_', target['expr'])

    def test_render_preserves_password_and_keeps_secrets_out_of_configs(self):
        config = load('config')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env.vps').write_text('PUBLIC_IP=168.113.171.56\n')
            config.render(root)
            password = (root / 'secrets/grafana_admin_password').read_text()
            config.render(root)
            self.assertEqual(password, (root / 'secrets/grafana_admin_password').read_text())
            for path in (root / 'deployments/monitoring/runtime').rglob('*.yml'):
                self.assertNotIn(password.strip(), path.read_text())
            self.assertEqual((root / '.env.monitoring').stat().st_mode & 0o777, 0o600)
            with (root / '.env.monitoring').open('a') as stream:
                stream.write('GRAFANA_PORT=0\n')
            with self.assertRaises(ValueError):
                config.render(root)

    def test_generated_probe_alert_identities_are_unique(self):
        config = load('config')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env.vps').write_text('PUBLIC_IP=168.113.171.56\n')
            config.render(root)
            generated = (root / 'deployments/monitoring/runtime/alerts.yml').read_text().split(
                '  - name: vault-chat-probe-presence\n    rules:\n', 1)[1]
        rules = []
        for block in generated.split('      - alert: ')[1:]:
            name, _, rest = block.partition('\n')
            lines = rest.splitlines()
            labels_line = next(line for line in lines if line.startswith('        labels: '))
            labels = json.loads(labels_line.removeprefix('        labels: '))
            self.assertEqual(labels['severity'], 'critical')
            self.assertIn(labels['job'], {'gateway-ready', 'storage-ready', 'data-tcp'})
            self.assertTrue(labels['instance'])
            self.assertIn('        for: 5m', lines)
            rules.append((name, tuple(sorted(labels.items()))))
        self.assertEqual(len(rules), 6)
        self.assertEqual(len(rules), len(set(rules)))

    def test_render_uses_fixed_private_addresses_and_migrates_existing_ports(self):
        config = load('config')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env.vps').write_text('PUBLIC_IP=168.113.171.56\n')
            (root / '.env.monitoring').write_text(
                'GRAFANA_PORT=13000\nAUTH_METRICS_HOST_PORT=9101\nCHAT_METRICS_HOST_PORT=9102\n'
                'MEDIA_METRICS_HOST_PORT=9103\nGATEWAY_METRICS_HOST_PORT=9104\n')
            config.render(root)
            settings = config.settings(root)
            self.assertEqual(settings['GRAFANA_PORT'], 13000)
            self.assertEqual(settings['AUTH_METRICS_IPV4_ADDRESS'], '172.31.240.2')
            prometheus = json.loads((root / 'deployments/monitoring/runtime/prometheus.yml').read_text())
            jobs = {job['job_name']: job for job in prometheus['scrape_configs']}
            self.assertEqual(jobs['auth']['static_configs'][0]['targets'], ['172.31.240.2:9100'])
            self.assertEqual(jobs['chat']['static_configs'][0]['targets'], ['172.31.240.10:9100'])
            # Both Gateway replicas behind the balancer are scraped.
            self.assertEqual(jobs['gateway']['static_configs'][0]['targets'],
                             ['172.31.240.26:9100', '172.31.240.27:9100'])
            self.assertEqual(jobs['data-tcp']['static_configs'][0]['targets'], [
                '172.31.240.98:6379', '172.31.240.34:5432',
                '172.31.240.42:5432', '172.31.240.50:5432'])
            self.assertEqual(jobs['storage-ready']['static_configs'][0]['targets'], [
                'http://172.31.240.66:9000/minio/health/ready'])
            with (root / '.env.monitoring').open('a') as stream:
                stream.write('UNKNOWN_SETTING=1\n')
            with self.assertRaises(ValueError):
                config.settings(root)

    def test_legacy_events_defaults_migrate_without_overwriting_custom_config(self):
        config = load('config')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env.vps').write_text('PUBLIC_IP=168.113.171.56\n')
            env = root / '.env.monitoring'
            old = ('GRAFANA_PORT=13000\n'
                   'EVENTS_SUBNET=172.31.240.56/29\n'
                   'REDIS_IPV4_ADDRESS=172.31.240.58\n')
            env.write_text(old)
            settings = config.settings(root)
            self.assertEqual(settings['EVENTS_SUBNET'], '172.31.240.96/28')
            # Preflight keeps an old unversioned network but rejects an overlap
            # before any rewrite of the old configuration file.
            config.check_networks(settings, [{'Name': 'vault-chat_events', 'IPAM': {
                'Config': [{'Subnet': '172.31.240.56/29'}]}}], 'vault-chat')
            with self.assertRaisesRegex(ValueError, 'overlaps'):
                config.check_networks(settings, [{'Name': 'unrelated', 'IPAM': {
                    'Config': [{'Subnet': '172.31.240.96/28'}]}}], 'vault-chat')
            self.assertEqual(env.read_text(), old)
            config.render(root)
            values = config.values(env)
            self.assertEqual(values['EVENTS_SUBNET'], '172.31.240.96/28')
            self.assertEqual(values['REDIS_IPV4_ADDRESS'], '172.31.240.98')
            self.assertEqual(values['GRAFANA_PORT'], '13000')
            self.assertEqual(env.stat().st_mode & 0o777, 0o600)
            jobs = {job['job_name']: job for job in json.loads(
                (root / 'deployments/monitoring/runtime/prometheus.yml').read_text())['scrape_configs']}
            self.assertEqual(jobs['data-tcp']['static_configs'][0]['targets'][0], '172.31.240.98:6379')

            # A custom /28 with its own Redis address is preserved verbatim.
            custom = 'EVENTS_SUBNET=172.31.240.112/28\nREDIS_IPV4_ADDRESS=172.31.240.114\n'
            env.write_text(custom)
            config.render(root)
            self.assertEqual(config.values(env)['EVENTS_SUBNET'], '172.31.240.112/28')
            self.assertEqual(config.values(env)['REDIS_IPV4_ADDRESS'], '172.31.240.114')
            self.assertEqual(config.settings(root)['REDIS_IPV4_ADDRESS'], '172.31.240.114')

            # A non-default legacy-sized /29 is custom: reject it without a rewrite.
            custom = 'EVENTS_SUBNET=172.31.240.56/29\nREDIS_IPV4_ADDRESS=172.31.240.59\n'
            env.write_text(custom)
            with self.assertRaises(ValueError):
                config.render(root)
            self.assertEqual(env.read_text(), custom)

    def test_env_rewrite_uses_unique_private_tempfile_not_next_symlink(self):
        config = load('config')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env.vps').write_text('PUBLIC_IP=168.113.171.56\n')
            env = root / '.env.monitoring'
            env.write_text('EVENTS_SUBNET=172.31.240.56/29\n'
                           'REDIS_IPV4_ADDRESS=172.31.240.58\n')
            victim = root / 'victim'
            victim.write_text('keep\n')
            (root / '.env.monitoring.next').symlink_to(victim)
            config.render(root)
            self.assertEqual(victim.read_text(), 'keep\n')
            self.assertEqual(config.values(env)['EVENTS_SUBNET'], '172.31.240.96/28')
            self.assertEqual(env.stat().st_mode & 0o777, 0o600)
            self.assertEqual([path.name for path in root.glob('.env.monitoring.*')],
                             ['.env.monitoring.next'])
            env.write_text('EVENTS_SUBNET=172.31.240.56/29\n'
                           'REDIS_IPV4_ADDRESS=172.31.240.58\n')
            with mock.patch.object(config.os, 'replace', side_effect=OSError('simulated failure')):
                with self.assertRaises(OSError):
                    config.render(root)
            self.assertEqual(config.values(env)['EVENTS_SUBNET'], '172.31.240.56/29')
            self.assertEqual([path.name for path in root.glob('.env.monitoring.*')],
                             ['.env.monitoring.next'])

    def test_events_subnet_needs_capacity_for_all_six_containers(self):
        config = load('config')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env.vps').write_text('PUBLIC_IP=168.113.171.56\n')
            (root / '.env.monitoring').write_text(
                'EVENTS_SUBNET=172.31.240.112/29\nREDIS_IPV4_ADDRESS=172.31.240.114\n')
            with self.assertRaisesRegex(ValueError, 'container addresses'):
                config.settings(root)

    def test_network_overlap_is_rejected_except_for_own_exact_network(self):
        config = load('config')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env.vps').write_text('PUBLIC_IP=168.113.171.56\n')
            config.render(root)
            settings = config.settings(root)
            config.check_networks(settings, [{'Name': 'vault-chat_metrics-auth', 'IPAM': {
                'Config': [{'Subnet': '172.31.240.0/29'}]}}], 'vault-chat')
            # The old unversioned events network may remain; the new versioned
            # physical network is valid only under its own project name.
            config.check_networks(settings, [
                {'Name': 'vault-chat_events', 'IPAM': {
                    'Config': [{'Subnet': '172.31.240.56/29'}]}},
                {'Name': 'vault-chat_events-v2', 'IPAM': {
                    'Config': [{'Subnet': '172.31.240.96/28'}]}},
            ], 'vault-chat')
            with self.assertRaises(ValueError):
                config.check_networks(settings, [{'Name': 'vault-chat_events', 'IPAM': {
                    'Config': [{'Subnet': '172.31.240.96/28'}]}}], 'vault-chat')
            with self.assertRaises(ValueError):
                config.check_networks(settings, [{'Name': 'unrelated', 'IPAM': {
                    'Config': [{'Subnet': '172.31.240.0/28'}]}}], 'vault-chat')
            with self.assertRaises(ValueError):
                config.check_networks(settings, [{'Name': 'other_events-v2', 'IPAM': {
                    'Config': [{'Subnet': '172.31.240.96/28'}]}}], 'vault-chat')
            with (root / '.env.monitoring').open('a') as stream:
                stream.write('CHAT_METRICS_SUBNET=172.31.240.0/29\n')
            with self.assertRaises(ValueError):
                config.settings(root)

    def test_the_balancer_subnet_is_reserved(self):
        config = load('config')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env.vps').write_text('PUBLIC_IP=203.0.113.10\n')
            # Free inside 172.31.240.0/20, but HAProxy and Gateway use it
            # (deployments/docker-compose.vps.yml).
            (root / '.env.monitoring').write_text('CHAT_METRICS_SUBNET=172.31.240.80/29\n'
                                                  'CHAT_METRICS_IPV4_ADDRESS=172.31.240.82\n')
            with self.assertRaises(ValueError):
                config.settings(root)
            # The pool of the replicas, in the upper half of the /28.
            (root / '.env.monitoring').write_text('CHAT_METRICS_SUBNET=172.31.240.88/29\n'
                                                  'CHAT_METRICS_IPV4_ADDRESS=172.31.240.90\n')
            with self.assertRaises(ValueError):
                config.settings(root)

    def test_alert_journal_does_not_log_unknown_labels_or_payload(self):
        alerts = load('alerts')
        result = alerts.sanitize({'status': 'firing', 'password': 'secret', 'alerts': [
            {'status': 'firing', 'labels': {'alertname': 'ServiceMetricsUnavailable', 'service': 'auth',
             'severity': 'critical', 'user_id': 'private-id'}, 'annotations': {'summary': 'Service down', 'token': 'secret'}}]})
        self.assertNotIn('secret', json.dumps(result))
        self.assertNotIn('private-id', json.dumps(result))
        self.assertEqual(result[0]['alertname'], 'ServiceMetricsUnavailable')

    def test_operations_ignores_incomplete_backups(self):
        operations = load('operations')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            complete = root / '20261022T010000Z'
            complete.mkdir()
            (complete / 'COMPLETE').write_text('1\n')
            (root / '20261022T020000Z').mkdir()
            self.assertEqual(operations.last_backup(root), 1792630800)

    def test_load_average_panels_are_raw_adjacent_and_non_overlapping(self):
        for name in ('operations', 'overview'):
            dashboard = json.loads((ROOT / 'deployments/monitoring/grafana/dashboards' / f'{name}.json').read_text())
            panels = dashboard['panels']
            ids = [panel['id'] for panel in panels]
            self.assertEqual(len(ids), len(set(ids)), name)
            for index, panel in enumerate(panels):
                a = panel['gridPos']
                for other in panels[index + 1:]:
                    b = other['gridPos']
                    self.assertFalse(
                        a['x'] < b['x'] + b['w'] and b['x'] < a['x'] + a['w'] and
                        a['y'] < b['y'] + b['h'] and b['y'] < a['y'] + a['h'],
                        f'{name}: panels {panel["id"]} and {other["id"]} overlap')
            load = [panel for panel in panels
                    if [target.get('expr') for target in panel.get('targets', [])] == ['node_load15']]
            self.assertEqual(len(load), 1, name)
            panel = load[0]
            self.assertEqual(panel['type'], 'timeseries')
            self.assertEqual(panel['fieldConfig']['defaults']['unit'], 'short')
            self.assertNotEqual(panel['fieldConfig']['defaults']['unit'], 'percentunit')
            description = panel['description'].lower()
            for term in ('15', 'runnable', 'uninterruptible', 'cpu'):
                self.assertIn(term, description)
            cpu = next(item for item in panels if any(
                'node_cpu_seconds_total' in target.get('expr', '') for target in item.get('targets', [])))
            self.assertEqual(panel['gridPos']['y'], cpu['gridPos']['y'])
            self.assertNotEqual(panel['gridPos']['x'], cpu['gridPos']['x'])
        console = (ROOT / 'deployments/monitoring/consoles/operations.html').read_text()
        self.assertEqual(console.count('data-query="node_load15"'), 1)
        self.assertIn('data-query="node_load15" data-unit="short"', console)
        self.assertIn('<h2>Load Average 15</h2>', console)
