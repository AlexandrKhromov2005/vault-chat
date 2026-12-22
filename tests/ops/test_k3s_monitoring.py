import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / 'scripts' / 'monitoring' / 'k3s.py'
SPEC = importlib.util.spec_from_file_location('monitoring_k3s', MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
k3s = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(k3s)

PUBLIC_IP = '203.0.113.10'
SERVICE_SUFFIX = 'vault-chat.svc.cluster.local'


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


class K3sMonitoringTests(unittest.TestCase):
    def jobs_by_name(self, result):
        jobs = result['prometheus']['scrape_configs']
        names = [job['job_name'] for job in jobs]
        self.assertEqual(len(names), len(set(names)))
        return {job['job_name']: job for job in jobs}

    def test_expected_job_names_and_json_compatibility(self):
        settings = monitoring_settings()
        original = dict(settings)
        result = k3s.render(settings, PUBLIC_IP)
        self.assertEqual(settings, original)
        jobs = result['prometheus']['scrape_configs']
        self.assertEqual([job['job_name'] for job in jobs], [
            'auth', 'chat', 'media', 'gateway', 'calls',
            'node', 'alertmanager', 'grafana', 'blackbox', 'prometheus',
            'gateway-ready', 'storage-ready', 'data-tcp',
        ])
        self.assertEqual(json.loads(json.dumps(result)), result)
        rendered = json.dumps(result)
        self.assertNotIn('172.31.240.', rendered)
        for key in ('AUTH_METRICS_IPV4_ADDRESS', 'GATEWAY_2_METRICS_IPV4_ADDRESS',
                    'REDIS_IPV4_ADDRESS', 'MINIO_IPV4_ADDRESS'):
            self.assertNotIn(settings[key], rendered)

    def test_service_metrics_use_private_cluster_dns_and_preserve_labels(self):
        jobs = self.jobs_by_name(k3s.render(monitoring_settings(), PUBLIC_IP))
        expected = {
            'auth': f'auth-metrics.{SERVICE_SUFFIX}:9100',
            'chat': f'chat-metrics.{SERVICE_SUFFIX}:9100',
            'media': f'media-metrics.{SERVICE_SUFFIX}:9100',
            'calls': f'calls-metrics.{SERVICE_SUFFIX}:50056',
        }
        for name, target in expected.items():
            with self.subTest(job=name):
                job = jobs[name]
                self.assertEqual(job['sample_limit'], 15000)
                self.assertEqual(job['body_size_limit'], '8MB')
                self.assertEqual(job['static_configs'], [{
                    'targets': [target],
                    'labels': {'service': name},
                }])

    def test_gateway_uses_dns_sd_for_three_or_more_replicas(self):
        jobs = self.jobs_by_name(k3s.render(monitoring_settings(), PUBLIC_IP))
        gateway = jobs['gateway']
        self.assertNotIn('static_configs', gateway)
        self.assertEqual(gateway['dns_sd_configs'], [{
            'names': [f'gateway-metrics.{SERVICE_SUFFIX}'],
            'type': 'A',
            'port': 9100,
            'refresh_interval': '15s',
        }])
        self.assertEqual(gateway['relabel_configs'], [{
            'target_label': 'service',
            'replacement': 'gateway',
        }])
        self.assertGreaterEqual(k3s.GATEWAY_MIN_REPLICAS, 3)

    def test_private_probes_use_cluster_dns_and_custom_blackbox_port(self):
        jobs = self.jobs_by_name(k3s.render(monitoring_settings(), PUBLIC_IP))
        expected_data = [
            f'redis.{SERVICE_SUFFIX}:6379',
            f'auth-postgres.{SERVICE_SUFFIX}:5432',
            f'chat-postgres.{SERVICE_SUFFIX}:5432',
            f'media-postgres.{SERVICE_SUFFIX}:5432',
            f'calls-postgres.{SERVICE_SUFFIX}:5432',
        ]
        expected = (
            ('gateway-ready', 'https_ready', [f'https://{PUBLIC_IP}/ready']),
            ('storage-ready', 'http_ready',
             [f'http://minio.{SERVICE_SUFFIX}:9000/minio/health/ready']),
            ('data-tcp', 'tcp', expected_data),
        )
        for name, module, targets in expected:
            with self.subTest(job=name):
                job = jobs[name]
                self.assertEqual(job['metrics_path'], '/probe')
                self.assertEqual(job['params'], {'module': [module]})
                self.assertEqual(job['static_configs'], [{'targets': targets}])
                self.assertEqual(job['relabel_configs'], [
                    {'source_labels': ['__address__'], 'target_label': '__param_target'},
                    {'source_labels': ['__param_target'], 'target_label': 'instance'},
                    {'target_label': '__address__', 'replacement': '127.0.0.1:19115'},
                ])

    def test_data_probes_use_the_real_k3s_service_names(self):
        jobs = self.jobs_by_name(k3s.render(monitoring_settings(), PUBLIC_IP))
        targets = jobs['data-tcp']['static_configs'][0]['targets']
        self.assertEqual([target.split('.', 1)[0] for target in targets], [
            'redis', 'auth-postgres', 'chat-postgres', 'media-postgres', 'calls-postgres',
        ])
        self.assertFalse(any('profile-cache.' in target or 'nats.' in target for target in targets))

    def test_custom_validated_ports_preserve_host_loopback_targets(self):
        settings = monitoring_settings(
            PROMETHEUS_PORT=29090,
            ALERTMANAGER_PORT=29093,
            GRAFANA_PORT=23000,
            NODE_EXPORTER_PORT=29100,
            BLACKBOX_PORT=29115,
            ALERT_JOURNAL_PORT=29080,
        )
        result = k3s.render(settings, PUBLIC_IP)
        jobs = self.jobs_by_name(result)
        local = (
            ('node', 29100),
            ('alertmanager', 29093),
            ('grafana', 23000),
            ('blackbox', 29115),
            ('prometheus', 29090),
        )
        for name, port in local:
            with self.subTest(job=name):
                self.assertEqual(jobs[name]['static_configs'], [{
                    'targets': [f'127.0.0.1:{port}'],
                    'labels': {'service': name},
                }])
        self.assertEqual(jobs['data-tcp']['relabel_configs'][-1]['replacement'],
                         '127.0.0.1:29115')
        self.assertEqual(result['prometheus']['rule_files'],
                         ['/etc/prometheus/alerts.yml'])
        self.assertEqual(result['prometheus']['alerting'], {
            'alertmanagers': [{'static_configs': [{'targets': ['127.0.0.1:29093']}]}],
        })

    def test_webhook_and_datasource_compatibility(self):
        result = k3s.render(monitoring_settings(), PUBLIC_IP)
        alertmanager = result['alertmanager']
        self.assertEqual(alertmanager['route'], {
            'receiver': 'notifications',
            'group_by': ['alertname', 'job', 'service'],
            'group_wait': '10s',
            'group_interval': '30s',
            'repeat_interval': '4h',
        })
        receiver = alertmanager['receivers'][0]
        self.assertEqual(receiver['webhook_configs'], [{
            'url': 'http://127.0.0.1:19080/alerts',
            'send_resolved': True,
            'max_alerts': 50,
        }])
        self.assertNotIn('telegram_configs', receiver)
        self.assertEqual(result['datasources'], {
            'apiVersion': 1,
            'datasources': [
                {
                    'name': 'Prometheus',
                    'uid': 'vault-prometheus',
                    'type': 'prometheus',
                    'access': 'proxy',
                    'url': 'http://127.0.0.1:19090',
                    'isDefault': True,
                    'editable': False,
                },
                {
                    'name': 'Alertmanager',
                    'uid': 'vault-alertmanager',
                    'type': 'alertmanager',
                    'access': 'proxy',
                    'url': 'http://127.0.0.1:19093',
                    'jsonData': {'implementation': 'prometheus'},
                    'editable': False,
                },
            ],
        })

    def test_presence_alerts_have_exact_unique_labels_and_dns_targets(self):
        result = k3s.render(monitoring_settings(), PUBLIC_IP)
        group = result['presence_alert_group']
        self.assertEqual(group['name'], 'vault-chat-probe-presence')
        expected = [
            ('gateway-ready', f'https://{PUBLIC_IP}/ready'),
            ('storage-ready',
             f'http://minio.{SERVICE_SUFFIX}:9000/minio/health/ready'),
            ('data-tcp', f'redis.{SERVICE_SUFFIX}:6379'),
            ('data-tcp', f'auth-postgres.{SERVICE_SUFFIX}:5432'),
            ('data-tcp', f'chat-postgres.{SERVICE_SUFFIX}:5432'),
            ('data-tcp', f'media-postgres.{SERVICE_SUFFIX}:5432'),
            ('data-tcp', f'calls-postgres.{SERVICE_SUFFIX}:5432'),
        ]
        self.assertEqual(len(group['rules']), len(expected))
        seen = set()
        for rule, (job, target) in zip(group['rules'], expected):
            with self.subTest(job=job, target=target):
                self.assertEqual(rule['alert'], 'DependencyProbeMissing')
                self.assertEqual(
                    rule['expr'],
                    f'absent(probe_success{{job={json.dumps(job)},'
                    f'instance={json.dumps(target)}}})',
                )
                self.assertEqual(rule['for'], '5m')
                self.assertEqual(rule['labels'], {
                    'severity': 'critical',
                    'job': job,
                    'instance': target,
                })
                self.assertEqual(rule['annotations'],
                                 {'summary': f'No probe series for {target}'})
                label_key = tuple(sorted(rule['labels'].items()))
                self.assertNotIn(label_key, seen)
                seen.add(label_key)

    def test_invalid_inputs_are_rejected(self):
        with self.assertRaises(ValueError):
            k3s.render(monitoring_settings(PROMETHEUS_PORT=80), PUBLIC_IP)
        with self.assertRaises(ValueError):
            k3s.render(monitoring_settings(ALERTMANAGER_PORT=19090), PUBLIC_IP)
        with self.assertRaises(ValueError):
            k3s.render({}, PUBLIC_IP)
        with self.assertRaises(ValueError):
            k3s.render(monitoring_settings(), 'not-an-ip')


if __name__ == '__main__':
    unittest.main()
