import importlib.util
import json
from pathlib import Path
import re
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
            'auth', 'chat', 'media', 'gateway', 'calls', 'nats', 'redis', 'minio',
            'postgres-auth', 'postgres-chat', 'postgres-media', 'postgres-calls',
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
            'redis': f'redis-metrics.{SERVICE_SUFFIX}:9121',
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

    def test_nats_uses_dns_sd_and_strict_server_metric_allowlist(self):
        jobs = self.jobs_by_name(k3s.render(monitoring_settings(), PUBLIC_IP))
        nats = jobs['nats']
        self.assertEqual(nats['sample_limit'], 15000)
        self.assertEqual(nats['body_size_limit'], '8MB')
        self.assertNotIn('static_configs', nats)
        self.assertEqual(nats['dns_sd_configs'], [{
            'names': [f'nats-metrics.{SERVICE_SUFFIX}'],
            'type': 'A',
            'port': 7777,
            'refresh_interval': '15s',
        }])
        self.assertEqual(nats['relabel_configs'], [{
            'target_label': 'service',
            'replacement': 'nats',
        }])
        expected_metrics = (
            'gnatsd_varz_connections',
            'gnatsd_varz_in_msgs',
            'gnatsd_varz_out_msgs',
            'gnatsd_varz_mem',
            'gnatsd_healthz_js_enabled_only_status_value',
            'jetstream_server_total_messages',
            'jetstream_server_total_message_bytes',
            'jetstream_server_total_consumers',
            'jetstream_server_total_streams',
            'jetstream_server_max_memory',
            'jetstream_server_max_storage',
            'jetstream_server_jetstream_disabled',
        )
        self.assertEqual(k3s.NATS_METRIC_NAMES, expected_metrics)
        self.assertEqual(k3s.NATS_METRIC_KEEP_REGEX,
                         '^(?:' + '|'.join(expected_metrics) + ')$')
        self.assertEqual(k3s.NATS_LABEL_KEEP_REGEX,
                         '^(?:__name__|job|instance|service|value)$')
        self.assertEqual(nats['metric_relabel_configs'], [
            {
                'source_labels': ['__name__'],
                'regex': k3s.NATS_METRIC_KEEP_REGEX,
                'action': 'keep',
            },
            {
                'regex': k3s.NATS_LABEL_KEEP_REGEX,
                'action': 'labelkeep',
            },
        ])
        for name, job in jobs.items():
            if name not in ('nats', 'redis', 'minio', 'postgres-auth', 'postgres-chat',
                            'postgres-media', 'postgres-calls'):
                self.assertNotIn('metric_relabel_configs', job)

    def test_minio_uses_private_authenticated_scrape_and_strict_allowlist(self):
        jobs = self.jobs_by_name(k3s.render(monitoring_settings(), PUBLIC_IP))
        minio = jobs['minio']
        self.assertEqual(minio['sample_limit'], 15000)
        self.assertEqual(minio['body_size_limit'], '8MB')
        self.assertEqual(minio['metrics_path'], '/minio/v2/metrics/cluster')
        self.assertEqual(minio['static_configs'], [{
            'targets': [f'minio.{SERVICE_SUFFIX}:9000'],
            'labels': {'service': 'minio'},
        }])
        self.assertEqual(minio['authorization'], {
            'type': 'Bearer',
            'credentials_file': '/run/secrets/minio-metrics/token',
        })
        expected_metrics = (
            'minio_cluster_capacity_usable_free_bytes',
            'minio_cluster_capacity_usable_total_bytes',
            'minio_cluster_drive_online_total',
            'minio_cluster_drive_offline_total',
            'minio_cluster_health_status',
            'minio_cluster_nodes_online_total',
            'minio_cluster_nodes_offline_total',
        )
        self.assertEqual(k3s.MINIO_METRIC_NAMES, expected_metrics)
        self.assertEqual(k3s.MINIO_METRIC_KEEP_REGEX,
                         '^(?:' + '|'.join(expected_metrics) + ')$')
        self.assertEqual(k3s.MINIO_LABEL_KEEP_REGEX,
                         '^(?:__name__|job|instance|service)$')
        self.assertEqual(minio['metric_relabel_configs'], [
            {
                'source_labels': ['__name__'],
                'regex': k3s.MINIO_METRIC_KEEP_REGEX,
                'action': 'keep',
            },
            {
                'regex': k3s.MINIO_LABEL_KEEP_REGEX,
                'action': 'labelkeep',
            },
        ])
        for metric in expected_metrics:
            self.assertIsNotNone(re.fullmatch(k3s.MINIO_METRIC_KEEP_REGEX, metric))
        for forbidden in (
            'minio_bucket_usage_object_total',
            'minio_bucket_usage_total_bytes',
            'minio_object_size_bytes',
            'minio_node_file_descriptor_open_limit',
            'minio_cluster_usage_object_total',
        ):
            self.assertIsNone(re.fullmatch(k3s.MINIO_METRIC_KEEP_REGEX, forbidden))
        for label in ('__name__', 'job', 'instance', 'service'):
            self.assertIsNotNone(re.fullmatch(k3s.MINIO_LABEL_KEEP_REGEX, label))
        for label in ('bucket', 'object', 'path', 'server', 'api'):
            self.assertIsNone(re.fullmatch(k3s.MINIO_LABEL_KEEP_REGEX, label))

    def test_postgres_exporters_keep_only_known_database_and_health_series(self):
        jobs = self.jobs_by_name(k3s.render(monitoring_settings(), PUBLIC_IP))
        for domain in ('auth', 'chat', 'media', 'calls'):
            job = jobs[f'postgres-{domain}']
            self.assertEqual(job['static_configs'], [{'targets': [f'{domain}-postgres-metrics.{SERVICE_SUFFIX}:9187'],
                                                    'labels': {'service': 'postgres'}}])
            metrics, names, labels = job['metric_relabel_configs']
            self.assertEqual(metrics['source_labels'], ['__name__'])
            self.assertEqual(names['source_labels'], ['__name__', 'datname'])
            self.assertEqual(names['separator'], ';')
            self.assertEqual((metrics['action'], names['action'], labels['action']), ('keep','keep','labelkeep'))
            for metric in ('pg_up', 'pg_exporter_last_scrape_error', 'pg_replication_is_replica'):
                self.assertIsNotNone(re.fullmatch(metrics['regex'], metric))
                self.assertIsNotNone(re.fullmatch(names['regex'], metric + ';'))
            for metric in ('pg_stat_database_blks_hit', 'pg_stat_database_blks_read', 'pg_stat_database_deadlocks',
                           'pg_stat_database_numbackends', 'pg_stat_database_xact_commit', 'pg_stat_database_xact_rollback'):
                self.assertIsNotNone(re.fullmatch(metrics['regex'], metric))
                for db in (f'{domain}_db', 'postgres'):
                    self.assertIsNotNone(re.fullmatch(names['regex'], metric + ';' + db))
                for db in ('template0', 'foreign_user_db', ''):
                    self.assertIsNone(re.fullmatch(names['regex'], metric + ';' + db))
            self.assertIsNone(re.fullmatch(metrics['regex'], 'pg_stat_activity_query'))
            for label in ('__name__', 'job', 'instance', 'service', 'datname'):
                self.assertIsNotNone(re.fullmatch(labels['regex'], label))
            for label in ('query', 'username', 'datid', 'relname'):
                self.assertIsNone(re.fullmatch(labels['regex'], label))

    def test_redis_uses_strict_aggregate_metric_allowlist(self):
        jobs = self.jobs_by_name(k3s.render(monitoring_settings(), PUBLIC_IP))
        redis = jobs['redis']
        self.assertEqual(redis['sample_limit'], 15000)
        self.assertEqual(redis['body_size_limit'], '8MB')
        self.assertNotIn('dns_sd_configs', redis)
        self.assertEqual(redis['static_configs'], [{
            'targets': [f'redis-metrics.{SERVICE_SUFFIX}:9121'],
            'labels': {'service': 'redis'},
        }])
        expected_metrics = (
            'redis_up',
            'redis_memory_used_bytes',
            'redis_memory_max_bytes',
            'redis_connected_clients',
            'redis_evicted_keys_total',
            'redis_keyspace_hits_total',
            'redis_keyspace_misses_total',
        )
        self.assertEqual(k3s.REDIS_METRIC_NAMES, expected_metrics)
        self.assertEqual(k3s.REDIS_METRIC_KEEP_REGEX,
                         '^(?:' + '|'.join(expected_metrics) + ')$')
        self.assertEqual(k3s.REDIS_LABEL_KEEP_REGEX,
                         '^(?:__name__|job|instance|service)$')
        self.assertEqual(redis['metric_relabel_configs'], [
            {
                'source_labels': ['__name__'],
                'regex': k3s.REDIS_METRIC_KEEP_REGEX,
                'action': 'keep',
            },
            {
                'regex': k3s.REDIS_LABEL_KEEP_REGEX,
                'action': 'labelkeep',
            },
        ])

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

    def test_ha_profile_selects_only_headless_nats_ha_metrics_and_preserves_allowlist(self):
        settings = monitoring_settings()
        default = k3s.render(settings, PUBLIC_IP)
        ha = k3s.render(settings, PUBLIC_IP, ha=True)
        self.assertNotIn('ha_alert_rules', default)
        default_jobs = self.jobs_by_name(default)
        ha_jobs = self.jobs_by_name(ha)
        self.assertEqual(set(ha_jobs), set(default_jobs))
        for name, job in default_jobs.items():
            if name != 'nats':
                self.assertEqual(ha_jobs[name], job, name)
        self.assertEqual(default_jobs['nats']['dns_sd_configs'], [{
            'names': [f'nats-metrics.{SERVICE_SUFFIX}'],
            'type': 'A',
            'port': 7777,
            'refresh_interval': '15s',
        }])
        nats = ha_jobs['nats']
        self.assertEqual(nats['dns_sd_configs'], [{
            'names': [f'nats-ha-metrics.{SERVICE_SUFFIX}'],
            'type': 'A',
            'port': 7777,
            'refresh_interval': '15s',
        }])
        self.assertEqual(nats['dns_sd_configs'][0]['names'],
                         [f'nats-ha-metrics.{SERVICE_SUFFIX}'])
        self.assertNotIn(f'nats-metrics.{SERVICE_SUFFIX}',
                         nats['dns_sd_configs'][0]['names'])
        self.assertNotIn('static_configs', nats)
        self.assertEqual(nats['relabel_configs'],
                         default_jobs['nats']['relabel_configs'])
        self.assertEqual(nats['metric_relabel_configs'],
                         default_jobs['nats']['metric_relabel_configs'])
        self.assertEqual(nats['sample_limit'], 15000)
        self.assertEqual(nats['body_size_limit'], '8MB')
        self.assertEqual(ha['prometheus']['global'], default['prometheus']['global'])
        self.assertEqual(ha['prometheus']['rule_files'], default['prometheus']['rule_files'])
        self.assertEqual(ha['prometheus']['alerting'], default['prometheus']['alerting'])
        self.assertEqual(ha['presence_alert_group'], default['presence_alert_group'])
        self.assertEqual(ha['alertmanager'], default['alertmanager'])
        self.assertEqual(ha['datasources'], default['datasources'])

    def test_ha_profile_adds_only_target_count_alert_for_zero_or_low_targets(self):
        default = k3s.render(monitoring_settings(), PUBLIC_IP)
        ha = k3s.render(monitoring_settings(), PUBLIC_IP, ha=True)
        self.assertNotIn('ha_alert_rules', default)
        self.assertEqual(ha['ha_alert_rules'], [{
            'alert': 'NATSHAHealthyTargetsLow',
            'expr': '(count((up{job="nats"} == 1) and on(instance) (gnatsd_healthz_js_enabled_only_status_value{job="nats",value="ok"} == 1)) or vector(0)) < 3',
            'for': '2m',
            'labels': {
                'severity': 'critical',
                'job': 'nats',
                'service': 'nats',
                'condition': 'ha_targets',
                'profile': 'ha',
            },
            'annotations': {
                'summary': 'Fewer than three healthy NATS HA targets are discovered',
            },
        }])
        self.assertEqual(k3s.NATS_HA_METRICS_SERVICE, 'nats-ha-metrics')
        self.assertEqual(k3s.NATS_HA_MIN_TARGETS, 3)
        self.assertEqual(ha['ha_alert_rules'][0]['expr'],
                         k3s.NATS_HA_TARGETS_ALERT['expr'])
        self.assertIn('or vector(0)', ha['ha_alert_rules'][0]['expr'])

    def test_ha_argument_is_explicit_validated_boolean(self):
        settings = monitoring_settings()
        default = k3s.render(settings, PUBLIC_IP)
        self.assertEqual(k3s.render(settings, PUBLIC_IP, ha=False), default)
        for bad in (1, 0, 'ha', 'true', None, [], {}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    k3s.render(settings, PUBLIC_IP, ha=bad)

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
