"""Focused pure tests for the source-only CNPG native metrics adapter."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.monitoring import k3s
from scripts.monitoring import k3s_workloads
from scripts.vps import cnpg_four_profile as profiles
from scripts.vps import cnpg_metrics as adapter
from scripts.vps import cnpg_network_profile as network

IMAGE = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
PUBLIC_IP = '203.0.113.10'


def monitoring_settings(**overrides):
    result = {
        'PROMETHEUS_PORT': 19090,
        'ALERTMANAGER_PORT': 19093,
        'GRAFANA_PORT': 13000,
        'NODE_EXPORTER_PORT': 19100,
        'BLACKBOX_PORT': 19115,
        'ALERT_JOURNAL_PORT': 19080,
    }
    result.update(overrides)
    return result


def config_texts():
    assets = {
        'alerts.yml': 'deployments/monitoring/alerts.yml',
        'blackbox.yml': 'deployments/monitoring/blackbox.yml',
        'consoles/index.html': 'deployments/monitoring/consoles/index.html',
        'consoles/operations.html': 'deployments/monitoring/consoles/operations.html',
        'consoles/realtime.html': 'deployments/monitoring/consoles/realtime.html',
        'consoles/services.html': 'deployments/monitoring/consoles/services.html',
        'user/dashboards.css': 'deployments/monitoring/user/dashboards.css',
        'user/dashboards.js': 'deployments/monitoring/user/dashboards.js',
        'grafana/provisioning/dashboards/default.yml': (
            'deployments/monitoring/grafana/provisioning/dashboards/default.yml'
        ),
        'grafana/dashboards/overview.json': (
            'deployments/monitoring/grafana/dashboards/overview.json'
        ),
        'grafana/dashboards/operations.json': (
            'deployments/monitoring/grafana/dashboards/operations.json'
        ),
        'grafana/dashboards/realtime.json': (
            'deployments/monitoring/grafana/dashboards/realtime.json'
        ),
        'grafana/dashboards/services.json': (
            'deployments/monitoring/grafana/dashboards/services.json'
        ),
        'alerts.py': 'scripts/monitoring/alerts.py',
    }
    return {key: (ROOT / path).read_text() for key, path in assets.items()}


def clusters_fixture():
    return profiles.build_manifests(IMAGE)


def rendered_workloads():
    return k3s_workloads.render(
        monitoring_settings(),
        PUBLIC_IP,
        config_texts(),
        {'grafana': {
            'name': 'vault-monitoring-secrets',
            'key': 'grafana_admin_password',
        }},
    )


def items_of(result, kind, namespace=None):
    return [
        item for item in result['items']
        if item.get('kind') == kind
        and (namespace is None or item['metadata'].get('namespace') == namespace)
    ]


class ClusterAdapterTests(unittest.TestCase):
    def test_clusters_services_and_custom_query_configmaps_are_narrow(self):
        source = clusters_fixture()
        original = copy.deepcopy(source)
        result = adapter.build_monitored_manifests(source)
        self.assertEqual(source, original)
        self.assertEqual(result['apiVersion'], 'v1')
        self.assertEqual(result['kind'], 'List')

        namespaces = items_of(result, 'Namespace')
        self.assertEqual(
            {item['metadata']['name'] for item in namespaces},
            {profile.namespace for profile in profiles.domain_profiles()},
        )
        clusters = items_of(result, 'Cluster')
        self.assertEqual(len(clusters), 4)
        services = items_of(result, 'Service')
        self.assertEqual(len(services), 4)
        configmaps = items_of(result, 'ConfigMap')
        self.assertEqual(len(configmaps), 4)

        for profile in profiles.domain_profiles():
            cluster = next(
                item for item in clusters
                if item['metadata']['namespace'] == profile.namespace
            )
            self.assertEqual(cluster['metadata']['name'], profile.base)
            monitoring = cluster['spec']['monitoring']
            self.assertEqual(monitoring['tls'], {'enabled': True})
            self.assertEqual(monitoring['customQueriesConfigMap'], [{
                'name': profile.domain + '-postgres-ha-metrics-queries',
                'key': 'queries.yaml',
            }])

            service = next(
                item for item in services
                if item['metadata']['namespace'] == profile.namespace
            )
            self.assertEqual(service['metadata']['name'], profile.domain + '-postgres-ha-metrics')
            self.assertEqual(service['spec']['clusterIP'], 'None')
            self.assertIs(service['spec']['publishNotReadyAddresses'], False)
            self.assertEqual(
                service['spec']['selector'],
                {network.CLUSTER_LABEL: profile.base},
            )
            self.assertEqual(service['spec']['ports'], [{
                'name': 'metrics',
                'port': 9187,
                'protocol': 'TCP',
                'targetPort': 9187,
            }])

            configmap = next(
                item for item in configmaps
                if item['metadata']['namespace'] == profile.namespace
            )
            self.assertEqual(
                configmap['metadata']['name'],
                profile.domain + '-postgres-ha-metrics-queries',
            )
            self.assertEqual(set(configmap['data']), {'queries.yaml'})
            query = configmap['data']['queries.yaml']
            self.assertIn('vault_connections:\n', query)
            self.assertIn(
                'SELECT datname,numbackends FROM pg_catalog.pg_stat_database '
                f"WHERE datname = '{profile.database}'",
                query,
            )
            self.assertIn('target_databases:\n    - postgres\n', query)
            self.assertIn('usage: "LABEL"', query)
            self.assertIn('usage: "GAUGE"', query)
            dumped = json.dumps(result)
            self.assertNotIn('PRIVATE KEY', dumped)
            self.assertNotIn('BEGIN CERTIFICATE', dumped)
            self.assertNotIn('insecure_skip_verify', dumped)

        configured = adapter.configure_clusters(source)
        self.assertEqual(len(configured['items']), 4)
        self.assertEqual(source, original)
        self.assertEqual(
            adapter.updated_clusters(source),
            configured['items'],
        )
        self.assertEqual(adapter.build_manifests(source), result)
        self.assertEqual(adapter.build_plan(source), result)
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertEqual(result, adapter.build_monitored_manifests(source))

    def test_fail_closed_on_malformed_or_unexpected_cluster_input(self):
        def rejects(mutator):
            source = clusters_fixture()
            mutator(source)
            before = copy.deepcopy(source)
            with self.assertRaises(adapter.CnpgMetricsError):
                adapter.build_monitored_manifests(source)
            self.assertEqual(source, before)

        rejects(lambda source: source['items'].pop())
        rejects(lambda source: source['items'].append(copy.deepcopy(source['items'][1])))
        rejects(lambda source: source.__setitem__('kind', 'Other'))
        rejects(lambda source: source['items'][1]['spec'].__setitem__('instances', 2))
        rejects(lambda source: source['items'][1]['metadata'].__setitem__('namespace', 'vault-chat'))
        rejects(lambda source: source['items'][1]['spec']['certificates'].__setitem__(
            'serverAltDNSNames', ['wrong.example']))
        rejects(lambda source: source['items'].append({
            'apiVersion': 'v1',
            'kind': 'Secret',
            'metadata': {'name': 'unexpected', 'namespace': 'vault-cnpg-auth'},
        }))
        rejects(lambda source: source['items'][1]['spec'].__setitem__('monitoring', 'bad'))
        rejects(lambda source: source['items'][1]['spec'].__setitem__('monitoring', {
            'tls': 'bad',
        }))
        rejects(lambda source: source['items'][1]['spec'].__setitem__('monitoring', {
            'customQueriesConfigMap': [{'name': 'other', 'key': 'queries.yaml'}],
        }))
        with self.assertRaises(adapter.CnpgMetricsError):
            adapter.build_monitored_manifests([])
        with self.assertRaises(adapter.CnpgMetricsError):
            adapter.build_monitored_manifests('not-a-list')


class ScrapeAndAlertTests(unittest.TestCase):
    def test_scrape_jobs_use_dns_sd_https_verify_full_and_minimal_metrics(self):
        expected_metrics = (
            'cnpg_collector_up',
            'cnpg_pg_replication_in_recovery',
            'cnpg_pg_replication_lag',
            'cnpg_pg_replication_streaming_replicas',
            'cnpg_pg_replication_is_wal_receiver_up',
            'cnpg_collector_sync_replicas',
            'cnpg_pg_stat_database_xact_commit',
            'cnpg_pg_stat_database_xact_rollback',
            'cnpg_pg_stat_database_blks_read',
            'cnpg_pg_stat_database_blks_hit',
            'cnpg_pg_stat_database_deadlocks',
            'cnpg_vault_connections_numbackends',
        )
        self.assertEqual(adapter.CNPG_METRIC_NAMES, expected_metrics)
        self.assertEqual(
            adapter.CNPG_METRIC_KEEP_REGEX,
            '^(?:' + '|'.join(expected_metrics) + ')$',
        )
        self.assertIn('datname', adapter.CNPG_LABEL_KEEP_REGEX)
        self.assertIn('value', adapter.CNPG_LABEL_KEEP_REGEX)
        self.assertNotIn('pod', adapter.CNPG_LABEL_KEEP_REGEX)
        self.assertNotIn('user', adapter.CNPG_LABEL_KEEP_REGEX)
        self.assertNotIn('namespace', adapter.CNPG_LABEL_KEEP_REGEX)
        self.assertNotIn('cnpg_collector_sync_replicas_expected', adapter.CNPG_METRIC_NAMES)

        jobs = adapter.scrape_jobs()
        self.assertEqual(
            [job['job_name'] for job in jobs],
            ['postgres-' + profile.domain for profile in profiles.domain_profiles()],
        )
        for job, profile in zip(jobs, profiles.domain_profiles()):
            self.assertEqual(job['scheme'], 'https')
            self.assertEqual(job['sample_limit'], adapter.SAMPLE_LIMIT)
            self.assertEqual(job['body_size_limit'], adapter.BODY_SIZE_LIMIT)
            self.assertEqual(job['target_limit'], adapter.TARGET_LIMIT)
            self.assertNotIn('static_configs', job)
            self.assertNotIn('kubernetes_sd_configs', job)
            self.assertNotIn('authorization', job)
            self.assertNotIn('bearer_token', json.dumps(job))
            self.assertEqual(job['dns_sd_configs'], [{
                'names': [
                    f'{profile.domain}-postgres-ha-metrics.vault-cnpg-'
                    f'{profile.domain}.svc.cluster.local',
                ],
                'type': 'A',
                'port': 9187,
                'refresh_interval': '15s',
            }])
            self.assertEqual(job['tls_config'], {
                'ca_file': adapter.ca_cert_path(profile.domain),
                'server_name': profile.primary_fqdn,
            })
            self.assertFalse(job['tls_config'].get('insecure_skip_verify', False))
            self.assertNotIn('insecure_skip_verify', job['tls_config'])
            self.assertEqual(job['relabel_configs'], [
                {'target_label': 'service', 'replacement': 'postgres'},
                {'target_label': 'domain', 'replacement': profile.domain},
            ])
            relabel = job['metric_relabel_configs']
            self.assertEqual(relabel[0], {
                'source_labels': ['__name__'],
                'regex': adapter.CNPG_METRIC_KEEP_REGEX,
                'action': 'keep',
            })
            self.assertIn(profile.database, relabel[1]['regex'])
            self.assertIn('cnpg_vault_connections_numbackends', relabel[1]['regex'])
            self.assertNotIn('postgres', relabel[1]['regex'])
            self.assertEqual(relabel[2], {
                'regex': adapter.CNPG_LABEL_KEEP_REGEX,
                'action': 'labelkeep',
            })
            for forbidden in ('member', 'ordinal', 'pod_name', 'member_index'):
                self.assertNotIn(forbidden, json.dumps(job))

    def test_per_domain_alerts_explicitly_cover_absence_and_topology(self):
        rules = adapter.role_alert_rules()
        self.assertEqual(len(rules), 4)
        for rule, profile in zip(rules, profiles.domain_profiles()):
            self.assertEqual(rule['alert'], 'CNPGDomainTopologyInvalid')
            self.assertTrue(rule['expr'].startswith('max('))
            labels = rule['labels']
            self.assertEqual(labels['domain'], profile.domain)
            self.assertEqual(labels['job'], 'postgres-' + profile.domain)
            self.assertEqual(labels['service'], 'postgres')
            self.assertEqual(labels['severity'], 'critical')
            expr = rule['expr']
            for needle in (
                f'absent(up{{job="postgres-{profile.domain}",domain="{profile.domain}",service="postgres"}})',
                'absent(cnpg_collector_up{',
                ' != 3',
                '== 0',
                ' != 1',
                ' != 2',
                'cnpg_pg_replication_streaming_replicas{',
                'cnpg_pg_replication_streaming_replicas{',
                ' == 2',
                'cnpg_collector_sync_replicas{',
                'value="observed"',
                '>= 1',
                'on(job, instance)',
                'absent(cnpg_collector_sync_replicas{',
            ):
                self.assertIn(needle, expr)
            self.assertNotIn('unless', expr)
            self.assertNotIn('vector(1)', expr)

    def test_patch_rendered_monitoring_replaces_only_legacy_postgres(self):
        rendered = k3s.render(monitoring_settings(), PUBLIC_IP)
        original = copy.deepcopy(rendered)
        patched = adapter.patch_rendered_monitoring(rendered)
        self.assertEqual(rendered, original)
        before = {job['job_name']: job for job in original['prometheus']['scrape_configs']}
        after = {job['job_name']: job for job in patched['prometheus']['scrape_configs']}
        self.assertEqual(set(before), set(after))
        for profile in profiles.domain_profiles():
            legacy_job = 'postgres-' + profile.domain
            self.assertNotEqual(before[legacy_job], after[legacy_job])
            self.assertEqual(
                after[legacy_job]['dns_sd_configs'][0]['names'],
                [f'{profile.domain}-postgres-ha-metrics.vault-cnpg-'
                 f'{profile.domain}.svc.cluster.local'],
            )
        self.assertEqual(
            after['data-tcp']['static_configs'][0]['targets'],
            [f'redis.{k3s.SERVICE_DOMAIN}:6379'],
        )
        for name in before:
            if name.startswith('postgres-') or name == 'data-tcp':
                continue
            self.assertEqual(before[name], after[name], name)
        old_targets = {
            f'{profile.domain}-postgres.{k3s.SERVICE_DOMAIN}:5432'
            for profile in profiles.domain_profiles()
        }
        self.assertFalse(
            old_targets & set(after['data-tcp']['static_configs'][0]['targets'])
        )
        remaining = patched['presence_alert_group']['rules']
        self.assertEqual(len(remaining), len(original['presence_alert_group']['rules']) - 4)
        self.assertEqual(
            patched['presence_alert_group']['name'],
            original['presence_alert_group']['name'],
        )
        self.assertFalse(any(
            rule['labels'].get('job') == 'data-tcp'
            and rule['labels'].get('instance') in old_targets
            for rule in remaining
        ))
        self.assertEqual(len(patched['ha_alert_rules']), 4)
        self.assertTrue(all(
            rule['alert'] == 'CNPGDomainTopologyInvalid'
            for rule in patched['ha_alert_rules']
        ))
        with self.assertRaises(adapter.CnpgMetricsError):
            adapter.patch_rendered_monitoring(patched)

    def test_patch_rendered_monitoring_fails_closed_on_unexpected_shape(self):
        def rejects(mutator):
            rendered = k3s.render(monitoring_settings(), PUBLIC_IP)
            mutator(rendered)
            with self.assertRaises(adapter.CnpgMetricsError):
                adapter.patch_rendered_monitoring(rendered)

        rejects(lambda value: value['prometheus']['scrape_configs'].pop(8))
        rejects(lambda value: next(
            job for job in value['prometheus']['scrape_configs']
            if job['job_name'] == 'postgres-auth'
        )['static_configs'][0].__setitem__('targets', ['wrong:9187']))
        rejects(lambda value: next(
            job for job in value['prometheus']['scrape_configs']
            if job['job_name'] == 'data-tcp'
        )['static_configs'][0].__setitem__('targets', ['wrong:5432']))
        rejects(lambda value: value['presence_alert_group']['rules'].pop())
        rejects(lambda value: value.__setitem__('presence_alert_group', None))


class WorkloadPatchTests(unittest.TestCase):
    def test_egress_is_exactly_the_existing_narrow_policy(self):
        self.assertEqual(
            adapter.build_monitor_egress(),
            network.build_monitor_egress(),
        )

    def test_patch_workloads_adds_only_pending_ca_mounts_and_narrow_egress(self):
        workload = rendered_workloads()
        original = copy.deepcopy(workload)
        patched = adapter.patch_rendered_workloads(workload)
        self.assertEqual(workload, original)

        new_cas = {
            item['metadata']['name']: item
            for item in items_of(patched, 'ConfigMap', adapter.MONITOR_NAMESPACE)
            if item['metadata']['name'].endswith('-cnpg-metrics-ca')
        }
        self.assertEqual(len(new_cas), 4)
        for profile in profiles.domain_profiles():
            name = profile.domain + '-cnpg-metrics-ca'
            configmap = new_cas[name]
            self.assertEqual(configmap['metadata']['namespace'], adapter.MONITOR_NAMESPACE)
            self.assertNotIn('data', configmap)
            self.assertNotIn('binaryData', configmap)
            self.assertIn('pending', configmap['metadata']['annotations'][
                'vault-chat/cnpg-metrics-ca-status'
            ])

        original_deployments = items_of(original, 'Deployment')
        patched_deployments = items_of(patched, 'Deployment')
        self.assertEqual(len(patched_deployments), 1)
        original_container = next(
            container for container in
            original_deployments[0]['spec']['template']['spec']['containers']
            if container['name'] == 'prometheus'
        )
        new_pod_spec = patched_deployments[0]['spec']['template']['spec']
        new_container = next(
            container for container in new_pod_spec['containers']
            if container['name'] == 'prometheus'
        )
        self.assertEqual(
            new_container['volumeMounts'][:len(original_container['volumeMounts'])],
            original_container['volumeMounts'],
        )
        original_volumes = original_deployments[0]['spec']['template']['spec']['volumes']
        self.assertEqual(
            new_pod_spec['volumes'][:len(original_volumes)],
            original_volumes,
        )
        added_mounts = new_container['volumeMounts'][len(original_container['volumeMounts']):]
        self.assertEqual(len(added_mounts), 4)
        self.assertEqual(
            {mount['mountPath'] for mount in added_mounts},
            {adapter.ca_mount_path(profile.domain) for profile in profiles.domain_profiles()},
        )
        self.assertTrue(all(mount['readOnly'] is True for mount in added_mounts))
        added_volumes = new_pod_spec['volumes'][len(original_volumes):]
        self.assertEqual(len(added_volumes), 4)
        self.assertTrue(all('configMap' in volume and 'secret' not in volume
                            for volume in added_volumes))
        self.assertTrue(all(volume['configMap']['items'] == [
            {'key': 'ca.crt', 'path': 'ca.crt'},
        ] for volume in added_volumes))
        self.assertTrue(all(volume['configMap']['defaultMode'] == 0o444
                            for volume in added_volumes))

        original_policies = {
            item['metadata']['name']: item
            for item in items_of(original, 'NetworkPolicy', adapter.MONITOR_NAMESPACE)
        }
        patched_policies = {
            item['metadata']['name']: item
            for item in items_of(patched, 'NetworkPolicy', adapter.MONITOR_NAMESPACE)
        }
        for name, policy in original_policies.items():
            self.assertEqual(patched_policies[name], policy)
        expected_egress, = network.build_monitor_egress()['items']
        self.assertEqual(patched_policies['cnpg-metrics-egress'], expected_egress)
        self.assertNotIn('0.0.0.0/0', json.dumps(patched_policies['cnpg-metrics-egress']))
        self.assertEqual(
            patched_policies['cnpg-metrics-egress']['spec']['egress'][0]['ports'],
            [{'port': 9187, 'protocol': 'TCP'}],
        )

        def config_map_texts(result):
            return {
                item['metadata']['name']: item.get('data', {})
                for item in items_of(result, 'ConfigMap', adapter.MONITOR_NAMESPACE)
            }

        before_maps = config_map_texts(original)
        after_maps = config_map_texts(patched)
        for name in before_maps:
            if name == 'vault-monitoring-prometheus':
                continue
            self.assertEqual(before_maps[name], after_maps[name], name)
        alerts_before = before_maps['vault-monitoring-prometheus']['alerts.yml']
        alerts_after = after_maps['vault-monitoring-prometheus']['alerts.yml']
        self.assertEqual(
            before_maps['vault-monitoring-prometheus']['prometheus.yml'],
            after_maps['vault-monitoring-prometheus']['prometheus.yml'],
        )
        self.assertIn('PostgresMetricsUnavailable', alerts_before)
        self.assertNotIn('PostgresMetricsUnavailable', alerts_after)
        self.assertIn('CNPGDomainTopologyInvalid', alerts_after)
        self.assertIn('vault-chat-cnpg-metrics', alerts_after)
        self.assertIn('vault-chat-probe-presence', alerts_after)
        self.assertIn('HAProxyMetricsUnavailable', alerts_after)
        self.assertIn('RedisMetricsUnavailable', alerts_after)
        self.assertIn('MinIOMetricsUnavailable', alerts_after)
        self.assertEqual(alerts_after.count('alert: CNPGDomainTopologyInvalid'), 4)
        self.assertNotIn('PRIVATE KEY', json.dumps(patched))
        with self.assertRaises(adapter.CnpgMetricsError):
            adapter.patch_rendered_workloads(patched)

    def test_patch_workloads_fails_closed_on_malformed_structure(self):
        def rejects(mutator):
            workload = rendered_workloads()
            mutator(workload)
            with self.assertRaises(adapter.CnpgMetricsError):
                adapter.patch_rendered_workloads(workload)

        rejects(lambda value: value.pop('items'))
        rejects(lambda value: [
            item['spec']['template']['spec']['containers'].pop()
            for item in value['items']
            if item.get('kind') == 'Deployment'
        ])
        rejects(lambda value: [
            container['volumeMounts'].append({
                'name': 'conflict',
                'mountPath': adapter.ca_mount_path('auth'),
                'readOnly': True,
            })
            for item in value['items']
            if item.get('kind') == 'Deployment'
            for container in item['spec']['template']['spec']['containers']
            if container['name'] == 'prometheus'
        ])
        rejects(lambda value: [
            item.__setitem__('data', {'prometheus.yml': '{}\n'})
            for item in value['items']
            if item.get('kind') == 'ConfigMap'
            and item['metadata'].get('name') == 'vault-monitoring-prometheus'
        ])


class DashboardTests(unittest.TestCase):
    def test_dashboard_patch_adapts_actual_services_panels_only(self):
        path = ROOT / 'deployments/monitoring/grafana/dashboards/services.json'
        text = path.read_text()
        original = json.loads(text)
        patched_text = adapter.patch_services_dashboard(text)
        patched = json.loads(patched_text)
        self.assertIsInstance(patched_text, str)
        before = {panel['id']: panel for panel in original['panels']}
        after = {panel['id']: panel for panel in patched['panels']}
        self.assertEqual(len(before), 34)
        self.assertEqual(set(after), set(before) | {35, 36})
        for panel_id, panel in before.items():
            if panel_id in (22, 23, 34):
                continue
            self.assertEqual(after[panel_id], panel, panel_id)

        connections = after[22]['targets'][0]['expr']
        self.assertIn('cnpg_vault_connections_numbackends', connections)
        self.assertIn('cnpg_pg_replication_in_recovery', connections)
        self.assertIn('and on(job,instance)', connections)
        self.assertIn('== 0', connections)
        self.assertNotIn('pg_stat_database_numbackends', connections)
        self.assertIn('primary', after[22]['description'].lower())

        for target, metric in zip(
            after[23]['targets'],
            ('cnpg_pg_stat_database_xact_commit',
             'cnpg_pg_stat_database_xact_rollback'),
        ):
            self.assertIn(metric, target['expr'])
            self.assertIn('rate(', target['expr'])
            self.assertIn('cnpg_pg_replication_in_recovery', target['expr'])
            self.assertIn('and on(job,instance)', target['expr'])
            self.assertIn('== 0', target['expr'])
            self.assertNotIn('pg_stat_database_xact_', target['expr'].replace(
                'cnpg_pg_stat_database_xact_', '',
            ))

        role = after[34]['targets'][0]
        self.assertEqual(role['expr'], (
            'cnpg_pg_replication_in_recovery'
            '{job=~"postgres-auth|postgres-chat|postgres-media|postgres-calls",'
            'domain=~"auth|chat|media|calls"}'
        ))
        self.assertEqual(role['legendFormat'], '{{job}}/{{instance}}')
        self.assertNotIn('member', role['legendFormat'])
        self.assertNotIn('ordinal', role['legendFormat'])

        lag = after[35]
        self.assertEqual(lag['targets'][0]['expr'], (
            'cnpg_pg_replication_lag'
            '{job=~"postgres-auth|postgres-chat|postgres-media|postgres-calls",'
            'domain=~"auth|chat|media|calls"}'
        ))
        sync = after[36]
        self.assertIn('cnpg_collector_sync_replicas', sync['targets'][0]['expr'])
        self.assertIn('value=~"expected|observed"', sync['targets'][0]['expr'])
        self.assertIn('{{value}}', sync['targets'][0]['legendFormat'])
        self.assertIn('не проверен', lag['description'])
        self.assertIn('не проверен', sync['description'])
        positions = [
            tuple(panel['gridPos'][key] for key in ('x', 'y', 'w', 'h'))
            for panel in patched['panels']
        ]
        self.assertEqual(len(positions), len(set(positions)))
        self.assertEqual(json.loads(patched_text), patched)

        mapping = copy.deepcopy(original)
        mapping_before = copy.deepcopy(mapping)
        mapping_patched = adapter.patch_services_dashboard(mapping)
        self.assertEqual(mapping, mapping_before)
        self.assertEqual(mapping_patched, patched)

    def test_dashboard_patch_fails_closed_on_malformed_input(self):
        path = ROOT / 'deployments/monitoring/grafana/dashboards/services.json'
        original = json.loads(path.read_text())
        with self.assertRaises(adapter.CnpgMetricsError):
            adapter.patch_services_dashboard('{not-json')
        for mutate in (
            lambda value: value['panels'].pop(0),
            lambda value: value['panels'].append(copy.deepcopy(value['panels'][0])),
            lambda value: next(
                panel for panel in value['panels'] if panel['id'] == 22
            )['targets'].pop(),
            lambda value: next(
                panel for panel in value['panels'] if panel['id'] == 23
            )['targets'].pop(),
            lambda value: value['panels'].append({'id': 35, 'targets': []}),
        ):
            dashboard = copy.deepcopy(original)
            mutate(dashboard)
            with self.assertRaises(adapter.CnpgMetricsError):
                adapter.patch_services_dashboard(dashboard)


class IntegratedMonitorRenderTests(unittest.TestCase):
    def test_explicit_cnpg_profile_integrates_actual_renderer(self):
        refs={'grafana': {'name':'vault-monitoring-secrets','key':'grafana_admin_password'}}
        for ha in (False,True):
            plan=k3s_workloads.render(monitoring_settings(),PUBLIC_IP,config_texts(),refs,ha=ha,cnpg=True)
            cfg=next(x['data'] for x in items_of(plan,'ConfigMap') if x['metadata']['name']==k3s_workloads.CONFIG_MAP_PROMETHEUS)
            jobs=json.loads(cfg['prometheus.yml'])['scrape_configs']
            self.assertEqual([j for j in jobs if j['job_name'].startswith('postgres-')],adapter.scrape_jobs())
            self.assertEqual(cfg['alerts.yml'].count('alert: CNPGDomainTopologyInvalid'),4)
            self.assertNotIn('PostgresMetricsUnavailable',cfg['alerts.yml'])
            self.assertFalse(any(f'{p.domain}-postgres.{k3s.SERVICE_DOMAIN}:5432' in cfg['alerts.yml'] for p in profiles.domain_profiles()))
            grafana=next(x['data'] for x in items_of(plan,'ConfigMap') if x['metadata']['name']==k3s_workloads.CONFIG_MAP_GRAFANA)
            self.assertIn('cnpg_vault_connections_numbackends',grafana['dashboards-services.json'])
            self.assertEqual(len([x for x in items_of(plan,'ConfigMap') if x['metadata']['name'].endswith('-cnpg-metrics-ca')]),4)
            deployment=items_of(plan,'Deployment')[0]
            grafana_container=next(x for x in deployment['spec']['template']['spec']['containers'] if x['name']=='grafana')
            self.assertEqual(grafana_container['resources']['limits']['memory'],'768Mi')
            self.assertEqual(grafana_container['resources']['requests']['memory'],'160Mi')
            self.assertIn({'name':'GOMEMLIMIT','value':'320MiB'},grafana_container['env'])
            journal=next(x for x in deployment['spec']['template']['spec']['containers'] if x['name']=='alert-journal')
            self.assertEqual(journal['resources']['limits']['memory'],'48Mi')
            self.assertEqual(journal['resources']['requests']['memory'],'16Mi')
        legacy=k3s_workloads.render(monitoring_settings(),PUBLIC_IP,config_texts(),refs)
        legacy_grafana=next(x for x in items_of(legacy,'Deployment')[0]['spec']['template']['spec']['containers'] if x['name']=='grafana')
        self.assertEqual(legacy_grafana['resources']['limits']['memory'],'384Mi')
        self.assertFalse(any(x.get('name')=='GOMEMLIMIT' for x in legacy_grafana['env']))
        legacy_journal=next(x for x in items_of(legacy,'Deployment')[0]['spec']['template']['spec']['containers'] if x['name']=='alert-journal')
        self.assertEqual(legacy_journal['resources']['limits']['memory'],'32Mi')

        for kwargs in ({'cnpg':True,'patroni':True},{'cnpg':'true'}):
            with self.assertRaises(ValueError):
                k3s_workloads.render(monitoring_settings(),PUBLIC_IP,config_texts(),refs,**kwargs)


class SourceBoundaryTests(unittest.TestCase):
    def test_module_is_pure_source_without_io_or_activation_calls(self):
        path = ROOT / 'scripts/vps/cnpg_metrics.py'
        text = path.read_text()
        tree = ast.parse(text)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split('.')[0])
        forbidden = {
            'os', 'subprocess', 'socket', 'urllib', 'http', 'requests',
            'pathlib', 'shutil', 'tempfile', 'yaml', 'ssl',
        }
        self.assertFalse(imported & forbidden)
        self.assertIs(adapter.ACTIVATION_PERFORMED, False)
        self.assertIs(adapter.ROLLOUT_PENDING, True)
        self.assertIn('pending', adapter.DRAFT_STATUS)
        self.assertTrue(adapter.PENDING_ACCEPTANCE)
        self.assertTrue(adapter.CA_LIFECYCLE_PENDING)
        for needle in (
            'kubectl', 'subprocess', 'open(', 'requests.',
        ):
            self.assertNotIn(needle, text)


if __name__ == '__main__':
    unittest.main()
