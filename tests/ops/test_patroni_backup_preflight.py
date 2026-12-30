"""Synthetic source-only tests for primary-aware Patroni backup preflight."""
from __future__ import annotations

import ast
import copy
import dataclasses
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.vps import patroni_backup_preflight as preflight
from scripts.vps import patroni_four_profile as profiles

DOMAINS = ('auth', 'chat', 'media', 'calls')
OFFSETS = {'auth': 1, 'chat': 2, 'media': 3, 'calls': 4}


def profile(domain):
    return profiles.DOMAIN_PROFILES[domain]


def pod_name(domain, ordinal):
    return f'{profile(domain).base}-{ordinal}'


def pod_uid(domain, ordinal, generation=1):
    offset = OFFSETS[domain]
    return f'00000000-0000-4000-8000-{offset:02d}{ordinal:02d}{generation:08d}'


def pod_ip(domain, ordinal):
    return f'10.42.{OFFSETS[domain]}.{11 + ordinal}'


def service_obs(domain):
    item = profile(domain)
    return {
        'apiVersion': 'v1',
        'kind': 'Service',
        'metadata': {
            'name': item.base,
            'namespace': item.namespace,
            'resourceVersion': '101',
        },
        'spec': {
            'clusterIP': f'10.43.{OFFSETS[domain]}.10',
            'clusterIPs': [f'10.43.{OFFSETS[domain]}.10'],
            'ipFamilies': ['IPv4'],
            'ports': [{
                'name': 'postgresql',
                'port': 5432,
                'protocol': 'TCP',
                'targetPort': 5432,
            }],
            'type': 'ClusterIP',
        },
    }


def pod_obs(
    domain,
    ordinal,
    *,
    role='replica',
    uid=None,
    ip=None,
    namespace=None,
    deleting=False,
    ready=True,
    phase='Running',
):
    item = profile(domain)
    name = pod_name(domain, ordinal)
    address = pod_ip(domain, ordinal) if ip is None else ip
    metadata = {
        'name': name,
        'namespace': item.namespace if namespace is None else namespace,
        'uid': pod_uid(domain, ordinal) if uid is None else uid,
        'resourceVersion': f'20{ordinal}',
        'labels': {
            'application': 'patroni',
            'cluster-name': item.base,
            'spilo-role': role,
            'statefulset.kubernetes.io/pod-name': name,
        },
    }
    if deleting:
        metadata['deletionTimestamp'] = '2026-12-25T00:00:00Z'
        metadata['deletionGracePeriodSeconds'] = 30
    conditions = [
        {'type': 'Initialized', 'status': 'True', 'lastTransitionTime': '2026-12-25T00:00:00Z'},
        {
            'type': 'Ready',
            'status': 'True' if ready else 'False',
            'lastTransitionTime': '2026-12-25T00:00:00Z',
        },
        {
            'type': 'ContainersReady',
            'status': 'True' if ready else 'False',
            'lastTransitionTime': '2026-12-25T00:00:00Z',
        },
    ]
    status = {
        'conditions': conditions,
        'hostIP': f'192.168.{OFFSETS[domain]}.10',
        'phase': phase,
        'podIP': address,
        'podIPs': [{'ip': address}],
    }
    if phase != 'Running':
        status['conditions'][1]['status'] = 'False'
        status['conditions'][2]['status'] = 'False'
    return {
        'apiVersion': 'v1',
        'kind': 'Pod',
        'metadata': metadata,
        'spec': {
            'nodeName': f'vault-node-{ordinal + 1}',
            'serviceAccountName': item.rbac_name,
            'containers': [{'name': 'patroni', 'image': 'example.invalid/patroni@sha256:' + 'a' * 64}],
        },
        'status': status,
    }


def endpoints_obs(domain, pod, *, namespace=None, target_namespace=None):
    item = profile(domain)
    metadata = pod['metadata']
    return {
        'apiVersion': 'v1',
        'kind': 'Endpoints',
        'metadata': {
            'name': item.base,
            'namespace': item.namespace if namespace is None else namespace,
            'resourceVersion': '301',
        },
        'subsets': [{
            'addresses': [{
                'ip': pod['status']['podIP'],
                'nodeName': pod['spec']['nodeName'],
                'targetRef': {
                    'kind': 'Pod',
                    'namespace': item.namespace if target_namespace is None else target_namespace,
                    'name': metadata['name'],
                    'uid': metadata['uid'],
                },
            }],
            'ports': [{
                'name': 'postgresql',
                'port': 5432,
                'protocol': 'TCP',
            }],
        }],
    }


def sql_obs(domain, ordinal=0):
    item = profile(domain)
    return {
        'database': item.database,
        'authenticated_role': item.owner,
        'pg_is_in_recovery': False,
        'server_ip': pod_ip(domain, ordinal),
        'server_port': 5432,
    }


def cluster_observation(domain, primary_ordinal=0, *, uid_generation=1):
    items = []
    for ordinal in range(3):
        role = 'primary' if ordinal == primary_ordinal else 'replica'
        items.append(pod_obs(
            domain,
            ordinal,
            role=role,
            uid=pod_uid(domain, ordinal, generation=uid_generation),
            ip=pod_ip(domain, ordinal),
        ))
    primary = items[primary_ordinal]
    return {
        'service': service_obs(domain),
        'endpoints': endpoints_obs(domain, primary),
        'pods': {
            'apiVersion': 'v1',
            'kind': 'PodList',
            'metadata': {'resourceVersion': '401'},
            'items': items,
        },
        'sql_observation': sql_obs(domain, primary_ordinal),
    }


class PreflightCase(unittest.TestCase):
    def setUp(self):
        self.scenario = cluster_observation('chat')

    def plan(self, domain='chat', scenario=None):
        return preflight.build_backup_plan(
            domain,
            **(self.scenario if scenario is None else scenario),
        )

    def assert_rejected(self, mutate, domain='chat'):
        scenario = copy.deepcopy(self.scenario)
        mutate(scenario)
        with self.assertRaises(preflight.PatroniBackupPreflightError):
            preflight.build_backup_plan(domain, **scenario)


class PlanTests(PreflightCase):
    def test_four_independent_domains_return_bounded_primary_only_plans(self):
        plans = []
        for domain in DOMAINS:
            with self.subTest(domain=domain):
                scenario = cluster_observation(domain)
                plan = preflight.build_backup_plan(domain, **scenario)
                item = profile(domain)
                primary = scenario['pods']['items'][0]
                self.assertEqual(plan.domain, domain)
                self.assertEqual(plan.namespace, item.namespace)
                self.assertEqual(plan.service_name, item.base)
                self.assertEqual(plan.service_address, item.primary_fqdn)
                self.assertEqual(plan.pod_name, primary['metadata']['name'])
                self.assertEqual(plan.pod_uid, primary['metadata']['uid'])
                self.assertEqual(plan.pod_ip, primary['status']['podIP'])
                self.assertEqual(plan.port, 5432)
                self.assertEqual(plan.database, item.database)
                self.assertEqual(plan.role, item.owner)
                self.assertEqual(plan.allowed_operations, ('pg_dump', 'pg_restore'))
                self.assertTrue(plan.recheck_before_and_after)
                self.assertTrue(plan.source_only)
                self.assertEqual(preflight.build_restore_plan(domain, **scenario), plan)
                self.assertEqual(preflight.recheck_backup_restore_plan(plan, **scenario), plan)
                self.assertEqual(preflight.recheck_backup_plan(plan, **scenario), plan)
                self.assertEqual(preflight.recheck_restore_plan(plan, **scenario), plan)
                bounded = plan.as_dict()
                self.assertEqual(bounded['allowed_operations'], ['pg_dump', 'pg_restore'])
                self.assertTrue(bounded['recheck_before_and_after'])
                self.assertTrue(bounded['source_only'])
                self.assertEqual(json.loads(json.dumps(bounded)), bounded)
                plans.append(plan)
        self.assertEqual(len({plan.namespace for plan in plans}), 4)
        self.assertEqual(len({plan.service_address for plan in plans}), 4)
        self.assertEqual(len({(plan.database, plan.role) for plan in plans}), 4)

    def test_label_or_one_observation_alone_cannot_build_a_plan(self):
        scenario = copy.deepcopy(self.scenario)
        target = scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']
        replica = scenario['pods']['items'][1]
        target['name'] = replica['metadata']['name']
        target['uid'] = replica['metadata']['uid']
        scenario['endpoints']['subsets'][0]['addresses'][0]['ip'] = replica['status']['podIP']
        with self.assertRaises(preflight.PatroniBackupPreflightError):
            preflight.build_backup_plan('chat', **scenario)
        sql = preflight.verify_sql_observation('chat', sql_obs('chat'))
        self.assertIsInstance(sql, preflight.SqlObservation)
        self.assertNotIsInstance(sql, preflight.BackupRestorePlan)
        with self.assertRaises(preflight.PatroniBackupPreflightError):
            preflight.build_backup_plan('chat', **{
                **self.scenario,
                'sql_observation': {'database': 'chat_db', 'authenticated_role': 'postgres',
                                    'pg_is_in_recovery': False},
            })

    def test_invalid_domains_are_rejected_without_mixing_profiles(self):
        for invalid in ('', 'Chat', '../auth', 'gateway', None, ['auth']):
            with self.subTest(domain=invalid):
                with self.assertRaises(preflight.PatroniBackupPreflightError):
                    preflight.build_backup_plan(invalid, **self.scenario)

    def test_pods_may_arrive_as_plain_sequence_or_list_wrapper(self):
        scenario = copy.deepcopy(self.scenario)
        scenario['pods'] = scenario['pods']['items']
        self.assertEqual(preflight.build_backup_plan('chat', **scenario).domain, 'chat')
        scenario['pods'] = {
            'apiVersion': 'v1',
            'kind': 'List',
            'items': scenario['pods'],
        }
        self.assertEqual(preflight.build_backup_plan('chat', **scenario).domain, 'chat')

    def test_module_is_pure_source_only_without_io_or_shell_imports(self):
        source = Path(preflight.__file__).read_text(encoding='utf-8')
        tree = ast.parse(source)
        imports = {alias.name.split('.')[0] for node in ast.walk(tree)
                   if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module.split('.')[0] for node in ast.walk(tree)
                       if isinstance(node, ast.ImportFrom) and node.module)
        self.assertFalse(imports & {
            'subprocess', 'socket', 'urllib', 'requests', 'pathlib', 'os',
            'http', 'ssl', 'shutil', 'tempfile',
        })
        calls = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(calls & {'open', 'exec', 'eval', 'compile', '__import__'})
        self.assertNotIn('if __name__', source)


class ServiceValidationTests(PreflightCase):
    def test_service_must_be_exact_selectorless_clusterip_primary_service(self):
        def selector(spec):
            spec['spec']['selector'] = {'application': 'patroni'}

        def empty_selector(spec):
            spec['spec']['selector'] = {}

        def wrong_name(spec):
            spec['metadata']['name'] = profile('auth').base

        def wrong_namespace(spec):
            spec['metadata']['namespace'] = profile('auth').namespace

        def node_port(spec):
            spec['spec']['type'] = 'NodePort'

        def headless(spec):
            spec['spec']['clusterIP'] = 'None'

        def selectorless_deleting(spec):
            spec['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def external_ip(spec):
            spec['spec']['externalIPs'] = ['203.0.113.10']

        def wrong_port(spec):
            spec['spec']['ports'][0]['port'] = 5433

        def wrong_target_port(spec):
            spec['spec']['ports'][0]['targetPort'] = 'postgresql'

        def wrong_protocol(spec):
            spec['spec']['ports'][0]['protocol'] = 'UDP'

        def extra_port(spec):
            spec['spec']['ports'].append({
                'name': 'rest', 'port': 8008, 'protocol': 'TCP', 'targetPort': 8008,
            })

        for name, mutate in (
            ('selector', selector),
            ('empty selector', empty_selector),
            ('wrong name', wrong_name),
            ('wrong namespace', wrong_namespace),
            ('node port', node_port),
            ('headless', headless),
            ('deleting', selectorless_deleting),
            ('external IP', external_ip),
            ('wrong port', wrong_port),
            ('wrong target port', wrong_target_port),
            ('wrong protocol', wrong_protocol),
            ('extra port', extra_port),
        ):
            with self.subTest(name=name):
                self.assert_rejected(lambda scenario, change=mutate: change(scenario['service']))


class EndpointValidationTests(PreflightCase):
    def test_endpoints_require_exact_namespace_one_ready_target_and_ports(self):
        def not_ready(scenario):
            subset = scenario['endpoints']['subsets'][0]
            subset['notReadyAddresses'] = [copy.deepcopy(subset['addresses'][0])]

        def duplicate_target(scenario):
            subset = scenario['endpoints']['subsets'][0]
            subset['addresses'].append(copy.deepcopy(subset['addresses'][0]))

        def duplicate_across_subsets(scenario):
            scenario['endpoints']['subsets'].append(
                copy.deepcopy(scenario['endpoints']['subsets'][0])
            )

        def missing_target(scenario):
            scenario['endpoints']['subsets'][0]['addresses'] = []

        def missing_subsets(scenario):
            scenario['endpoints']['subsets'] = []

        def wrong_name(scenario):
            scenario['endpoints']['metadata']['name'] = profile('auth').base

        def wrong_namespace(scenario):
            scenario['endpoints']['metadata']['namespace'] = profile('auth').namespace

        def deleting(scenario):
            scenario['endpoints']['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def wrong_kind(scenario):
            scenario['endpoints']['kind'] = 'Service'

        def endpoint_slice(scenario):
            scenario['endpoints']['apiVersion'] = 'discovery.k8s.io/v1'
            scenario['endpoints']['kind'] = 'EndpointSlice'

        def wrong_subset_port(scenario):
            scenario['endpoints']['subsets'][0]['ports'][0]['port'] = 5433

        def wrong_subset_protocol(scenario):
            scenario['endpoints']['subsets'][0]['ports'][0]['protocol'] = 'UDP'

        def extra_subset_port(scenario):
            scenario['endpoints']['subsets'][0]['ports'].append({
                'name': 'rest', 'port': 8008, 'protocol': 'TCP',
            })

        def bad_target_kind(scenario):
            ref = scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']
            ref['kind'] = 'Service'

        def cross_namespace_target(scenario):
            ref = scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']
            ref['namespace'] = profile('auth').namespace

        def missing_target_namespace(scenario):
            ref = scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']
            del ref['namespace']

        def bad_target_uid(scenario):
            ref = scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']
            ref['uid'] = 'not a UID\nwith newline'

        def missing_target_uid(scenario):
            ref = scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']
            del ref['uid']

        def bad_target_name(scenario):
            ref = scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']
            ref['name'] = ''

        def loopback_ip(scenario):
            scenario['endpoints']['subsets'][0]['addresses'][0]['ip'] = '127.0.0.1'

        def invalid_ip(scenario):
            scenario['endpoints']['subsets'][0]['addresses'][0]['ip'] = '10.42.2.999'

        for name, mutate in (
            ('not ready', not_ready),
            ('duplicate target', duplicate_target),
            ('duplicate across subsets', duplicate_across_subsets),
            ('missing target', missing_target),
            ('missing subsets', missing_subsets),
            ('wrong name', wrong_name),
            ('wrong namespace', wrong_namespace),
            ('deleting', deleting),
            ('wrong kind', wrong_kind),
            ('EndpointSlice unsupported', endpoint_slice),
            ('wrong subset port', wrong_subset_port),
            ('wrong subset protocol', wrong_subset_protocol),
            ('extra subset port', extra_subset_port),
            ('bad target kind', bad_target_kind),
            ('cross namespace target', cross_namespace_target),
            ('missing target namespace', missing_target_namespace),
            ('bad target uid', bad_target_uid),
            ('missing target uid', missing_target_uid),
            ('bad target name', bad_target_name),
            ('loopback IP', loopback_ip),
            ('invalid IP', invalid_ip),
        ):
            with self.subTest(name=name):
                self.assert_rejected(lambda scenario, change=mutate: change(scenario))

    def test_endpoint_target_must_match_live_primary_pod_ip_and_uid(self):
        def stale_uid(scenario):
            ref = scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']
            ref['uid'] = pod_uid('chat', 0, generation=2)

        def stale_ip(scenario):
            scenario['endpoints']['subsets'][0]['addresses'][0]['ip'] = '10.42.2.99'
            scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']['uid'] = (
                pod_uid('chat', 0)
            )

        def wrong_pod_name(scenario):
            replica = scenario['pods']['items'][1]
            scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']['name'] = (
                replica['metadata']['name']
            )
            scenario['endpoints']['subsets'][0]['addresses'][0]['targetRef']['uid'] = (
                replica['metadata']['uid']
            )
            scenario['endpoints']['subsets'][0]['addresses'][0]['ip'] = (
                replica['status']['podIP']
            )

        for name, mutate in (
            ('stale UID', stale_uid),
            ('stale IP', stale_ip),
            ('points at replica', wrong_pod_name),
        ):
            with self.subTest(name=name):
                self.assert_rejected(mutate)


class PodValidationTests(PreflightCase):
    def primary(self, scenario):
        return scenario['pods']['items'][0]

    def test_primary_pod_must_be_ready_running_and_not_deleting(self):
        def wrong_namespace(scenario):
            self.primary(scenario)['metadata']['namespace'] = profile('auth').namespace

        def deleting(scenario):
            self.primary(scenario)['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def not_ready(scenario):
            conditions = self.primary(scenario)['status']['conditions']
            for condition in conditions:
                if condition['type'] == 'Ready':
                    condition['status'] = 'False'

        def missing_ready(scenario):
            conditions = self.primary(scenario)['status']['conditions']
            self.primary(scenario)['status']['conditions'] = [
                condition for condition in conditions if condition['type'] != 'Ready'
            ]

        def duplicate_ready(scenario):
            conditions = self.primary(scenario)['status']['conditions']
            conditions.append({'type': 'Ready', 'status': 'True'})

        def pending(scenario):
            self.primary(scenario)['status']['phase'] = 'Pending'

        def missing_ip(scenario):
            self.primary(scenario)['status'].pop('podIP')

        def mismatched_pod_ips(scenario):
            self.primary(scenario)['status']['podIPs'] = [{'ip': '10.42.2.99'}]

        def bogus_uid(scenario):
            self.primary(scenario)['metadata']['uid'] = ''

        def wrong_kind(scenario):
            self.primary(scenario)['kind'] = 'Deployment'

        for name, mutate in (
            ('wrong namespace', wrong_namespace),
            ('deleting', deleting),
            ('not ready', not_ready),
            ('missing ready condition', missing_ready),
            ('duplicate ready condition', duplicate_ready),
            ('pending', pending),
            ('missing podIP', missing_ip),
            ('mismatched podIPs', mismatched_pod_ips),
            ('bogus UID', bogus_uid),
            ('wrong kind', wrong_kind),
        ):
            with self.subTest(name=name):
                self.assert_rejected(mutate)

    def test_two_primary_labels_stale_role_and_scope_mismatch_are_refused(self):
        def two_primary_labels(scenario):
            scenario['pods']['items'][1]['metadata']['labels']['spilo-role'] = 'primary'

        def no_primary_label(scenario):
            self.primary(scenario)['metadata']['labels']['spilo-role'] = 'replica'

        def stale_target_role(scenario):
            self.primary(scenario)['metadata']['labels']['spilo-role'] = 'replica'
            scenario['pods']['items'][1]['metadata']['labels']['spilo-role'] = 'primary'

        def wrong_application(scenario):
            self.primary(scenario)['metadata']['labels']['application'] = 'postgres'

        def missing_application(scenario):
            del self.primary(scenario)['metadata']['labels']['application']

        def wrong_scope(scenario):
            self.primary(scenario)['metadata']['labels']['cluster-name'] = profile('auth').base

        def invalid_role_label(scenario):
            self.primary(scenario)['metadata']['labels']['spilo-role'] = 'leader'

        def duplicate_pod_identity(scenario):
            scenario['pods']['items'].append(copy.deepcopy(self.primary(scenario)))

        def duplicate_uid_other_name(scenario):
            clone = copy.deepcopy(self.primary(scenario))
            clone['metadata']['name'] = profile('chat').base + '-replacement'
            scenario['pods']['items'].append(clone)

        def cross_domain_pod_in_list(scenario):
            other = pod_obs('auth', 0, role='replica')
            scenario['pods']['items'].append(other)

        for name, mutate in (
            ('two primary labels', two_primary_labels),
            ('no primary label', no_primary_label),
            ('stale target role', stale_target_role),
            ('wrong application', wrong_application),
            ('missing application', missing_application),
            ('wrong scope', wrong_scope),
            ('invalid role label', invalid_role_label),
            ('duplicate pod identity', duplicate_pod_identity),
            ('duplicate UID', duplicate_uid_other_name),
            ('cross domain pod', cross_domain_pod_in_list),
        ):
            with self.subTest(name=name):
                self.assert_rejected(mutate)


class SqlObservationTests(PreflightCase):
    def test_sql_observation_requires_exact_database_owner_and_not_in_recovery(self):
        valid = sql_obs('chat')
        self.assertEqual(
            preflight.verify_sql_observation('chat', valid),
            preflight.SqlObservation('chat_db', 'chat', False, pod_ip('chat', 0), 5432),
        )
        self.assertEqual(
            preflight.verify_sql_observation(
                'chat',
                preflight.SqlObservation('chat_db', 'chat', False, pod_ip('chat', 0), 5432),
            ),
            preflight.SqlObservation('chat_db', 'chat', False, pod_ip('chat', 0), 5432),
        )
        invalid = []
        for field, value in (
            ('database', 'auth_db'),
            ('database', 'postgres'),
            ('database', ''),
            ('database', None),
            ('authenticated_role', 'chat_app'),
            ('authenticated_role', 'patroni_chat_admin'),
            ('authenticated_role', 'auth'),
            ('authenticated_role', 'postgres'),
            ('authenticated_role', None),
            ('pg_is_in_recovery', True),
            ('pg_is_in_recovery', 'false'),
            ('pg_is_in_recovery', 'f'),
            ('pg_is_in_recovery', 0),
            ('pg_is_in_recovery', None),
            ('server_ip', None),
            ('server_ip', '203.0.113.1'),
            ('server_port', True),
            ('server_port', 5433),
        ):
            candidate = copy.deepcopy(valid)
            candidate[field] = value
            invalid.append((f'{field}={value!r}', candidate))
        for name, candidate in (
            ('missing database', {'authenticated_role': 'chat', 'pg_is_in_recovery': False}),
            ('missing role', {'database': 'chat_db', 'pg_is_in_recovery': False}),
            ('extra credential key', {**valid, 'password': 'super-secret-value'}),
            ('extra query key', {**valid, 'query': 'SELECT 1'}),
            ('extra recovery flag', {**valid, 'authenticated': True}),
            ('not a mapping', ['chat_db', 'chat', False]),
            ('none', None),
        ):
            invalid.append((name, candidate))
        for name, candidate in invalid:
            with self.subTest(name=name):
                with self.assertRaises(preflight.PatroniBackupPreflightError) as raised:
                    preflight.verify_sql_observation('chat', candidate)
                self.assertNotIn('super-secret-value', str(raised.exception))

    def test_sql_address_must_match_kubernetes_primary(self):
        case = cluster_observation('chat')
        case['sql_observation']['server_ip'] = pod_ip('chat', 1)
        with self.assertRaises(preflight.PatroniBackupPreflightError):
            preflight.build_backup_plan('chat', **case)

    def test_cross_domain_sql_identity_is_rejected_for_each_pair(self):
        for domain in DOMAINS:
            for other in DOMAINS:
                if other == domain:
                    continue
                with self.subTest(domain=domain, other=other):
                    with self.assertRaises(preflight.PatroniBackupPreflightError):
                        preflight.verify_sql_observation(domain, sql_obs(other))


class RepeatedCheckTests(PreflightCase):
    def test_recheck_rejects_failover_to_a_different_primary_during_backup(self):
        plan = self.plan()
        after_failover = cluster_observation('chat', primary_ordinal=1)
        with self.assertRaises(preflight.PatroniBackupPreflightError) as raised:
            preflight.recheck_backup_restore_plan(plan, **after_failover)
        self.assertIn('changed', str(raised.exception))
        self.assertEqual(plan.pod_name, pod_name('chat', 0))

    def test_recheck_rejects_new_uid_for_same_primary_pod_name(self):
        plan = self.plan()
        replacement = cluster_observation('chat', uid_generation=2)
        new_primary = replacement['pods']['items'][0]
        replacement['endpoints'] = endpoints_obs('chat', new_primary)
        with self.assertRaises(preflight.PatroniBackupPreflightError):
            preflight.recheck_backup_restore_plan(plan, **replacement)

    def test_recheck_rejects_role_database_or_recovery_change(self):
        plan = self.plan()
        for name, change in (
            ('recovery', {'pg_is_in_recovery': True}),
            ('role', {'authenticated_role': 'chat_app'}),
            ('database', {'database': 'auth_db'}),
        ):
            scenario = cluster_observation('chat')
            scenario['sql_observation'].update(change)
            with self.subTest(name=name):
                with self.assertRaises(preflight.PatroniBackupPreflightError):
                    preflight.recheck_backup_restore_plan(plan, **scenario)

    def test_recheck_rejects_tampered_plan_and_cross_domain_observations(self):
        plan = self.plan()
        tampered = dataclasses.replace(plan, database='auth_db')
        with self.assertRaises(preflight.PatroniBackupPreflightError):
            preflight.recheck_backup_restore_plan(tampered, **cluster_observation('chat'))
        bad_flags = dataclasses.replace(plan, source_only=False)
        with self.assertRaises(preflight.PatroniBackupPreflightError):
            preflight.recheck_backup_restore_plan(bad_flags, **cluster_observation('chat'))
        with self.assertRaises(preflight.PatroniBackupPreflightError):
            preflight.recheck_backup_restore_plan(plan, **cluster_observation('auth'))

    def test_recheck_rejects_endpoint_switch_before_pods_are_consistent(self):
        plan = self.plan()
        mid_failover = copy.deepcopy(self.scenario)
        new_primary = mid_failover['pods']['items'][1]
        mid_failover['endpoints'] = endpoints_obs('chat', new_primary)
        with self.assertRaises(preflight.PatroniBackupPreflightError):
            preflight.recheck_backup_restore_plan(plan, **mid_failover)


if __name__ == '__main__':
    unittest.main()
