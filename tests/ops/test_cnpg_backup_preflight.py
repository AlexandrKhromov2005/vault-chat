"""Synthetic source-only tests for primary-aware CNPG backup preflight."""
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

from scripts.vps import cnpg_backup_preflight as preflight
from scripts.vps import cnpg_four_profile as profiles

DOMAINS = ('auth', 'chat', 'media', 'calls')
OFFSETS = {'auth': 1, 'chat': 2, 'media': 3, 'calls': 4}
ORDINALS = (1, 2, 3)


def profile(domain):
    return profiles.DOMAIN_PROFILES[domain]


def service_name(domain):
    return profile(domain).base + '-rw'


def pod_name(domain, ordinal):
    return f'{profile(domain).base}-{ordinal}'


def pod_uid(domain, ordinal, generation=1):
    offset = OFFSETS[domain]
    return f'00000000-0000-4000-8000-{offset:02d}{ordinal:02d}{generation:08d}'


def pod_ip(domain, ordinal):
    return f'10.42.{OFFSETS[domain]}.{10 + ordinal}'


def service_obs(domain):
    item = profile(domain)
    cluster_ip = f'10.43.{OFFSETS[domain]}.10'
    return {
        'apiVersion': 'v1',
        'kind': 'Service',
        'metadata': {
            'name': service_name(domain),
            'namespace': item.namespace,
            'resourceVersion': '101',
            'uid': f'service-{domain}-uid',
        },
        'spec': {
            'clusterIP': cluster_ip,
            'clusterIPs': [cluster_ip],
            'ipFamilies': ['IPv4'],
            'ports': [{
                'name': 'postgres',
                'port': 5432,
                'protocol': 'TCP',
                'targetPort': 'postgres',
            }],
            'selector': {
                'cnpg.io/cluster': item.base,
                'cnpg.io/instanceRole': 'primary',
            },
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
    name=None,
):
    item = profile(domain)
    name = pod_name(domain, ordinal) if name is None else name
    address = pod_ip(domain, ordinal) if ip is None else ip
    metadata = {
        'name': name,
        'namespace': item.namespace if namespace is None else namespace,
        'uid': pod_uid(domain, ordinal) if uid is None else uid,
        'resourceVersion': f'20{ordinal}',
        'labels': {
            'cnpg.io/cluster': item.base,
            'cnpg.io/instanceRole': role,
            'cnpg.io/instanceName': name,
            'cnpg.io/podRole': 'instance',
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
            'containers': [{'name': 'postgres', 'image': 'example.invalid/postgres@sha256:' + 'a' * 64}],
        },
        'status': status,
    }


def endpoint_slice_obs(
    domain,
    pod,
    *,
    namespace=None,
    service_label=None,
    target_namespace=None,
):
    item = profile(domain)
    metadata = pod['metadata']
    return {
        'apiVersion': 'discovery.k8s.io/v1',
        'kind': 'EndpointSlice',
        'metadata': {
            'name': f'{service_name(domain)}-{OFFSETS[domain]}abc',
            'namespace': item.namespace if namespace is None else namespace,
            'labels': {
                'endpointslice.kubernetes.io/managed-by':'endpointslice-controller.k8s.io',
                'kubernetes.io/service-name': (
                    service_name(domain) if service_label is None else service_label
                ),
            },
            'resourceVersion': '301',
            'ownerReferences': [{'apiVersion':'v1','kind':'Service','name':service_name(domain),'uid':f'service-{domain}-uid','controller':True}],
        },
        'addressType': 'IPv4',
        'ports': [{
            'name': 'postgres',
            'port': 5432,
            'protocol': 'TCP',
        }],
        'endpoints': [{
            'addresses': [pod['status']['podIP']],
            'conditions': {
                'ready': True,
                'serving': True,
                'terminating': False,
            },
            'targetRef': {
                'kind': 'Pod',
                'namespace': item.namespace if target_namespace is None else target_namespace,
                'name': metadata['name'],
                'uid': metadata['uid'],
            },
        }],
    }


def sql_obs(domain, ordinal=1):
    item = profile(domain)
    return {
        'database': item.database,
        'authenticated_role': item.owner,
        'pg_is_in_recovery': False,
        'server_ip': pod_ip(domain, ordinal),
        'server_port': 5432,
        'ssl': True,
    }


def primary_pod(scenario):
    matches = [
        pod for pod in scenario['pods']['items']
        if pod['metadata']['labels']['cnpg.io/instanceRole'] == 'primary'
    ]
    assert len(matches) == 1, matches
    return matches[0]


def cluster_observation(
    domain,
    primary_ordinal=1,
    *,
    uid_generation=1,
    ordinals=ORDINALS,
):
    items = []
    for ordinal in ordinals:
        role = 'primary' if ordinal == primary_ordinal else 'replica'
        items.append(pod_obs(
            domain,
            ordinal,
            role=role,
            uid=pod_uid(domain, ordinal, generation=uid_generation),
            ip=pod_ip(domain, ordinal),
        ))
    primaries = [
        item for item in items
        if item['metadata']['labels']['cnpg.io/instanceRole'] == 'primary'
    ]
    if len(primaries) == 1:
        primary = primaries[0]
    else:
        primary = items[0]
    return {
        'service': service_obs(domain),
        'endpoint_slices': endpoint_slice_obs(domain, primary),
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
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.build_backup_plan(domain, **scenario)


class PlanTests(PreflightCase):
    def test_four_independent_domains_return_bounded_rw_service_plans(self):
        plans = []
        for domain in DOMAINS:
            with self.subTest(domain=domain):
                scenario = cluster_observation(domain)
                plan = preflight.build_backup_plan(domain, **scenario)
                item = profile(domain)
                primary = primary_pod(scenario)
                self.assertEqual(plan.domain, domain)
                self.assertEqual(plan.namespace, item.namespace)
                self.assertEqual(plan.service_name, item.base + '-rw')
                self.assertEqual(plan.service_address, item.primary_fqdn)
                self.assertEqual(
                    plan.service_address,
                    f'{item.base}-rw.{item.namespace}.svc.cluster.local',
                )
                self.assertNotEqual(plan.service_name, item.base)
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
                alias_scenario = copy.deepcopy(scenario)
                alias_scenario['endpoints'] = alias_scenario.pop('endpoint_slices')
                self.assertEqual(preflight.build_backup_plan(domain, **alias_scenario), plan)
                bounded = plan.as_dict()
                self.assertEqual(bounded['service_name'], item.base + '-rw')
                self.assertEqual(bounded['service_address'], item.primary_fqdn)
                self.assertEqual(bounded['allowed_operations'], ['pg_dump', 'pg_restore'])
                self.assertTrue(bounded['recheck_before_and_after'])
                self.assertTrue(bounded['source_only'])
                self.assertEqual(json.loads(json.dumps(bounded)), bounded)
                plans.append(plan)
        self.assertEqual(len({plan.namespace for plan in plans}), 4)
        self.assertEqual(len({plan.service_address for plan in plans}), 4)
        self.assertEqual(len({plan.service_name for plan in plans}), 4)
        self.assertEqual(len({(plan.database, plan.role) for plan in plans}), 4)

    def test_cnpg_pod_names_may_increase_without_fixed_ordinal(self):
        scenario = cluster_observation('chat', primary_ordinal=12, ordinals=(2, 4, 12))
        plan = preflight.build_backup_plan('chat', **scenario)
        self.assertEqual(plan.pod_name, pod_name('chat', 12))
        self.assertEqual(plan.pod_uid, pod_uid('chat', 12))
        self.assertEqual(plan.pod_ip, pod_ip('chat', 12))
        self.assertEqual(preflight.recheck_backup_plan(plan, **scenario), plan)

    def test_service_port_aliases_accept_only_the_exact_postgres_port(self):
        scenario = copy.deepcopy(self.scenario)
        scenario['service']['spec']['ports'][0].update({
            'name': 'postgresql',
            'targetPort': 5432,
        })
        scenario['endpoint_slices']['ports'][0]['name'] = 'postgresql'
        self.assertEqual(preflight.build_backup_plan('chat', **scenario).port, 5432)

    def test_label_or_one_observation_alone_cannot_build_a_plan(self):
        scenario = copy.deepcopy(self.scenario)
        replica = scenario['pods']['items'][1]
        endpoint = scenario['endpoint_slices']['endpoints'][0]
        endpoint['targetRef']['name'] = replica['metadata']['name']
        endpoint['targetRef']['uid'] = replica['metadata']['uid']
        endpoint['addresses'] = [replica['status']['podIP']]
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.build_backup_plan('chat', **scenario)
        sql = preflight.verify_sql_observation('chat', sql_obs('chat'))
        self.assertIsInstance(sql, preflight.SqlObservation)
        self.assertNotIsInstance(sql, preflight.BackupRestorePlan)
        routing = preflight.verify_primary_routing(
            'chat',
            service=self.scenario['service'],
            endpoint_slices=self.scenario['endpoint_slices'],
            pods=self.scenario['pods'],
        )
        self.assertIsInstance(routing, preflight.PrimaryRouting)
        self.assertNotIsInstance(routing, preflight.BackupRestorePlan)
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.build_backup_plan('chat', **{
                **self.scenario,
                'sql_observation': {
                    'database': 'chat_db',
                    'authenticated_role': 'chat',
                    'pg_is_in_recovery': False,
                    'server_ip': pod_ip('chat', 1),
                    'server_port': 5432,
                },
            })

    def test_invalid_domains_are_rejected_without_mixing_profiles(self):
        for invalid in ('', 'Chat', '../auth', 'gateway', None, ['auth']):
            with self.subTest(domain=invalid):
                with self.assertRaises(preflight.CnpgBackupPreflightError):
                    preflight.build_backup_plan(invalid, **self.scenario)
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.build_backup_plan('chat', **cluster_observation('auth'))

    def test_missing_or_ambiguous_endpoint_slice_argument_is_rejected(self):
        scenario = copy.deepcopy(self.scenario)
        slices = scenario.pop('endpoint_slices')
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.build_backup_plan('chat', **scenario)
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.build_backup_plan(
                'chat',
                **scenario,
                endpoint_slices=slices,
                endpoints=slices,
            )

    def test_pods_and_endpoint_slices_may_arrive_as_sequences_or_list_wrappers(self):
        scenario = copy.deepcopy(self.scenario)
        scenario['pods'] = scenario['pods']['items']
        self.assertEqual(preflight.build_backup_plan('chat', **scenario).domain, 'chat')
        scenario['pods'] = {
            'apiVersion': 'v1',
            'kind': 'List',
            'items': scenario['pods'],
        }
        scenario['endpoint_slices'] = [scenario['endpoint_slices']]
        self.assertEqual(preflight.build_backup_plan('chat', **scenario).domain, 'chat')
        scenario['endpoint_slices'] = {
            'apiVersion': 'discovery.k8s.io/v1',
            'kind': 'EndpointSliceList',
            'items': scenario['endpoint_slices'],
        }
        self.assertEqual(preflight.build_backup_plan('chat', **scenario).domain, 'chat')
        scenario['endpoint_slices'] = {
            'apiVersion': 'v1',
            'kind': 'List',
            'items': scenario['endpoint_slices']['items'],
        }
        self.assertEqual(preflight.build_backup_plan('chat', **scenario).domain, 'chat')

    def test_module_is_pure_source_only_without_io_shell_or_secret_logging(self):
        source = Path(preflight.__file__).read_text(encoding='utf-8')
        tree = ast.parse(source)
        imports = {alias.name.split('.')[0] for node in ast.walk(tree)
                   if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module.split('.')[0] for node in ast.walk(tree)
                       if isinstance(node, ast.ImportFrom) and node.module)
        self.assertFalse(imports & {
            'subprocess', 'socket', 'urllib', 'requests', 'pathlib', 'os',
            'http', 'ssl', 'shutil', 'tempfile', 'logging',
        })
        calls = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(calls & {'open', 'exec', 'eval', 'compile', '__import__', 'print'})
        self.assertNotIn('if __name__', source)
        lowered = ' '.join(source.lower().split())
        for phrase in (
            'quiesce', 'encrypted', 'fingerprint', 'pvc', 'rollback',
            'reverse transfer', 'destructive ddl', 'partial restore',
            'patroni fallback', 'nats remains standalone', 'siem is not activated',
            'cutover', 'activation', 'production claim', 'endpointslic',
        ):
            self.assertIn(phrase, lowered)


class ServiceValidationTests(PreflightCase):
    def test_service_must_be_exact_selectorful_cnpg_primary_rw_clusterip(self):
        def selector_missing(spec):
            del spec['service']['spec']['selector']

        def selector_wrong_cluster(spec):
            spec['service']['spec']['selector']['cnpg.io/cluster'] = profile('auth').base

        def selector_wrong_role(spec):
            spec['service']['spec']['selector']['cnpg.io/instanceRole'] = 'replica'

        def selector_missing_role(spec):
            del spec['service']['spec']['selector']['cnpg.io/instanceRole']

        def selector_extra_key(spec):
            spec['service']['spec']['selector']['cnpg.io/podRole'] = 'instance'

        def selector_empty(spec):
            spec['service']['spec']['selector'] = {}

        def wrong_name_base(spec):
            spec['service']['metadata']['name'] = profile('chat').base

        def wrong_name_read(spec):
            spec['service']['metadata']['name'] = profile('chat').base + '-r'

        def wrong_name_other_domain(spec):
            spec['service']['metadata']['name'] = service_name('auth')

        def wrong_namespace(spec):
            spec['service']['metadata']['namespace'] = profile('auth').namespace

        def wrong_kind(spec):
            spec['service']['kind'] = 'Endpoints'

        def wrong_api_version(spec):
            spec['service']['apiVersion'] = 'apps/v1'

        def node_port_type(spec):
            spec['service']['spec']['type'] = 'NodePort'

        def load_balancer_type(spec):
            spec['service']['spec']['type'] = 'LoadBalancer'

        def external_name(spec):
            spec['service']['spec']['type'] = 'ExternalName'
            spec['service']['spec']['externalName'] = 'other.example.invalid'

        def deleting(spec):
            spec['service']['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def headless(spec):
            spec['service']['spec']['clusterIP'] = 'None'

        def public_ip(spec):
            spec['service']['spec']['clusterIP'] = '203.0.113.10'
            spec['service']['spec']['clusterIPs'] = ['203.0.113.10']

        def loopback_ip(spec):
            spec['service']['spec']['clusterIP'] = '127.0.0.1'
            spec['service']['spec']['clusterIPs'] = ['127.0.0.1']

        def malformed_ip(spec):
            spec['service']['spec']['clusterIP'] = '10.43.2.999'

        def mismatched_cluster_ips(spec):
            spec['service']['spec']['clusterIPs'] = ['10.43.2.11']

        def ipv6_family(spec):
            spec['service']['spec']['ipFamilies'] = ['IPv6']

        def external_ip(spec):
            spec['service']['spec']['externalIPs'] = ['203.0.113.10']

        def publish_not_ready(spec):
            spec['service']['spec']['publishNotReadyAddresses'] = True

        def malformed_publish_not_ready(spec):
            spec['service']['spec']['publishNotReadyAddresses'] = 0

        def missing_ports(spec):
            spec['service']['spec']['ports'] = []

        def wrong_port_name(spec):
            spec['service']['spec']['ports'][0]['name'] = 'http'

        def wrong_port(spec):
            spec['service']['spec']['ports'][0]['port'] = 5433

        def wrong_target_port_int(spec):
            spec['service']['spec']['ports'][0]['targetPort'] = 5433

        def wrong_target_port_name(spec):
            spec['service']['spec']['ports'][0]['targetPort'] = 'http'

        def wrong_protocol(spec):
            spec['service']['spec']['ports'][0]['protocol'] = 'UDP'

        def extra_port(spec):
            spec['service']['spec']['ports'].append({
                'name': 'rest', 'port': 8008, 'protocol': 'TCP', 'targetPort': 8008,
            })

        def node_port(spec):
            spec['service']['spec']['ports'][0]['nodePort'] = 30432

        for name, mutate in (
            ('missing selector', selector_missing),
            ('wrong cluster selector', selector_wrong_cluster),
            ('wrong role selector', selector_wrong_role),
            ('missing role selector', selector_missing_role),
            ('extra selector key', selector_extra_key),
            ('empty selector', selector_empty),
            ('Patroni base service name', wrong_name_base),
            ('read service name', wrong_name_read),
            ('other domain service', wrong_name_other_domain),
            ('wrong namespace', wrong_namespace),
            ('wrong kind', wrong_kind),
            ('wrong apiVersion', wrong_api_version),
            ('node port type', node_port_type),
            ('load balancer type', load_balancer_type),
            ('external name', external_name),
            ('deleting', deleting),
            ('headless', headless),
            ('public IP', public_ip),
            ('loopback IP', loopback_ip),
            ('malformed IP', malformed_ip),
            ('mismatched clusterIPs', mismatched_cluster_ips),
            ('IPv6 family', ipv6_family),
            ('external IP', external_ip),
            ('publish not ready', publish_not_ready),
            ('malformed publish not ready', malformed_publish_not_ready),
            ('missing ports', missing_ports),
            ('wrong port name', wrong_port_name),
            ('wrong port', wrong_port),
            ('wrong target port int', wrong_target_port_int),
            ('wrong target port name', wrong_target_port_name),
            ('wrong protocol', wrong_protocol),
            ('extra port', extra_port),
            ('node port', node_port),
        ):
            with self.subTest(name=name):
                self.assert_rejected(lambda scenario, change=mutate: change(scenario))


class EndpointSliceValidationTests(PreflightCase):
    def test_endpoint_slice_requires_exact_service_one_ready_target_and_ports(self):
        def slice_dict(scenario):
            return scenario['endpoint_slices']

        def not_ready(scenario):
            slice_dict(scenario)['endpoints'][0]['conditions']['ready'] = False

        def missing_ready(scenario):
            del slice_dict(scenario)['endpoints'][0]['conditions']['ready']

        def malformed_ready(scenario):
            slice_dict(scenario)['endpoints'][0]['conditions']['ready'] = 1

        def terminating(scenario):
            slice_dict(scenario)['endpoints'][0]['conditions']['terminating'] = True

        def serving_false(scenario):
            slice_dict(scenario)['endpoints'][0]['conditions']['serving'] = False

        def missing_conditions(scenario):
            del slice_dict(scenario)['endpoints'][0]['conditions']

        def malformed_conditions(scenario):
            slice_dict(scenario)['endpoints'][0]['conditions'] = []

        def duplicate_target(scenario):
            endpoints = slice_dict(scenario)['endpoints']
            endpoints.append(copy.deepcopy(endpoints[0]))

        def duplicate_across_slices(scenario):
            scenario['endpoint_slices'] = [
                copy.deepcopy(slice_dict(scenario)),
                copy.deepcopy(slice_dict(scenario)),
            ]

        def missing_endpoints(scenario):
            slice_dict(scenario)['endpoints'] = []

        def missing_slices(scenario):
            scenario['endpoint_slices'] = []

        def wrong_name_empty(scenario):
            slice_dict(scenario)['metadata']['name'] = ''

        def wrong_namespace(scenario):
            slice_dict(scenario)['metadata']['namespace'] = profile('auth').namespace

        def deleting(scenario):
            slice_dict(scenario)['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def wrong_kind_endpoints(scenario):
            slice_dict(scenario)['apiVersion'] = 'v1'
            slice_dict(scenario)['kind'] = 'Endpoints'

        def wrong_api_version(scenario):
            slice_dict(scenario)['apiVersion'] = 'v1'

        def wrong_kind(scenario):
            slice_dict(scenario)['kind'] = 'Service'

        def wrong_service_label(scenario):
            slice_dict(scenario)['metadata']['labels']['kubernetes.io/service-name'] = (
                profile('chat').base + '-r'
            )

        def missing_service_labels(scenario):
            del slice_dict(scenario)['metadata']['labels']

        def wrong_address_type(scenario):
            slice_dict(scenario)['addressType'] = 'IPv6'

        def wrong_port_name(scenario):
            slice_dict(scenario)['ports'][0]['name'] = 'http'

        def wrong_port(scenario):
            slice_dict(scenario)['ports'][0]['port'] = 5433

        def wrong_protocol(scenario):
            slice_dict(scenario)['ports'][0]['protocol'] = 'UDP'

        def extra_port(scenario):
            slice_dict(scenario)['ports'].append({
                'name': 'rest', 'port': 8008, 'protocol': 'TCP',
            })

        def missing_ports(scenario):
            slice_dict(scenario)['ports'] = []

        def bad_target_kind(scenario):
            slice_dict(scenario)['endpoints'][0]['targetRef']['kind'] = 'Service'

        def cross_namespace_target(scenario):
            slice_dict(scenario)['endpoints'][0]['targetRef']['namespace'] = profile('auth').namespace

        def missing_target_namespace(scenario):
            del slice_dict(scenario)['endpoints'][0]['targetRef']['namespace']

        def wrong_target_api_version(scenario):
            slice_dict(scenario)['endpoints'][0]['targetRef']['apiVersion'] = 'apps/v1'

        def bad_target_uid(scenario):
            slice_dict(scenario)['endpoints'][0]['targetRef']['uid'] = 'not a UID\nwith newline'

        def missing_target_uid(scenario):
            del slice_dict(scenario)['endpoints'][0]['targetRef']['uid']

        def bad_target_name(scenario):
            slice_dict(scenario)['endpoints'][0]['targetRef']['name'] = ''

        def missing_target_ref(scenario):
            del slice_dict(scenario)['endpoints'][0]['targetRef']

        def loopback_ip(scenario):
            slice_dict(scenario)['endpoints'][0]['addresses'] = ['127.0.0.1']

        def invalid_ip(scenario):
            slice_dict(scenario)['endpoints'][0]['addresses'] = ['10.42.2.999']

        def public_ip(scenario):
            slice_dict(scenario)['endpoints'][0]['addresses'] = ['203.0.113.10']

        def missing_addresses(scenario):
            slice_dict(scenario)['endpoints'][0]['addresses'] = []

        def multiple_addresses(scenario):
            address = slice_dict(scenario)['endpoints'][0]['addresses'][0]
            slice_dict(scenario)['endpoints'][0]['addresses'] = [address, address]

        def contaminated_second_slice(scenario):
            other_pod = pod_obs('auth', 1, role='primary', ip=pod_ip('chat', 1))
            scenario['endpoint_slices'] = [
                copy.deepcopy(slice_dict(scenario)),
                endpoint_slice_obs('auth', other_pod, target_namespace=profile('chat').namespace),
            ]

        for name, mutate in (
            ('not ready', not_ready),
            ('missing ready', missing_ready),
            ('malformed ready', malformed_ready),
            ('terminating', terminating),
            ('serving false', serving_false),
            ('missing conditions', missing_conditions),
            ('malformed conditions', malformed_conditions),
            ('duplicate target', duplicate_target),
            ('duplicate across slices', duplicate_across_slices),
            ('missing endpoints', missing_endpoints),
            ('missing slices', missing_slices),
            ('empty slice name', wrong_name_empty),
            ('wrong namespace', wrong_namespace),
            ('deleting', deleting),
            ('core Endpoints kind', wrong_kind_endpoints),
            ('wrong apiVersion', wrong_api_version),
            ('wrong kind', wrong_kind),
            ('wrong service label', wrong_service_label),
            ('missing service labels', missing_service_labels),
            ('wrong addressType', wrong_address_type),
            ('wrong port name', wrong_port_name),
            ('wrong port', wrong_port),
            ('wrong protocol', wrong_protocol),
            ('extra port', extra_port),
            ('missing ports', missing_ports),
            ('bad target kind', bad_target_kind),
            ('cross namespace target', cross_namespace_target),
            ('missing target namespace', missing_target_namespace),
            ('wrong target apiVersion', wrong_target_api_version),
            ('bad target uid', bad_target_uid),
            ('missing target uid', missing_target_uid),
            ('bad target name', bad_target_name),
            ('missing targetRef', missing_target_ref),
            ('loopback IP', loopback_ip),
            ('invalid IP', invalid_ip),
            ('public IP', public_ip),
            ('missing addresses', missing_addresses),
            ('multiple addresses', multiple_addresses),
            ('contaminated second slice', contaminated_second_slice),
        ):
            with self.subTest(name=name):
                self.assert_rejected(lambda scenario, change=mutate: change(scenario))

    def test_old_endpoints_observation_is_rejected(self):
        old = {
            'apiVersion': 'v1',
            'kind': 'Endpoints',
            'metadata': {
                'name': service_name('chat'),
                'namespace': profile('chat').namespace,
            },
            'subsets': [{'addresses': [], 'ports': []}],
        }
        scenario = copy.deepcopy(self.scenario)
        scenario['endpoint_slices'] = old
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.build_backup_plan('chat', **scenario)

    def test_endpoint_target_must_match_live_primary_pod_ip_and_uid(self):
        def stale_uid(scenario):
            scenario['endpoint_slices']['endpoints'][0]['targetRef']['uid'] = (
                pod_uid('chat', 1, generation=2)
            )

        def stale_ip(scenario):
            scenario['endpoint_slices']['endpoints'][0]['addresses'] = ['10.42.2.99']

        def points_at_replica(scenario):
            replica = scenario['pods']['items'][1]
            endpoint = scenario['endpoint_slices']['endpoints'][0]
            endpoint['addresses'] = [replica['status']['podIP']]
            endpoint['targetRef']['name'] = replica['metadata']['name']
            endpoint['targetRef']['uid'] = replica['metadata']['uid']

        def wrong_pod_name(scenario):
            scenario['endpoint_slices']['endpoints'][0]['targetRef']['name'] = pod_name('chat', 9)

        for name, mutate in (
            ('stale UID', stale_uid),
            ('stale IP', stale_ip),
            ('points at replica', points_at_replica),
            ('wrong pod name', wrong_pod_name),
        ):
            with self.subTest(name=name):
                self.assert_rejected(mutate)


class PodValidationTests(PreflightCase):
    def primary(self, scenario):
        return primary_pod(scenario)

    def test_primary_pod_must_be_ready_running_and_not_deleting(self):
        def wrong_namespace(scenario):
            self.primary(scenario)['metadata']['namespace'] = profile('auth').namespace

        def deleting(scenario):
            self.primary(scenario)['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def not_ready(scenario):
            for condition in self.primary(scenario)['status']['conditions']:
                if condition['type'] == 'Ready':
                    condition['status'] = 'False'

        def missing_ready(scenario):
            conditions = self.primary(scenario)['status']['conditions']
            self.primary(scenario)['status']['conditions'] = [
                condition for condition in conditions if condition['type'] != 'Ready'
            ]

        def duplicate_ready(scenario):
            self.primary(scenario)['status']['conditions'].append({
                'type': 'Ready', 'status': 'True',
            })

        def pending(scenario):
            self.primary(scenario)['status']['phase'] = 'Pending'

        def missing_ip(scenario):
            self.primary(scenario)['status'].pop('podIP')

        def mismatched_pod_ips(scenario):
            self.primary(scenario)['status']['podIPs'] = [{'ip': '10.42.2.99'}]

        def public_pod_ip(scenario):
            self.primary(scenario)['status']['podIP'] = '203.0.113.10'
            self.primary(scenario)['status']['podIPs'] = [{'ip': '203.0.113.10'}]

        def bogus_uid(scenario):
            self.primary(scenario)['metadata']['uid'] = ''

        def wrong_kind(scenario):
            self.primary(scenario)['kind'] = 'Deployment'

        def wrong_api_version(scenario):
            self.primary(scenario)['apiVersion'] = 'apps/v1'

        for name, mutate in (
            ('wrong namespace', wrong_namespace),
            ('deleting', deleting),
            ('not ready', not_ready),
            ('missing ready condition', missing_ready),
            ('duplicate ready condition', duplicate_ready),
            ('pending', pending),
            ('missing podIP', missing_ip),
            ('mismatched podIPs', mismatched_pod_ips),
            ('public podIP', public_pod_ip),
            ('bogus UID', bogus_uid),
            ('wrong kind', wrong_kind),
            ('wrong apiVersion', wrong_api_version),
        ):
            with self.subTest(name=name):
                self.assert_rejected(mutate)

    def test_two_primary_labels_stale_role_and_cluster_mismatch_are_refused(self):
        def two_primary_labels(scenario):
            scenario['pods']['items'][1]['metadata']['labels']['cnpg.io/instanceRole'] = 'primary'

        def no_primary_label(scenario):
            self.primary(scenario)['metadata']['labels']['cnpg.io/instanceRole'] = 'replica'

        def stale_target_role(scenario):
            self.primary(scenario)['metadata']['labels']['cnpg.io/instanceRole'] = 'replica'
            scenario['pods']['items'][1]['metadata']['labels']['cnpg.io/instanceRole'] = 'primary'

        def wrong_cluster(scenario):
            self.primary(scenario)['metadata']['labels']['cnpg.io/cluster'] = profile('auth').base

        def missing_cluster(scenario):
            del self.primary(scenario)['metadata']['labels']['cnpg.io/cluster']

        def missing_role(scenario):
            del self.primary(scenario)['metadata']['labels']['cnpg.io/instanceRole']

        def invalid_role_label(scenario):
            self.primary(scenario)['metadata']['labels']['cnpg.io/instanceRole'] = 'leader'

        def duplicate_pod_identity(scenario):
            scenario['pods']['items'].append(copy.deepcopy(self.primary(scenario)))

        def duplicate_uid_other_name(scenario):
            clone = copy.deepcopy(self.primary(scenario))
            clone['metadata']['name'] = profile('chat').base + '-replacement'
            scenario['pods']['items'].append(clone)

        def cross_domain_pod_in_list(scenario):
            other = pod_obs('auth', 1, role='replica')
            scenario['pods']['items'].append(other)

        def pod_name_unbounded(scenario):
            self.primary(scenario)['metadata']['name'] = 'x' * 254

        for name, mutate in (
            ('two primary labels', two_primary_labels),
            ('no primary label', no_primary_label),
            ('stale target role', stale_target_role),
            ('wrong cluster', wrong_cluster),
            ('missing cluster', missing_cluster),
            ('missing role', missing_role),
            ('invalid role label', invalid_role_label),
            ('duplicate pod identity', duplicate_pod_identity),
            ('duplicate UID', duplicate_uid_other_name),
            ('cross domain pod', cross_domain_pod_in_list),
            ('unbounded pod name', pod_name_unbounded),
        ):
            with self.subTest(name=name):
                self.assert_rejected(mutate)


class SqlObservationTests(PreflightCase):
    def test_sql_observation_requires_exact_database_owner_primary_and_tls(self):
        valid = sql_obs('chat')
        self.assertEqual(
            preflight.verify_sql_observation('chat', valid),
            preflight.SqlObservation('chat_db', 'chat', False, pod_ip('chat', 1), 5432, True),
        )
        self.assertEqual(
            preflight.verify_sql_observation(
                'chat',
                preflight.SqlObservation(
                    'chat_db', 'chat', False, pod_ip('chat', 1), 5432, True,
                ),
            ),
            preflight.SqlObservation('chat_db', 'chat', False, pod_ip('chat', 1), 5432, True),
        )
        invalid = []
        for field, value in (
            ('database', 'auth_db'),
            ('database', 'postgres'),
            ('database', ''),
            ('database', None),
            ('authenticated_role', 'chat_app'),
            ('authenticated_role', 'auth'),
            ('authenticated_role', 'postgres'),
            ('authenticated_role', None),
            ('pg_is_in_recovery', True),
            ('pg_is_in_recovery', 'false'),
            ('pg_is_in_recovery', 'f'),
            ('pg_is_in_recovery', 0),
            ('pg_is_in_recovery', None),
            ('ssl', False),
            ('ssl', 'true'),
            ('ssl', 'on'),
            ('ssl', 1),
            ('ssl', 0),
            ('ssl', None),
            ('server_ip', None),
            ('server_ip', '203.0.113.1'),
            ('server_ip', '127.0.0.1'),
            ('server_ip', '10.42.2.999'),
            ('server_port', True),
            ('server_port', '5432'),
            ('server_port', 5433),
            ('server_port', None),
        ):
            candidate = copy.deepcopy(valid)
            candidate[field] = value
            invalid.append((f'{field}={value!r}', candidate))
        for field in tuple(valid):
            candidate = copy.deepcopy(valid)
            del candidate[field]
            invalid.append((f'missing {field}', candidate))
        for name, candidate in (
            ('extra credential key', {**valid, 'password': 'super-secret-value'}),
            ('extra query key', {**valid, 'query': 'SELECT 1'}),
            ('extra recovery flag', {**valid, 'authenticated': True}),
            ('not a mapping', ['chat_db', 'chat', False]),
            ('none', None),
        ):
            invalid.append((name, candidate))
        for name, candidate in invalid:
            with self.subTest(name=name):
                with self.assertRaises(preflight.CnpgBackupPreflightError) as raised:
                    preflight.verify_sql_observation('chat', candidate)
                self.assertNotIn('super-secret-value', str(raised.exception))

        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.verify_sql_observation(
                'chat',
                preflight.SqlObservation(
                    'chat_db', 'chat', False, pod_ip('chat', 1), 5432, False,
                ),
            )

    def test_sql_address_must_match_kubernetes_primary(self):
        case = cluster_observation('chat')
        case['sql_observation']['server_ip'] = pod_ip('chat', 2)
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.build_backup_plan('chat', **case)

    def test_cross_domain_sql_identity_is_rejected_for_each_pair(self):
        for domain in DOMAINS:
            for other in DOMAINS:
                if other == domain:
                    continue
                with self.subTest(domain=domain, other=other):
                    with self.assertRaises(preflight.CnpgBackupPreflightError):
                        preflight.verify_sql_observation(domain, sql_obs(other))


class RepeatedCheckTests(PreflightCase):
    def test_recheck_rejects_service_recreated_even_with_same_ip_and_primary(self):
        plan=self.plan()
        scenario=copy.deepcopy(self.scenario)
        scenario['service']['metadata']['uid']='replacement-service-uid'
        scenario['endpoint_slices']['metadata']['ownerReferences'][0]['uid']='replacement-service-uid'
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.recheck_backup_restore_plan(plan, **scenario)
        for mutation in (
            lambda x:x['endpoint_slices']['metadata']['ownerReferences'][0].__setitem__('uid','foreign-service-uid'),
            lambda x:x['endpoint_slices']['metadata']['labels'].__setitem__('endpointslice.kubernetes.io/managed-by','untrusted'),
            lambda x:x['endpoint_slices']['metadata']['ownerReferences'][0].__setitem__('controller',False),
        ):
            self.assert_rejected(mutation)

    def test_recheck_rejects_failover_to_a_different_primary_during_backup(self):
        plan = self.plan()
        after_failover = cluster_observation('chat', primary_ordinal=2)
        with self.assertRaises(preflight.CnpgBackupPreflightError) as raised:
            preflight.recheck_backup_restore_plan(plan, **after_failover)
        self.assertIn('changed', str(raised.exception))
        self.assertEqual(plan.pod_name, pod_name('chat', 1))

    def test_recheck_rejects_new_uid_for_same_primary_pod_name(self):
        plan = self.plan()
        replacement = cluster_observation('chat', uid_generation=2)
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.recheck_backup_restore_plan(plan, **replacement)

    def test_recheck_rejects_higher_ordinal_replacement_primary(self):
        plan = self.plan()
        replacement = cluster_observation('chat', primary_ordinal=12, ordinals=(2, 4, 12))
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.recheck_backup_plan(plan, **replacement)

    def test_recheck_rejects_role_database_recovery_and_tls_change(self):
        plan = self.plan()
        for name, change in (
            ('recovery', {'pg_is_in_recovery': True}),
            ('role', {'authenticated_role': 'chat_app'}),
            ('database', {'database': 'auth_db'}),
            ('tls downgrade', {'ssl': False}),
        ):
            scenario = cluster_observation('chat')
            scenario['sql_observation'].update(change)
            with self.subTest(name=name):
                with self.assertRaises(preflight.CnpgBackupPreflightError):
                    preflight.recheck_backup_restore_plan(plan, **scenario)

    def test_recheck_rejects_tampered_plan_and_cross_domain_observations(self):
        plan = self.plan()
        tampered = dataclasses.replace(plan, database='auth_db')
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.recheck_backup_restore_plan(tampered, **cluster_observation('chat'))
        wrong_service = dataclasses.replace(plan, service_address=profile('chat').base + '.x.y')
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.recheck_backup_restore_plan(wrong_service, **cluster_observation('chat'))
        bad_flags = dataclasses.replace(plan, source_only=False)
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.recheck_backup_restore_plan(bad_flags, **cluster_observation('chat'))
        bad_recheck = dataclasses.replace(plan, recheck_before_and_after=False)
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.recheck_backup_restore_plan(bad_recheck, **cluster_observation('chat'))
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.recheck_backup_restore_plan(plan, **cluster_observation('auth'))

    def test_recheck_rejects_endpoint_switch_before_pods_are_consistent(self):
        plan = self.plan()
        mid_failover = copy.deepcopy(self.scenario)
        replica = mid_failover['pods']['items'][1]
        endpoint = mid_failover['endpoint_slices']['endpoints'][0]
        endpoint['targetRef']['name'] = replica['metadata']['name']
        endpoint['targetRef']['uid'] = replica['metadata']['uid']
        endpoint['addresses'] = [replica['status']['podIP']]
        with self.assertRaises(preflight.CnpgBackupPreflightError):
            preflight.recheck_backup_restore_plan(plan, **mid_failover)


if __name__ == '__main__':
    unittest.main()
