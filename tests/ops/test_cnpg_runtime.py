"""Focused mocked source-only tests for the CNPG active-profile runtime helper.

No live kubectl, cluster, network, marker write, apply, restore or secret value
is used.  The existing operational fixture is loaded only for synthetic source
resource shapes.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import cnpg_active_profile as active  # noqa: E402
from scripts.vps import cnpg_backup_preflight as preflight  # noqa: E402
from scripts.vps import cnpg_four_profile as profiles  # noqa: E402
from scripts.vps import cnpg_runtime as runtime  # noqa: E402

_FIXTURE_SPEC = importlib.util.spec_from_file_location(
    'cnpg_operational_test_fixture',
    Path(__file__).with_name('test_cnpg_operational_profile.py'),
)
_FIXTURE = importlib.util.module_from_spec(_FIXTURE_SPEC)
_FIXTURE_SPEC.loader.exec_module(_FIXTURE)

POSTGRES = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
POSTGRES_ALT = 'ghcr.io/cloudnative-pg/postgresql:16.17-system-trixie@sha256:' + 'b' * 64
OPERATOR = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'c' * 64
OPERATOR_ALT = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'd' * 64
DOMAINS = profiles.DOMAINS
OFFSETS = {'auth': 1, 'chat': 2, 'media': 3, 'calls': 4}
PRIMARY_ORDINAL = {'auth': 1, 'chat': 2, 'media': 3, 'calls': 2}
PUBLIC_CA = (
    '-----BEGIN CERTIFICATE-----\n'
    'TUlJQnN5bnRoZXRpYy1wdWJsaWMtY2VydA==\n'
    '-----END CERTIFICATE-----\n'
)
SECRET = 'synthetic-runtime-secret-value-do-not-echo'


def active_profile():
    return active.parse_active_profile(json.dumps({
        'version': 1,
        'postgres_image': POSTGRES,
        'operator_image': OPERATOR,
        'storage_profile': 'four-independent-strict-sync-3',
        'nats_profile': 'standalone',
    }))


def stage_profile():
    return active.parse_stage_only_profile(
        postgres_image=POSTGRES,
        operator_image=OPERATOR,
    )


def find_item(items, kind, name):
    matches = [
        item for item in items
        if item.get('kind') == kind
        and item.get('metadata', {}).get('name') == name
    ]
    if len(matches) != 1:
        raise AssertionError(f'expected one {kind}/{name}, got {len(matches)}')
    return matches[0]


class JsonStreamParserTests(unittest.TestCase):
    def resource(self, index):
        return {
            'apiVersion': 'v1',
            'kind': 'ConfigMap',
            'metadata': {
                'name': f'resource-{index}',
                'namespace': 'vault-chat',
            },
        }

    def test_concatenated_objects_and_bounded_v1_list_are_accepted(self):
        resources = [self.resource(index) for index in range(5)]
        concatenated = ''.join(json.dumps(item) for item in resources)
        self.assertEqual(runtime.parse_json_stream(concatenated), resources)
        self.assertEqual(
            runtime.parse_json_stream(concatenated.encode('utf-8')),
            resources,
        )
        as_list = {
            'apiVersion': 'v1',
            'kind': 'List',
            'metadata': {'resourceVersion': 'ignored'},
            'items': copy.deepcopy(resources),
        }
        self.assertEqual(
            runtime.parse_json_stream(json.dumps(as_list)), resources,
        )
        self.assertIs(runtime.parse_kubectl_json_stream, runtime.parse_json_stream)
        self.assertIs(runtime.parse_dry_run_json, runtime.parse_json_stream)

    def test_duplicate_keys_invalid_types_secrets_trailing_and_bounds_fail(self):
        valid = json.dumps(self.resource(0))
        duplicate_top = (
            '{"apiVersion":"v1","kind":"ConfigMap","kind":"ConfigMap",'
            '"metadata":{"name":"a"}}'
        )
        duplicate_nested = (
            '{"apiVersion":"v1","kind":"ConfigMap",'
            '"metadata":{"name":"a","name":"b"}}'
        )
        invalid_values = [
            ('empty', ''),
            ('whitespace', ' \n\t'),
            ('string', '"text"'),
            ('number', '1'),
            ('null', 'null'),
            ('array', '[]'),
            ('truncated', '{"apiVersion":'),
            ('trailing word', valid + ' trailing'),
            ('trailing brace', valid + '}'),
            ('duplicate top', duplicate_top),
            ('duplicate nested', duplicate_nested),
            ('nonfinite', '{"apiVersion":"v1","kind":"ConfigMap",'
             '"metadata":{"name":"a"},"x":NaN}'),
            ('bad utf8', b'\xff\xfe'),
            ('nul', valid + '\x00'),
            ('bad metadata', json.dumps({
                'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': [],
            })),
            ('missing name', json.dumps({
                'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {},
            })),
            ('nonstring name', json.dumps({
                'apiVersion': 'v1', 'kind': 'ConfigMap',
                'metadata': {'name': 5},
            })),
            ('missing apiVersion', json.dumps({
                'kind': 'ConfigMap', 'metadata': {'name': 'a'},
            })),
            ('nonstring kind', json.dumps({
                'apiVersion': 'v1', 'kind': 3, 'metadata': {'name': 'a'},
            })),
            ('nested list', json.dumps({
                'apiVersion': 'v1', 'kind': 'List',
                'items': [{'apiVersion': 'v1', 'kind': 'List', 'items': []}],
            })),
            ('wrong list version', json.dumps({
                'apiVersion': 'apps/v1', 'kind': 'List', 'items': [],
            })),
            ('list items wrong type', json.dumps({
                'apiVersion': 'v1', 'kind': 'List', 'items': ['bad'],
            })),
            ('secret', json.dumps({
                'apiVersion': 'v1', 'kind': 'Secret',
                'metadata': {'name': 'raw-secret'},
                'stringData': {'password': SECRET},
            })),
            ('stringData', json.dumps({
                'apiVersion': 'v1', 'kind': 'ConfigMap',
                'metadata': {'name': 'a'},
                'stringData': {'note': SECRET},
            })),
        ]
        for name, raw in invalid_values:
            with self.subTest(name=name):
                with self.assertRaises(runtime.CnpgRuntimeError) as raised:
                    runtime.parse_json_stream(raw)
                self.assertNotIn(SECRET, str(raised.exception))

        oversized_bytes = b' ' * (runtime.MAX_STREAM_BYTES + 1)
        with self.assertRaises(runtime.CnpgRuntimeError):
            runtime.parse_json_stream(oversized_bytes)
        oversized_text = ' ' * (runtime.MAX_STREAM_BYTES + 1)
        with self.assertRaises(runtime.CnpgRuntimeError):
            runtime.parse_json_stream(oversized_text)
        three = ''.join(json.dumps(self.resource(index)) for index in range(3))
        with self.assertRaises(runtime.CnpgRuntimeError):
            runtime.parse_json_stream(three, max_objects=2)
        with self.assertRaises(runtime.CnpgRuntimeError):
            runtime.parse_json_stream(json.dumps({
                'apiVersion': 'v1', 'kind': 'List', 'items': [self.resource(0)],
            }), max_objects=0)


def layer_streams(data, app, jobs):
    return {
        'data': '\n'.join(json.dumps(item) for item in data),
        'app': json.dumps({
            'apiVersion': 'v1', 'kind': 'List', 'items': app,
        }),
        'jobs': '\n'.join(json.dumps(item) for item in jobs),
    }


class PlanHarness:
    def __init__(self, data, app, jobs):
        self.layers = layer_streams(data, app, jobs)
        self.renders = []
        self.kubectl_calls = []

    def render(self, directory, values):
        layer = Path(directory).name
        self.renders.append((layer, values, str(directory)))
        return f'# rendered {layer}\n'

    def kubectl(self, *args, **kwargs):
        self.kubectl_calls.append((args, dict(kwargs)))
        if args != runtime.DRY_RUN_ARGUMENTS:
            raise AssertionError(f'unexpected kubectl arguments {args}')
        if kwargs.get('namespace') is not None or kwargs.get('capture') is not True:
            raise AssertionError('dry-run must be namespace-free and captured')
        stdin = kwargs.get('stdin')
        if not isinstance(stdin, str):
            raise AssertionError('dry-run stdin must be text')
        marker = stdin.splitlines()[0].split()[-1]
        return self.layers[marker]


def verified_ca_mapping():
    return {
        domain + '-cnpg-db-ca': {
            'apiVersion': 'v1',
            'kind': 'ConfigMap',
            'metadata': {
                'name': domain + '-cnpg-db-ca',
                'namespace': 'vault-chat',
            },
            'data': {'ca.crt': PUBLIC_CA},
        }
        for domain in DOMAINS
    }


class RuntimePlanTests(unittest.TestCase):
    def setUp(self):
        self.profile = active_profile()
        self.data, self.app, self.jobs = _FIXTURE.fixture()
        self.assertEqual(len(self.jobs), 5)

    def build(self, **overrides):
        harness = PlanHarness(self.data, self.app, self.jobs)
        options = {
            'render': harness.render,
            'values': {'VAULT_IMAGE_TAG': 'synthetic'},
            'kubectl': harness.kubectl,
            'manifests': Path('/synthetic/vps-manifests'),
        }
        options.update(overrides)
        plan = runtime.build_runtime_plan(self.profile, **options)
        return harness, plan

    def test_plan_uses_source_render_dry_run_and_omits_pending_ca_configmaps(self):
        harness, plan = self.build()
        self.assertEqual(
            [entry[0] for entry in harness.renders],
            ['data', 'app', 'jobs'],
        )
        self.assertEqual(len(harness.kubectl_calls), 3)
        for args, kwargs in harness.kubectl_calls:
            self.assertEqual(args, runtime.DRY_RUN_ARGUMENTS)
            self.assertIn('--dry-run=client', args)
            self.assertNotIn('apply', args)
            self.assertNotIn('delete', args)
            self.assertIsNone(kwargs['namespace'])
            self.assertTrue(kwargs['capture'])

        self.assertEqual(plan['status'], runtime.RUNTIME_STATUS)
        self.assertFalse(plan['activation'])
        self.assertFalse(plan['operator_installed'])
        self.assertFalse(plan['cluster_mutated'])
        self.assertFalse(plan['marker_written'])
        self.assertFalse(plan['restore_performed'])
        self.assertFalse(plan['fallback_performed'])
        self.assertTrue(plan['active_marker'])
        self.assertFalse(plan['stage_only'])
        self.assertEqual(plan['profile'], self.profile.as_dict())
        self.assertEqual(
            plan['omitted_pending_ca_configmaps'],
            [domain + '-cnpg-db-ca' for domain in DOMAINS],
        )
        self.assertEqual(plan['preserved_ca_configmaps'], [])
        self.assertEqual(plan['apply_order'], list(runtime.APPLY_LAYERS))

        self.assertEqual(len(plan['cnpg']['items']), 8)
        clusters = [
            item for item in plan['cnpg']['items']
            if item['kind'] == 'Cluster'
        ]
        self.assertEqual(len(clusters), 4)
        for cluster in clusters:
            self.assertEqual(cluster['spec']['imageName'], POSTGRES)
        self.assertEqual(
            len([item for item in plan['jobs']['items'] if item['kind'] == 'Job']),
            5,
        )
        find_item(plan['jobs']['items'], 'Job', 's3-init')
        for domain in DOMAINS:
            ca_name = domain + '-cnpg-db-ca'
            self.assertFalse(any(
                item.get('kind') == 'ConfigMap'
                and item.get('metadata', {}).get('name') == ca_name
                for item in plan['app']['items']
            ))
            deployment = find_item(plan['app']['items'], 'Deployment', domain)
            container = deployment['spec']['template']['spec']['containers'][0]
            env = {entry['name']: entry for entry in container['env']}
            url = env[domain.upper() + '_DATABASE_URL']['value']
            self.assertIn('sslmode=verify-full', url)
            self.assertIn('/etc/vault-db-ca/ca.crt', url)
            self.assertNotIn('sslmode=disable', url)

        self.assertEqual(set(plan['apply']), set(runtime.APPLY_LAYERS))
        for layer in runtime.APPLY_LAYERS:
            text = plan['apply'][layer]
            self.assertEqual(json.loads(text), plan[layer])
            self.assertFalse(any(x.get('kind') == 'ConfigMap' and x['metadata']['name'].endswith('-cnpg-db-ca') for x in json.loads(text)['items']))
            self.assertNotIn('"kind":"Secret"', text)
            self.assertNotIn('stringData', text)
            self.assertNotIn('PRIVATE KEY', text)
            for domain in DOMAINS:
                self.assertFalse(any(x.get('kind') == 'ConfigMap' and x['metadata']['name'] == domain + '-cnpg-db-ca' for x in json.loads(text)['items']))
        self.assertEqual(
            runtime.render_apply_streams(plan), plan['apply'],
        )
        serialized = json.dumps(plan).lower()
        self.assertNotIn('"kind": "secret"', serialized)
        self.assertNotIn('stringdata', serialized)
        self.assertNotIn('private key-----', serialized)

    def test_verified_existing_public_ca_configmaps_are_preserved_not_applied(self):
        harness, plan = self.build(
            verified_ca_configmaps=verified_ca_mapping(),
        )
        self.assertEqual(
            plan['preserved_ca_configmaps'],
            [domain + '-cnpg-db-ca' for domain in DOMAINS],
        )
        self.assertEqual(
            plan['omitted_pending_ca_configmaps'],
            [domain + '-cnpg-db-ca' for domain in DOMAINS],
        )
        for layer in runtime.APPLY_LAYERS:
            for domain in DOMAINS:
                self.assertFalse(any(x.get('kind') == 'ConfigMap' and x['metadata']['name'] == domain + '-cnpg-db-ca' for x in json.loads(plan['apply'][layer])['items']))
        self.assertNotIn(PUBLIC_CA, json.dumps(plan))
        self.assertEqual(len(harness.kubectl_calls), 3)

    def test_invalid_verified_ca_or_stage_only_profile_or_secret_rejected(self):
        verified = verified_ca_mapping()
        verified['auth-cnpg-db-ca']['data']['ca.crt'] = (
            '-----BEGIN PRIVATE KEY-----\n' + SECRET + '\n-----END PRIVATE KEY-----\n'
        )
        with self.assertRaises(runtime.CnpgRuntimeError) as raised:
            self.build(verified_ca_configmaps=verified)
        self.assertNotIn(SECRET, str(raised.exception))

        missing = verified_ca_mapping()
        missing.pop('calls-cnpg-db-ca')
        with self.assertRaises(runtime.CnpgRuntimeError):
            self.build(verified_ca_configmaps=missing)

        harness = PlanHarness(self.data, self.app, self.jobs)
        with self.assertRaises(runtime.CnpgRuntimeError):
            runtime.build_runtime_plan(
                stage_profile(),
                render=harness.render,
                values={},
                kubectl=harness.kubectl,
                manifests=Path('/synthetic/vps-manifests'),
            )
        self.assertEqual(harness.renders, [])
        self.assertEqual(harness.kubectl_calls, [])

    def test_malformed_dry_run_secret_or_failure_fails_closed(self):
        for bad_layer in ('', '{"apiVersion":"v1","kind":"Secret",'
                          '"metadata":{"name":"raw"}}'):
            harness = PlanHarness(self.data, self.app, self.jobs)
            harness.layers['data'] = bad_layer
            with self.subTest(layer=bad_layer[:20]):
                with self.assertRaises(runtime.CnpgRuntimeError):
                    runtime.build_runtime_plan(
                        self.profile,
                        render=harness.render,
                        values={},
                        kubectl=harness.kubectl,
                        manifests=Path('/synthetic/vps-manifests'),
                    )

        def raising_render(directory, values):
            raise RuntimeError('render unavailable ' + SECRET)

        harness = PlanHarness(self.data, self.app, self.jobs)
        with self.assertRaises(runtime.CnpgRuntimeError) as raised:
            runtime.build_runtime_plan(
                self.profile,
                render=raising_render,
                values={},
                kubectl=harness.kubectl,
                manifests=Path('/synthetic/vps-manifests'),
            )
        self.assertNotIn(SECRET, str(raised.exception))
        self.assertEqual(harness.kubectl_calls, [])

        def raising_kubectl(*args, **kwargs):
            raise RuntimeError('kubectl unavailable ' + SECRET)

        with self.assertRaises(runtime.CnpgRuntimeError) as raised:
            runtime.build_runtime_plan(
                self.profile,
                render=PlanHarness(self.data, self.app, self.jobs).render,
                values={},
                kubectl=raising_kubectl,
                manifests=Path('/synthetic/vps-manifests'),
            )
        self.assertNotIn(SECRET, str(raised.exception))

    def test_apply_stream_rejects_secret_or_ca_resource_injection(self):
        harness, plan = self.build()
        injected_secret = copy.deepcopy(plan)
        injected_secret['data']['items'].append({
            'apiVersion': 'v1', 'kind': 'Secret',
            'metadata': {'name': 'raw', 'namespace': 'vault-chat'},
            'data': {'password': SECRET},
        })
        with self.assertRaises(runtime.CnpgRuntimeError) as raised:
            runtime.render_apply_streams(injected_secret)
        self.assertNotIn(SECRET, str(raised.exception))

        injected_ca = copy.deepcopy(plan)
        injected_ca['app']['items'].append({
            'apiVersion': 'v1', 'kind': 'ConfigMap',
            'metadata': {'name': 'auth-cnpg-db-ca', 'namespace': 'vault-chat'},
            'data': {'ca.crt': PUBLIC_CA},
        })
        with self.assertRaises(runtime.CnpgRuntimeError):
            runtime.render_apply_streams(injected_ca)


def _operator_fixture(profile):
    return {
        'apiVersion': 'apps/v1',
        'kind': 'Deployment',
        'metadata': {
            'name': runtime.OPERATOR_DEPLOYMENT_NAME,
            'namespace': runtime.OPERATOR_NAMESPACE,
            'uid': 'operator-uid',
        },
        'spec': {
            'replicas': 1,
            'template': {
                'metadata': {
                    'labels': {
                        'app.kubernetes.io/name': 'cloudnative-pg',
                    },
                },
                'spec': {
                    'containers': [{
                        'name': 'manager',
                        'image': profile.operator_image,
                    }],
                },
            },
        },
        'status': {
            'replicas': 1,
            'updatedReplicas': 1,
            'readyReplicas': 1,
            'availableReplicas': 1,
            'conditions': [{'type': 'Available', 'status': 'True'}],
        },
    }


def _service_fixture(domain):
    profile = profiles.DOMAIN_PROFILES[domain]
    offset = OFFSETS[domain]
    cluster_ip = f'10.43.{offset}.10'
    return {
        'apiVersion': 'v1',
        'kind': 'Service',
        'metadata': {
            'name': profile.base + '-rw',
            'namespace': profile.namespace,
            'uid': f'service-{domain}-uid',
        },
        'spec': {
            'type': 'ClusterIP',
            'clusterIP': cluster_ip,
            'clusterIPs': [cluster_ip],
            'ipFamilies': ['IPv4'],
            'selector': {
                'cnpg.io/cluster': profile.base,
                'cnpg.io/instanceRole': 'primary',
            },
            'ports': [{
                'name': 'postgres',
                'port': 5432,
                'targetPort': 'postgres',
                'protocol': 'TCP',
            }],
        },
    }


def _pod_fixture(domain, ordinal, role, profile):
    cluster = profiles.DOMAIN_PROFILES[domain]
    offset = OFFSETS[domain]
    name = f'{cluster.base}-{ordinal}'
    ip = f'10.42.{offset}.{10 + ordinal}'
    uid = f'00000000-0000-4000-8000-{offset:02d}{ordinal:02d}00000001'
    return {
        'apiVersion': 'v1',
        'kind': 'Pod',
        'metadata': {
            'name': name,
            'namespace': cluster.namespace,
            'uid': uid,
            'labels': {
                'cnpg.io/cluster': cluster.base,
                'cnpg.io/instanceRole': role,
                'cnpg.io/instanceName': name,
            },
        },
        'spec': {
            'containers': [{
                'name': 'postgres',
                'image': profile.postgres_image,
            }],
        },
        'status': {
            'phase': 'Running',
            'podIP': ip,
            'podIPs': [{'ip': ip}],
            'conditions': [
                {'type': 'Initialized', 'status': 'True'},
                {'type': 'Ready', 'status': 'True'},
                {'type': 'ContainersReady', 'status': 'True'},
            ],
        },
    }


def _endpoint_slice_list(domain, primary_pod, service_uid):
    profile = profiles.DOMAIN_PROFILES[domain]
    service_name = profile.base + '-rw'
    return {
        'apiVersion': 'discovery.k8s.io/v1',
        'kind': 'EndpointSliceList',
        'items': [{
            'apiVersion': 'discovery.k8s.io/v1',
            'kind': 'EndpointSlice',
            'metadata': {
                'name': f'{service_name}-synthetic',
                'namespace': profile.namespace,
                'labels': {
                    'kubernetes.io/service-name': service_name,
                    'endpointslice.kubernetes.io/managed-by':
                        'endpointslice-controller.k8s.io',
                },
                'ownerReferences': [{
                    'apiVersion': 'v1',
                    'kind': 'Service',
                    'name': service_name,
                    'uid': service_uid,
                    'controller': True,
                }],
            },
            'addressType': 'IPv4',
            'ports': [{
                'name': 'postgres',
                'port': 5432,
                'protocol': 'TCP',
            }],
            'endpoints': [{
                'addresses': [primary_pod['status']['podIP']],
                'conditions': {
                    'ready': True,
                    'serving': True,
                    'terminating': False,
                },
                'targetRef': {
                    'kind': 'Pod',
                    'namespace': profile.namespace,
                    'name': primary_pod['metadata']['name'],
                    'uid': primary_pod['metadata']['uid'],
                },
            }],
        }],
    }


def _ca_fixture(domain, value=PUBLIC_CA):
    name = domain + '-cnpg-db-ca'
    return {
        'apiVersion': 'v1',
        'kind': 'ConfigMap',
        'metadata': {'name': name, 'namespace': 'vault-chat', 'uid': f'{name}-uid'},
        'data': {'ca.crt': value},
    }


class GuardFixture:
    def __init__(self, profile=None):
        self.profile = profile or active_profile()
        self.operator = _operator_fixture(self.profile)
        self.clusters = {}
        self.services = {}
        self.endpoint_slices = {}
        self.pods = {}
        self.ca_configmaps = {}
        self.legacy_statefulsets = {}
        self.legacy_pods = {}
        self.calls = []
        self.fail_when = None
        self.override = None
        self.nats_siem_inventory = [{
            'apiVersion': 'apps/v1',
            'kind': 'StatefulSet',
            'metadata': {
                'name': 'nats',
                'namespace': 'vault-chat',
                'labels': {'app': 'nats'},
            },
            'spec': {
                'replicas': 1,
                'selector': {'matchLabels': {'app': 'nats'}},
            },
        }]
        self.siem_namespace = None

        sources = profiles.build_manifests(self.profile.postgres_image)['items']
        source_clusters = {
            item['metadata']['name']: item
            for item in sources if item['kind'] == 'Cluster'
        }
        for domain in DOMAINS:
            domain_profile = profiles.DOMAIN_PROFILES[domain]
            cluster = copy.deepcopy(source_clusters[domain_profile.base])
            cluster['metadata']['uid'] = f'cluster-{domain}-uid'
            cluster['metadata']['generation'] = 1
            cluster['status'] = {'instances': 3, 'readyInstances': 3}
            self.clusters[domain_profile.base] = cluster
            pods = [
                _pod_fixture(
                    domain,
                    ordinal,
                    'primary' if ordinal == PRIMARY_ORDINAL[domain] else 'replica',
                    self.profile,
                )
                for ordinal in (1, 2, 3)
            ]
            self.pods[domain_profile.base] = {
                'apiVersion': 'v1',
                'kind': 'PodList',
                'items': pods,
            }
            service_name = domain_profile.base + '-rw'
            self.services[service_name] = _service_fixture(domain)
            primary_pod = next(
                pod for pod in pods
                if pod['metadata']['labels']['cnpg.io/instanceRole'] == 'primary'
            )
            self.endpoint_slices[service_name] = _endpoint_slice_list(
                domain,
                primary_pod,
                self.services[service_name]['metadata']['uid'],
            )
            self.ca_configmaps[domain + '-cnpg-db-ca'] = _ca_fixture(domain)
            legacy_name = domain + '-postgres'
            self.legacy_statefulsets[legacy_name] = None
            self.legacy_pods[legacy_name] = {
                'apiVersion': 'v1', 'kind': 'PodList', 'items': [],
            }

    def kubectl(self, *args, **kwargs):
        self.calls.append((args, dict(kwargs)))
        if not args or args[0] != 'get':
            raise AssertionError(f'guard must be read-only: {args}')
        if kwargs.get('capture') is not True or 'stdin' in kwargs:
            raise AssertionError('guard observations must be captured without stdin')
        namespace = kwargs.get('namespace')
        if self.fail_when is not None and self.fail_when(args, namespace):
            raise RuntimeError('synthetic kubectl unavailable ' + SECRET)
        if self.override is not None:
            overridden = self.override(args, namespace)
            if overridden is not None:
                return overridden
        if args[-2:] != ('-o', 'json'):
            raise AssertionError('guard must request JSON explicitly')
        rest = args[1:-2]
        if rest == ('deployment', runtime.OPERATOR_DEPLOYMENT_NAME):
            return json.dumps(self.operator)
        if rest[:1] == ('clusters.postgresql.cnpg.io',) and len(rest) == 2:
            return json.dumps(self._required(self.clusters, rest[1], 'cluster'))
        if rest[:1] == ('service',) and len(rest) == 2:
            return json.dumps(self._required(self.services, rest[1], 'service'))
        if rest[:2] == ('endpointslices', '-l') and len(rest) == 3:
            label = rest[2]
            if not label.startswith('kubernetes.io/service-name='):
                raise AssertionError(f'unexpected EndpointSlice label {label}')
            name = label.split('=', 1)[1]
            return json.dumps(self._required(
                self.endpoint_slices, name, 'endpoint slices',
            ))
        if rest[:2] == ('pods', '-l') and len(rest) == 3:
            label = rest[2]
            if label.startswith('cnpg.io/cluster='):
                name = label.split('=', 1)[1]
                return json.dumps(self._required(self.pods, name, 'pods'))
            if label.startswith('app='):
                name = label.split('=', 1)[1]
                return json.dumps(self._required(
                    self.legacy_pods, name, 'legacy pods',
                ))
            raise AssertionError(f'unexpected Pod label {label}')
        if rest[:1] == ('configmap',) and len(rest) == 2:
            return json.dumps(self._required(
                self.ca_configmaps, rest[1], 'public CA ConfigMap',
            ))
        if rest[:1] == ('statefulset',) and len(rest) == 3 and rest[2] == '--ignore-not-found':
            value = self.legacy_statefulsets.get(rest[1])
            return '' if value is None else json.dumps(value)
        if rest == ('namespace', 'vault-siem', '--ignore-not-found'):
            return '' if self.siem_namespace is None else json.dumps(self.siem_namespace)
        if rest == (
            'deployments,statefulsets,daemonsets,services,networkpolicies,configmaps',
            '--all-namespaces',
        ):
            return json.dumps({
                'apiVersion': 'v1',
                'kind': 'List',
                'items': self.nats_siem_inventory,
            })
        raise AssertionError(f'unexpected get arguments {rest}')

    def _required(self, mapping, name, label):
        try:
            return mapping[name]
        except KeyError:
            raise RuntimeError(f'synthetic missing {label}') from None


def run_guard(fixture, **kwargs):
    with mock.patch.object(
        active, 'read_active_profile', return_value=fixture.profile,
    ):
        return runtime.guard_activated_cluster(
            '/synthetic/root', kubectl=fixture.kubectl, **kwargs,
        )


class ActivatedClusterGuardTests(unittest.TestCase):
    def assert_rejected(self, mutate, **kwargs):
        fixture = GuardFixture()
        mutate(fixture)
        with self.assertRaises(runtime.CnpgRuntimeError) as raised:
            run_guard(fixture, **kwargs)
        self.assertNotIn(SECRET, str(raised.exception))
        for args, _ in fixture.calls:
            self.assertEqual(args[0], 'get', args)
        return raised.exception

    def test_valid_guard_is_read_only_and_reports_sanitized_facts(self):
        fixture = GuardFixture()
        result = run_guard(fixture)
        self.assertEqual(result['status'], runtime.GUARD_STATUS)
        self.assertTrue(result['active_marker'])
        self.assertFalse(result['stage_only'])
        self.assertEqual(result['profile'], fixture.profile.as_dict())
        self.assertEqual(result['operator']['image'], OPERATOR)
        self.assertEqual(result['postgres_image'], POSTGRES)
        self.assertEqual(
            set(result['clusters']),
            {profile.base for profile in profiles.domain_profiles()},
        )
        for base, report in result['clusters'].items():
            self.assertEqual(report['ready_instances'], 3)
            self.assertEqual(report['replica_pods'], 2)
            self.assertTrue(report['strict_sync'])
            self.assertEqual(report['primary_service_uid'], f'service-{base.split("-")[0]}-uid')
        self.assertEqual(
            result['ca_configmaps'],
            [domain + '-cnpg-db-ca' for domain in DOMAINS],
        )
        self.assertEqual(set(result['legacy_statefulsets'].values()), {'absent'})
        self.assertEqual(result['nats_profile'], 'standalone')
        self.assertFalse(result['siem_active'])
        self.assertFalse(result['activation_performed'])
        self.assertFalse(result['operator_installed'])
        self.assertFalse(result['cluster_mutated'])
        self.assertFalse(result['marker_written'])
        self.assertFalse(result['restore_performed'])
        self.assertFalse(result['fallback_performed'])
        self.assertTrue(fixture.calls)
        for args, kwargs in fixture.calls:
            self.assertEqual(args[0], 'get')
            self.assertNotIn('stdin', kwargs)
        serialized = json.dumps(result)
        self.assertNotIn(PUBLIC_CA, serialized)
        self.assertNotIn(SECRET, serialized)

    def test_absent_marker_and_explicit_stage_only_interface(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        fixture = GuardFixture()
        with self.assertRaises(runtime.CnpgRuntimeError):
            runtime.guard_activated_cluster(root, kubectl=fixture.kubectl)
        self.assertEqual(fixture.calls, [])

        stage_fixture = GuardFixture(stage_profile())
        result = runtime.guard_activated_cluster(
            root,
            kubectl=stage_fixture.kubectl,
            stage_only=True,
            stage_only_postgres_image=POSTGRES,
            stage_only_operator_image=OPERATOR,
        )
        self.assertFalse(result['active_marker'])
        self.assertTrue(result['stage_only'])

        (root / active.MARKER_NAME).write_text('{}', encoding='utf-8')
        with self.assertRaises(runtime.CnpgRuntimeError):
            runtime.guard_activated_cluster(
                root,
                kubectl=stage_fixture.kubectl,
                stage_only=True,
                stage_only_postgres_image=POSTGRES,
                stage_only_operator_image=OPERATOR,
            )

    def test_wrong_operator_identity_image_or_readiness_rejected(self):
        def wrong_name(fixture):
            fixture.operator['metadata']['name'] = 'other-operator'

        def wrong_namespace(fixture):
            fixture.operator['metadata']['namespace'] = 'vault-chat'

        def wrong_image(fixture):
            fixture.operator['spec']['template']['spec']['containers'][0]['image'] = OPERATOR_ALT

        def wrong_container(fixture):
            fixture.operator['spec']['template']['spec']['containers'][0]['name'] = 'other'

        def wrong_replicas(fixture):
            fixture.operator['spec']['replicas'] = 2

        def not_ready(fixture):
            fixture.operator['status']['readyReplicas'] = 0

        def unavailable(fixture):
            fixture.operator['status']['availableReplicas'] = 0

        def deleting(fixture):
            fixture.operator['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def wrong_label(fixture):
            fixture.operator['spec']['template']['metadata']['labels'] = {
                'app.kubernetes.io/name': 'not-cnpg',
            }

        def false_condition(fixture):
            fixture.operator['status']['conditions'] = [
                {'type': 'Available', 'status': 'False'},
            ]

        for mutate in (
            wrong_name, wrong_namespace, wrong_image, wrong_container,
            wrong_replicas, not_ready, unavailable, deleting, wrong_label,
            false_condition,
        ):
            with self.subTest(mutate=mutate.__name__):
                self.assert_rejected(mutate)

    def test_cluster_identity_ready_image_and_strict_sync_source_checked(self):
        def first_cluster(fixture):
            return fixture.clusters['auth-postgres-ha']

        def wrong_namespace(fixture):
            first_cluster(fixture)['metadata']['namespace'] = 'vault-chat'

        def wrong_name(fixture):
            first_cluster(fixture)['metadata']['name'] = 'other'

        def wrong_kind(fixture):
            first_cluster(fixture)['kind'] = 'Service'

        def deleting(fixture):
            first_cluster(fixture)['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def wrong_instances(fixture):
            first_cluster(fixture)['spec']['instances'] = 2

        def mismatched_pin(fixture):
            first_cluster(fixture)['spec']['imageName'] = POSTGRES_ALT

        def not_three_ready(fixture):
            first_cluster(fixture)['status']['readyInstances'] = 2

        def not_three_total(fixture):
            first_cluster(fixture)['status']['instances'] = 2

        def sync_number_zero(fixture):
            first_cluster(fixture)['spec']['postgresql']['synchronous']['number'] = 0

        def sync_method_changed(fixture):
            first_cluster(fixture)['spec']['postgresql']['synchronous']['method'] = 'sync'

        def sync_durability_changed(fixture):
            first_cluster(fixture)['spec']['postgresql']['synchronous']['dataDurability'] = 'preferred'

        def sync_quorum_off(fixture):
            first_cluster(fixture)['spec']['postgresql']['synchronous']['failoverQuorum'] = False

        def sync_extra_field(fixture):
            first_cluster(fixture)['spec']['postgresql']['synchronous']['extra'] = True

        def sync_bool_number(fixture):
            first_cluster(fixture)['spec']['postgresql']['synchronous']['number'] = True

        def pg_hba_changed(fixture):
            first_cluster(fixture)['spec']['postgresql']['pg_hba'] = ['host all all all trust']

        def wrong_storage(fixture):
            first_cluster(fixture)['spec']['storage']['storageClass'] = 'other'

        def wrong_owner(fixture):
            first_cluster(fixture)['spec']['bootstrap']['initdb']['owner'] = 'other'

        def wrong_managed_role(fixture):
            first_cluster(fixture)['spec']['managed']['roles'][0]['name'] = 'other'

        def superuser_enabled(fixture):
            first_cluster(fixture)['spec']['enableSuperuserAccess'] = True

        for mutate in (
            wrong_namespace, wrong_name, wrong_kind, deleting,
            wrong_instances, mismatched_pin, not_three_ready, not_three_total,
            sync_number_zero, sync_method_changed, sync_durability_changed,
            sync_quorum_off, sync_extra_field, sync_bool_number,
            pg_hba_changed, wrong_storage, wrong_owner, wrong_managed_role,
            superuser_enabled,
        ):
            with self.subTest(mutate=mutate.__name__):
                self.assert_rejected(mutate)

    def test_primary_routing_endpoint_slice_and_member_readiness(self):
        def pods(fixture, domain='auth'):
            base = profiles.DOMAIN_PROFILES[domain].base
            return fixture.pods[base]['items']

        def primary(fixture, domain='auth'):
            return next(
                pod for pod in pods(fixture, domain)
                if pod['metadata']['labels']['cnpg.io/instanceRole'] == 'primary'
            )

        def replica(fixture, domain='auth'):
            return next(
                pod for pod in pods(fixture, domain)
                if pod['metadata']['labels']['cnpg.io/instanceRole'] == 'replica'
            )

        def service(fixture):
            return fixture.services['auth-postgres-ha-rw']

        def slices(fixture):
            return fixture.endpoint_slices['auth-postgres-ha-rw']['items'][0]

        def stale_owner_uid(fixture):
            slices(fixture)['metadata']['ownerReferences'][0]['uid'] = 'stale-service-uid'

        def stale_target_uid(fixture):
            slices(fixture)['endpoints'][0]['targetRef']['uid'] = 'stale-pod-uid'

        def stale_target_name(fixture):
            slices(fixture)['endpoints'][0]['targetRef']['name'] = 'old-pod'

        def endpoint_not_ready(fixture):
            slices(fixture)['endpoints'][0]['conditions']['ready'] = False

        def endpoint_terminating(fixture):
            slices(fixture)['endpoints'][0]['conditions']['terminating'] = True

        def endpoint_extra_target(fixture):
            slices(fixture)['endpoints'].append(copy.deepcopy(
                slices(fixture)['endpoints'][0],
            ))

        def service_selector_wrong(fixture):
            service(fixture)['spec']['selector']['cnpg.io/instanceRole'] = 'replica'

        def service_missing(fixture):
            fixture.services.pop('auth-postgres-ha-rw')

        def slice_wrong_service_label(fixture):
            slices(fixture)['metadata']['labels']['kubernetes.io/service-name'] = 'other-rw'

        def replica_not_ready(fixture):
            replica(fixture)['status']['conditions'][1]['status'] = 'False'

        def replica_pending(fixture):
            replica(fixture)['status']['phase'] = 'Pending'

        def replica_deleting(fixture):
            replica(fixture)['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def replica_wrong_image(fixture):
            replica(fixture)['spec']['containers'][0]['image'] = POSTGRES_ALT

        def primary_deleting(fixture):
            primary(fixture)['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def two_primaries(fixture):
            replica(fixture)['metadata']['labels']['cnpg.io/instanceRole'] = 'primary'

        def no_replicas(fixture):
            fixture.pods['auth-postgres-ha']['items'] = [
                primary(fixture),
            ]

        def extra_pod(fixture):
            extra = copy.deepcopy(replica(fixture))
            extra['metadata']['name'] = 'auth-postgres-ha-4'
            extra['metadata']['uid'] = 'extra-uid'
            fixture.pods['auth-postgres-ha']['items'].append(extra)

        for mutate in (
            stale_owner_uid, stale_target_uid, stale_target_name,
            endpoint_not_ready, endpoint_terminating, endpoint_extra_target,
            service_selector_wrong, service_missing, slice_wrong_service_label,
            replica_not_ready, replica_pending, replica_deleting,
            replica_wrong_image, primary_deleting, two_primaries,
            no_replicas, extra_pod,
        ):
            with self.subTest(mutate=mutate.__name__):
                self.assert_rejected(mutate)

    def test_public_ca_configmap_requires_only_own_domain_public_certificate(self):
        def missing_data(fixture):
            fixture.ca_configmaps['auth-cnpg-db-ca'].pop('data')

        def empty_data(fixture):
            fixture.ca_configmaps['auth-cnpg-db-ca']['data'] = {}

        def extra_key(fixture):
            fixture.ca_configmaps['auth-cnpg-db-ca']['data']['ca.key'] = SECRET

        def private_key_value(fixture):
            fixture.ca_configmaps['auth-cnpg-db-ca']['data']['ca.crt'] = (
                '-----BEGIN PRIVATE KEY-----\n' + SECRET
                + '\n-----END PRIVATE KEY-----\n'
            )

        def binary_data(fixture):
            fixture.ca_configmaps['auth-cnpg-db-ca']['binaryData'] = {
                'ca.crt': 'AA==',
            }

        def malformed_cert(fixture):
            fixture.ca_configmaps['auth-cnpg-db-ca']['data']['ca.crt'] = 'not a cert'

        def wrong_namespace(fixture):
            fixture.ca_configmaps['auth-cnpg-db-ca']['metadata']['namespace'] = 'other'

        def wrong_name(fixture):
            fixture.ca_configmaps['auth-cnpg-db-ca']['metadata']['name'] = 'other'

        def deleting(fixture):
            fixture.ca_configmaps['auth-cnpg-db-ca']['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'

        def missing_configmap(fixture):
            fixture.ca_configmaps.pop('auth-cnpg-db-ca')

        for mutate in (
            missing_data, empty_data, extra_key, private_key_value,
            binary_data, malformed_cert, wrong_namespace, wrong_name,
            deleting, missing_configmap,
        ):
            with self.subTest(mutate=mutate.__name__):
                error = self.assert_rejected(mutate)
                self.assertNotIn(SECRET, str(error))
                self.assertNotIn(PUBLIC_CA, str(error))

    def test_old_singleton_statefulsets_must_be_absent_or_zero_with_no_pods(self):
        def statefulset(replicas=0, *, status_replicas=None):
            obj = {
                'apiVersion': 'apps/v1',
                'kind': 'StatefulSet',
                'metadata': {
                    'name': 'auth-postgres',
                    'namespace': 'vault-chat',
                },
                'spec': {'replicas': replicas},
            }
            if status_replicas is not None:
                obj['status'] = {'replicas': status_replicas}
            return obj

        fixture = GuardFixture()
        fixture.legacy_statefulsets['auth-postgres'] = statefulset(0)
        fixture.legacy_pods['auth-postgres']['items'] = []
        result = run_guard(fixture)
        self.assertEqual(result['legacy_statefulsets']['auth-postgres'], 'replicas-zero')

        def replicas_one(fixture):
            fixture.legacy_statefulsets['auth-postgres'] = statefulset(1)

        def missing_replicas(fixture):
            fixture.legacy_statefulsets['auth-postgres'] = statefulset(0)
            fixture.legacy_statefulsets['auth-postgres']['spec'].pop('replicas')

        def status_one(fixture):
            fixture.legacy_statefulsets['auth-postgres'] = statefulset(0, status_replicas=1)

        def zero_but_old_pod(fixture):
            fixture.legacy_statefulsets['auth-postgres'] = statefulset(0)
            fixture.legacy_pods['auth-postgres']['items'] = [{
                'apiVersion': 'v1', 'kind': 'Pod',
                'metadata': {'name': 'auth-postgres-0', 'namespace': 'vault-chat'},
            }]

        def absent_but_old_pod(fixture):
            fixture.legacy_pods['auth-postgres']['items'] = [{
                'apiVersion': 'v1', 'kind': 'Pod',
                'metadata': {'name': 'auth-postgres-0', 'namespace': 'vault-chat'},
            }]

        def wrong_namespace(fixture):
            fixture.legacy_statefulsets['auth-postgres'] = statefulset(0)
            fixture.legacy_statefulsets['auth-postgres']['metadata']['namespace'] = 'other'

        def wrong_kind(fixture):
            fixture.legacy_statefulsets['auth-postgres'] = statefulset(0)
            fixture.legacy_statefulsets['auth-postgres']['kind'] = 'Deployment'

        for mutate in (
            replicas_one, missing_replicas, status_one, zero_but_old_pod,
            absent_but_old_pod, wrong_namespace, wrong_kind,
        ):
            with self.subTest(mutate=mutate.__name__):
                self.assert_rejected(mutate)

    def test_nats_ha_and_siem_activation_rejected(self):
        def add_item(item):
            def mutate(fixture):
                fixture.nats_siem_inventory.append(item)
            return mutate

        def nats_replicas_two(fixture):
            fixture.nats_siem_inventory[0]['spec']['replicas'] = 2

        def siem_namespace(fixture):
            fixture.siem_namespace = {
                'apiVersion': 'v1',
                'kind': 'Namespace',
                'metadata': {'name': 'vault-siem'},
            }

        nats_ha_statefulset = {
            'apiVersion': 'apps/v1',
            'kind': 'StatefulSet',
            'metadata': {
                'name': 'nats-ha-a', 'namespace': 'vault-chat',
                'labels': {'app': 'nats', 'broker': 'nats-ha'},
            },
            'spec': {'replicas': 1},
        }
        nats_ha_service = {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': 'nats', 'namespace': 'vault-chat'},
            'spec': {'selector': {'app': 'nats', 'broker': 'nats-ha'}},
        }
        nats_ha_config = {
            'apiVersion': 'v1',
            'kind': 'ConfigMap',
            'metadata': {'name': 'nats-ha-config', 'namespace': 'vault-chat'},
        }
        siem_collector = {
            'apiVersion': 'apps/v1',
            'kind': 'DaemonSet',
            'metadata': {
                'name': 'vault-siem-collector',
                'namespace': 'vault-chat',
            },
        }
        siem_opensearch = {
            'apiVersion': 'apps/v1',
            'kind': 'StatefulSet',
            'metadata': {'name': 'opensearch', 'namespace': 'vault-siem'},
        }
        for mutate in (
            nats_replicas_two, siem_namespace,
            add_item(nats_ha_statefulset), add_item(nats_ha_service),
            add_item(nats_ha_config), add_item(siem_collector),
            add_item(siem_opensearch),
        ):
            with self.subTest(mutate=getattr(mutate, '__name__', 'item')):
                self.assert_rejected(mutate)

    def test_unavailable_or_malformed_observations_fail_closed(self):
        fixture = GuardFixture()
        fixture.fail_when = lambda args, namespace: args[:2] == (
            'get', 'deployment',
        )
        with self.assertRaises(runtime.CnpgRuntimeError) as raised:
            run_guard(fixture)
        self.assertNotIn(SECRET, str(raised.exception))
        for args, _ in fixture.calls:
            self.assertEqual(args[0], 'get')

        for override in (
            lambda args, namespace: '{',
            lambda args, namespace: '{"apiVersion":"v1","kind":"Deployment",'
            '"kind":"Deployment","metadata":{"name":"x"}}',
            lambda args, namespace: '[]',
            lambda args, namespace: b'\xff\xfe',
            lambda args, namespace: 'x' * (runtime.MAX_OBSERVATION_BYTES + 1),
        ):
            fixture = GuardFixture()
            fixture.override = lambda args, namespace, override=override: (
                override(args, namespace)
                if args[:2] == ('get', 'deployment') else None
            )
            with self.subTest(override=override):
                with self.assertRaises(runtime.CnpgRuntimeError):
                    run_guard(fixture)
                for args, _ in fixture.calls:
                    self.assertEqual(args[0], 'get')


class PrepareRuntimePlanTests(unittest.TestCase):
    def setUp(self):
        self.profile = active_profile()
        self.fixture = GuardFixture(self.profile)
        self.data, self.app, self.jobs = _FIXTURE.fixture()
        self.events = []
        self.render_calls = []
        self.layers = layer_streams(self.data, self.app, self.jobs)

    def render(self, directory, values):
        layer = Path(directory).name
        self.events.append(('render', layer))
        self.render_calls.append((layer, values, str(directory)))
        return f'# rendered {layer}\n'

    def kubectl(self, *args, **kwargs):
        if args and args[0] == 'get':
            self.events.append(('get', args))
            return self.fixture.kubectl(*args, **kwargs)
        if args == runtime.DRY_RUN_ARGUMENTS:
            self.events.append(('dry-run', args))
            marker = kwargs['stdin'].splitlines()[0].split()[-1]
            return self.layers[marker]
        self.events.append(('unexpected', args))
        raise AssertionError(f'unexpected kubectl call {args}')

    def test_guard_runs_before_source_render_and_dry_run_and_never_writes(self):
        with mock.patch.object(
            active, 'read_active_profile', return_value=self.profile,
        ):
            plan = runtime.prepare_runtime_plan(
                '/synthetic/root',
                kubectl=self.kubectl,
                render=self.render,
                values={'VAULT_IMAGE_TAG': 'synthetic'},
                manifests=Path('/synthetic/vps-manifests'),
            )
        self.assertIn('guard', plan)
        self.assertEqual(plan['guard']['status'], runtime.GUARD_STATUS)
        self.assertEqual(
            [entry[0] for entry in self.render_calls], ['data', 'app', 'jobs'],
        )
        first_after_guard = next(
            index for index, event in enumerate(self.events)
            if event[0] != 'get'
        )
        self.assertTrue(all(
            event[0] == 'get' for event in self.events[:first_after_guard]
        ))
        self.assertGreater(first_after_guard, 0)
        self.assertEqual(
            {event[0] for event in self.events[first_after_guard:]},
            {'render', 'dry-run'},
        )
        self.assertTrue(all(
            args[0] == 'get' for args in (
                event[1] for event in self.events if event[0] == 'get'
            )
        ))
        for layer in runtime.APPLY_LAYERS:
            self.assertFalse(any(x.get('kind') == 'ConfigMap' and x['metadata']['name'] == 'auth-cnpg-db-ca' for x in json.loads(plan['apply'][layer])['items']))
            self.assertNotIn('"kind":"Secret"', plan['apply'][layer])

    def test_failed_guard_prevents_render_dry_run_and_all_mutations(self):
        self.fixture.operator['status']['readyReplicas'] = 0
        with mock.patch.object(
            active, 'read_active_profile', return_value=self.profile,
        ):
            with self.assertRaises(runtime.CnpgRuntimeError):
                runtime.prepare_runtime_plan(
                    '/synthetic/root',
                    kubectl=self.kubectl,
                    render=self.render,
                    values={},
                    manifests=Path('/synthetic/vps-manifests'),
                )
        self.assertEqual(self.render_calls, [])
        self.assertFalse(any(
            event[0] in ('render', 'dry-run', 'unexpected')
            for event in self.events
        ))
        self.assertTrue(all(event[0] == 'get' for event in self.events))


class SourceAndLimitTests(unittest.TestCase):
    def test_module_is_source_only_and_documents_pending_wiring_and_rollback(self):
        source = Path(runtime.__file__).read_text(encoding='utf-8')
        tree = ast.parse(source)
        imports = {
            alias.name.split('.')[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        imports.update(
            node.module.split('.')[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        )
        self.assertTrue(imports.isdisjoint({
            'subprocess', 'socket', 'urllib', 'requests', 'os', 'pathlib',
            'shutil', 'http', 'ssl', 'tempfile', 'pickle', 'yaml',
        }), imports)
        self.assertNotIn('if __name__', source)
        self.assertFalse(any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {'open', 'eval', 'exec', 'compile'}
            for node in ast.walk(tree)
        ))
        for name in (
            'apply', 'delete', 'write_marker', 'activate', 'install_operator',
            'restore', 'rollback',
        ):
            self.assertFalse(hasattr(runtime, name), name)
        for constant in (
            'ACTIVATION_PERFORMED', 'MARKER_WRITTEN', 'OPERATOR_INSTALLED',
            'CLUSTER_MUTATED', 'RESTORE_IMPLEMENTED', 'RESTORE_PERFORMED',
            'FALLBACK_PERFORMED',
        ):
            self.assertFalse(getattr(runtime, constant), constant)
        text = ' '.join(source.lower().split())
        for phrase in (
            'cluster.py',
            'monitoring',
            'restore',
            'rollback',
            'not safe to apply standalone',
            'never apply or overwrite an actual public ca',
            'stage-only is accepted only through the explicit test interface',
            'no pyyaml runtime dependency',
            'standalone nats only',
        ):
            self.assertIn(phrase, text, phrase)
        self.assertEqual(runtime.CnpgRuntimeError, runtime.CNPGRuntimeError)
        for alias, target in (
            ('parse_kubectl_json_stream', 'parse_json_stream'),
            ('parse_dry_run_json', 'parse_json_stream'),
            ('verify_activated_cluster', 'guard_activated_cluster'),
            ('require_activated_cluster', 'guard_activated_cluster'),
            ('prepare_reconciliation_plan', 'prepare_runtime_plan'),
            ('build_and_guard_runtime_plan', 'prepare_runtime_plan'),
            ('build_apply_streams', 'render_apply_streams'),
            ('apply_json_streams', 'render_apply_streams'),
        ):
            self.assertIs(getattr(runtime, alias), getattr(runtime, target))


if __name__ == '__main__':
    unittest.main()
