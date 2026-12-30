"""Focused pure source tests for the four-domain CNPG NetworkPolicy draft."""
from __future__ import annotations

import ast
import copy
import inspect
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.vps import cnpg_network_profile as draft

POD_CIDR = '10.42.0.0/16'
API_CIDR = '10.43.0.1/32'
API_PORT = 443
API_BACKEND_CIDR = '10.0.2.15/32'
API_BACKEND_PORT = 6443


def render(**overrides):
    arguments = {
        'pod_cidr': POD_CIDR,
        'api_cidr': API_CIDR,
        'api_port': API_PORT,
        'api_backend_cidr': API_BACKEND_CIDR,
        'api_backend_port': API_BACKEND_PORT,
    }
    arguments.update(overrides)
    return draft.build_manifests(**arguments)


def items_of(result, kind=None, namespace=None):
    return [
        item for item in result['items']
        if (kind is None or item['kind'] == kind)
        and (namespace is None or item['metadata'].get('namespace') == namespace)
    ]


def policies_by_name(result, namespace):
    return {
        item['metadata']['name']: item
        for item in items_of(result, 'NetworkPolicy', namespace)
    }


def walk_mappings(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from walk_mappings(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_mappings(item)


def app_selector(domain):
    return {
        'matchExpressions': [{
            'key': 'app',
            'operator': 'In',
            'values': [domain, f'{domain}-migrate'],
        }],
    }


class FixedDomainAndShapeTests(unittest.TestCase):
    def test_only_four_fixed_namespaces_have_only_scoped_network_policies(self):
        result = render()
        self.assertEqual(result['apiVersion'], 'v1')
        self.assertEqual(result['kind'], 'List')
        self.assertEqual(draft.DOMAINS, ('auth', 'chat', 'media', 'calls'))
        self.assertEqual(tuple(draft.DOMAIN_PROFILES), draft.DOMAINS)
        self.assertEqual(tuple(draft.DOMAIN_PROFILES), ('auth', 'chat', 'media', 'calls'))
        self.assertEqual(
            tuple(profile.domain for profile in draft.domain_profiles()),
            draft.DOMAINS,
        )
        expected_namespaces = {
            f'vault-cnpg-{domain}' for domain in draft.DOMAINS
        }
        self.assertEqual(
            {item['metadata']['namespace'] for item in result['items']},
            expected_namespaces,
        )
        self.assertNotIn(draft.APP_NAMESPACE, expected_namespaces)
        self.assertNotIn(draft.MONITOR_NAMESPACE, expected_namespaces)
        self.assertNotIn(draft.OPERATOR_NAMESPACE, expected_namespaces)
        self.assertEqual(
            {item['kind'] for item in result['items']}, {'NetworkPolicy'},
        )

        seen = set()
        for profile in draft.DOMAIN_PROFILES.values():
            policies = policies_by_name(result, profile.namespace)
            self.assertEqual(set(policies), {
                f'{profile.domain}-default-deny-ingress',
                f'{profile.domain}-default-deny-egress',
                f'{profile.domain}-peer-ingress',
                f'{profile.domain}-peer-egress',
                f'{profile.domain}-operator-ingress',
                f'{profile.domain}-app-ingress',
                f'{profile.domain}-metrics-ingress',
                f'{profile.domain}-dns-egress',
                f'{profile.domain}-api-egress',
            })
            for name, policy in policies.items():
                self.assertEqual(policy['apiVersion'], 'networking.k8s.io/v1')
                self.assertEqual(policy['kind'], 'NetworkPolicy')
                self.assertEqual(policy['metadata']['namespace'], profile.namespace)
                key = (profile.namespace, name)
                self.assertNotIn(key, seen)
                seen.add(key)
                self.assertEqual(policy['metadata'], {
                    'name': name, 'namespace': profile.namespace,
                })

        self.assertEqual(
            len(items_of(result, 'NetworkPolicy')), 4 * 9,
        )
        for forbidden_kind in (
            'Namespace', 'Cluster', 'Secret', 'Service', 'StatefulSet',
            'Deployment', 'Role', 'RoleBinding', 'ClusterRole',
            'ClusterRoleBinding', 'Backup', 'ScheduledBackup', 'PodMonitor',
            'ServiceMonitor', 'Ingress', 'ConfigMap', 'PersistentVolumeClaim',
        ):
            self.assertEqual(items_of(result, forbidden_kind), [], forbidden_kind)

        with self.assertRaises(TypeError):
            draft.DOMAIN_PROFILES['other'] = draft.DOMAIN_PROFILES['auth']

    def test_default_deny_both_directions_and_single_direction_policy_shape(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            policies = policies_by_name(result, profile.namespace)
            self.assertEqual(
                policies[f'{profile.domain}-default-deny-ingress']['spec'],
                {
                    'podSelector': {},
                    'policyTypes': ['Ingress'],
                    'ingress': [],
                },
            )
            self.assertEqual(
                policies[f'{profile.domain}-default-deny-egress']['spec'],
                {
                    'podSelector': {},
                    'policyTypes': ['Egress'],
                    'egress': [],
                },
            )
            for name, policy in policies.items():
                spec = policy['spec']
                if name.endswith('-ingress'):
                    self.assertEqual(spec['policyTypes'], ['Ingress'], name)
                    self.assertNotIn('egress', spec, name)
                    self.assertIn('ingress', spec, name)
                else:
                    self.assertEqual(spec['policyTypes'], ['Egress'], name)
                    self.assertNotIn('ingress', spec, name)
                    self.assertIn('egress', spec, name)

    def test_all_allow_pod_selectors_match_exact_own_cluster_name(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            policies = policies_by_name(result, profile.namespace)
            for name, policy in policies.items():
                spec = policy['spec']
                if name in (
                    f'{profile.domain}-default-deny-ingress',
                    f'{profile.domain}-default-deny-egress',
                ):
                    self.assertEqual(spec['podSelector'], {})
                    continue
                labels = spec['podSelector']['matchLabels']
                self.assertEqual(labels[draft.CLUSTER_LABEL], profile.base, name)
                if name == f'{profile.domain}-app-ingress':
                    self.assertEqual(labels, {
                        draft.CLUSTER_LABEL: profile.base,
                        draft.INSTANCE_ROLE_LABEL: draft.PRIMARY_INSTANCE_ROLE,
                    })
                else:
                    self.assertEqual(labels, {draft.CLUSTER_LABEL: profile.base})

            serialized = json.dumps(policies, sort_keys=True)
            for other in draft.DOMAIN_PROFILES.values():
                if other == profile:
                    continue
                self.assertNotIn(other.base, serialized)
                self.assertNotIn(f'"{other.domain}"', serialized)


class PolicySemanticsTests(unittest.TestCase):
    def test_same_cluster_peers_only_tcp_5432_and_8000(self):
        result = render()
        expected_ports = [
            {'port': 5432, 'protocol': 'TCP'},
            {'port': 8000, 'protocol': 'TCP'},
        ]
        for profile in draft.DOMAIN_PROFILES.values():
            policies = policies_by_name(result, profile.namespace)
            cluster_selector = {
                'matchLabels': {draft.CLUSTER_LABEL: profile.base},
            }
            ingress = policies[f'{profile.domain}-peer-ingress']['spec']
            self.assertEqual(ingress['podSelector'], cluster_selector)
            self.assertEqual(len(ingress['ingress']), 1)
            rule = ingress['ingress'][0]
            self.assertEqual(rule['from'], [{'podSelector': cluster_selector}])
            self.assertNotIn('namespaceSelector', rule['from'][0])
            self.assertEqual(rule['ports'], expected_ports)

            egress = policies[f'{profile.domain}-peer-egress']['spec']
            self.assertEqual(egress['podSelector'], cluster_selector)
            self.assertEqual(len(egress['egress']), 1)
            rule = egress['egress'][0]
            self.assertEqual(rule['to'], [{'podSelector': cluster_selector}])
            self.assertNotIn('namespaceSelector', rule['to'][0])
            self.assertEqual(rule['ports'], expected_ports)

    def test_operator_ingress_requires_exact_namespace_and_official_pod_label(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            policies = policies_by_name(result, profile.namespace)
            spec = policies[f'{profile.domain}-operator-ingress']['spec']
            self.assertEqual(
                spec['podSelector'],
                {'matchLabels': {draft.CLUSTER_LABEL: profile.base}},
            )
            self.assertEqual(len(spec['ingress']), 1)
            rule = spec['ingress'][0]
            self.assertEqual(rule['from'], [{
                'namespaceSelector': {
                    'matchLabels': {'kubernetes.io/metadata.name': 'cnpg-system'},
                },
                'podSelector': {
                    'matchLabels': {'app.kubernetes.io/name': 'cloudnative-pg'},
                },
            }])
            self.assertEqual(len(rule['from']), 1)
            self.assertEqual(rule['ports'], [
                {'port': 5432, 'protocol': 'TCP'},
                {'port': 8000, 'protocol': 'TCP'},
            ])
        self.assertEqual(items_of(result, 'NetworkPolicy', draft.OPERATOR_NAMESPACE), [])
        self.assertEqual(draft.OPERATOR_NAMESPACE, 'cnpg-system')
        self.assertEqual(draft.OPERATOR_POD_LABEL_KEY, 'app.kubernetes.io/name')
        self.assertEqual(draft.OPERATOR_POD_LABEL_VALUE, 'cloudnative-pg')

    def test_app_ingress_is_own_runtime_and_migration_to_primary_only_tcp_5432(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            policies = policies_by_name(result, profile.namespace)
            spec = policies[f'{profile.domain}-app-ingress']['spec']
            self.assertEqual(spec['podSelector'], {
                'matchLabels': {
                    draft.CLUSTER_LABEL: profile.base,
                    draft.INSTANCE_ROLE_LABEL: draft.PRIMARY_INSTANCE_ROLE,
                },
            })
            self.assertEqual(len(spec['ingress']), 1)
            rule = spec['ingress'][0]
            self.assertEqual(rule['from'], [{
                'namespaceSelector': {
                    'matchLabels': {'kubernetes.io/metadata.name': 'vault-chat'},
                },
                'podSelector': app_selector(profile.domain),
            }])
            self.assertEqual(rule['ports'], [{'port': 5432, 'protocol': 'TCP'}])
            self.assertNotIn('matchLabels', rule['from'][0]['podSelector'])
            self.assertEqual(
                rule['from'][0]['podSelector']['matchExpressions'][0]['values'],
                [profile.domain, f'{profile.domain}-migrate'],
            )
            self.assertNotIn('replica', json.dumps(spec))
            self.assertNotIn('8000', json.dumps(spec))
            self.assertNotIn('9187', json.dumps(spec))

    def test_metrics_ingress_uses_reviewed_monitoring_namespace_and_label_only(self):
        result = render()
        from scripts.monitoring import k3s_workloads
        self.assertEqual(draft.MONITOR_NAMESPACE, k3s_workloads.NAMESPACE)
        self.assertEqual(draft.MONITOR_APP_LABEL, k3s_workloads.APP_LABEL)
        self.assertEqual(draft.MONITOR_NAMESPACE, 'vault-chat-monitoring')
        self.assertEqual(draft.MONITOR_APP_LABEL, 'monitoring')
        self.assertNotEqual(draft.MONITOR_APP_LABEL, 'vault-monitoring')
        for profile in draft.DOMAIN_PROFILES.values():
            policies = policies_by_name(result, profile.namespace)
            spec = policies[f'{profile.domain}-metrics-ingress']['spec']
            self.assertEqual(
                spec['podSelector'],
                {'matchLabels': {draft.CLUSTER_LABEL: profile.base}},
            )
            self.assertEqual(len(spec['ingress']), 1)
            rule = spec['ingress'][0]
            self.assertEqual(rule['from'], [{
                'namespaceSelector': {
                    'matchLabels': {
                        'kubernetes.io/metadata.name': 'vault-chat-monitoring',
                    },
                },
                'podSelector': {'matchLabels': {'app': 'monitoring'}},
            }])
            self.assertEqual(rule['ports'], [{'port': 9187, 'protocol': 'TCP'}])

    def test_dns_egress_is_exact_kube_dns_udp_and_tcp_53(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            policies = policies_by_name(result, profile.namespace)
            spec = policies[f'{profile.domain}-dns-egress']['spec']
            self.assertEqual(
                spec['podSelector'],
                {'matchLabels': {draft.CLUSTER_LABEL: profile.base}},
            )
            self.assertEqual(len(spec['egress']), 1)
            rule = spec['egress'][0]
            self.assertEqual(rule['to'], [{
                'namespaceSelector': {
                    'matchLabels': {'kubernetes.io/metadata.name': 'kube-system'},
                },
                'podSelector': {'matchLabels': {'k8s-app': 'kube-dns'}},
            }])
            self.assertEqual(rule['ports'], [
                {'port': 53, 'protocol': 'UDP'},
                {'port': 53, 'protocol': 'TCP'},
            ])

    def test_api_egress_is_exact_private_service_and_backend_slashes(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            policies = policies_by_name(result, profile.namespace)
            spec = policies[f'{profile.domain}-api-egress']['spec']
            self.assertEqual(
                spec['podSelector'],
                {'matchLabels': {draft.CLUSTER_LABEL: profile.base}},
            )
            self.assertEqual(spec['egress'], [
                {
                    'to': [{'ipBlock': {'cidr': API_CIDR}}],
                    'ports': [{'port': API_PORT, 'protocol': 'TCP'}],
                },
                {
                    'to': [{'ipBlock': {'cidr': API_BACKEND_CIDR}}],
                    'ports': [{'port': API_BACKEND_PORT, 'protocol': 'TCP'}],
                },
            ])
        for mapping in walk_mappings(result):
            if isinstance(mapping.get('ipBlock'), dict):
                self.assertIn(
                    mapping['ipBlock']['cidr'], (API_CIDR, API_BACKEND_CIDR),
                )
        serialized = json.dumps(result, sort_keys=True)
        for forbidden in (
            '0.0.0.0/0', '::/0', '0.0.0.0/8', '10.0.0.0/8',
            '172.16.0.0/12', '192.168.0.0/16', '203.0.113.0/24',
        ):
            self.assertNotIn(forbidden, serialized)

    def test_no_secrets_credentials_or_workload_changes_are_rendered(self):
        result = render()
        forbidden_keys = {
            'data', 'stringData', 'value', 'valueFrom', 'secret', 'secretName',
            'password', 'token', 'username', 'env', 'volumeMounts', 'volumes',
            'grants', 'tls', 'url', 'backup', 'superuser', 'image', 'args',
            'containers', 'initContainers',
        }
        for mapping in walk_mappings(result):
            self.assertTrue(forbidden_keys.isdisjoint(mapping), mapping)
        self.assertEqual(items_of(result, 'Secret'), [])
        self.assertEqual(items_of(result, 'StatefulSet'), [])
        self.assertEqual(items_of(result, 'Cluster'), [])


class OptInPolicyTests(unittest.TestCase):
    def test_app_egress_is_separate_and_only_to_matching_cluster_primary(self):
        main = render()
        self.assertEqual(items_of(main, 'NetworkPolicy', draft.APP_NAMESPACE), [])
        result = draft.build_app_egress()
        self.assertEqual(result['apiVersion'], 'v1')
        self.assertEqual(result['kind'], 'List')
        self.assertEqual({item['kind'] for item in result['items']}, {'NetworkPolicy'})
        self.assertEqual(len(result['items']), 4)
        for profile, policy in zip(
            draft.DOMAIN_PROFILES.values(), result['items'],
        ):
            self.assertEqual(policy['metadata'], {
                'name': f'{profile.domain}-cnpg-egress',
                'namespace': 'vault-chat',
            })
            spec = policy['spec']
            self.assertEqual(spec['podSelector'], app_selector(profile.domain))
            self.assertEqual(spec['policyTypes'], ['Egress'])
            self.assertNotIn('ingress', spec)
            self.assertEqual(spec['egress'], [{
                'to': [{
                    'namespaceSelector': {
                        'matchLabels': {
                            'kubernetes.io/metadata.name': profile.namespace,
                        },
                    },
                    'podSelector': {
                        'matchLabels': {
                            draft.CLUSTER_LABEL: profile.base,
                            draft.INSTANCE_ROLE_LABEL: 'primary',
                        },
                    },
                }],
                'ports': [{'port': 5432, 'protocol': 'TCP'}],
            }])
            serialized = json.dumps(policy, sort_keys=True)
            for other in draft.DOMAIN_PROFILES.values():
                if other != profile:
                    self.assertNotIn(other.base, serialized)
                    self.assertNotIn(other.namespace, serialized)
            self.assertNotIn('8000', serialized)
            self.assertNotIn('9187', serialized)

    def test_monitor_egress_is_separate_and_only_to_exact_clusters_9187(self):
        main = render()
        self.assertEqual(
            items_of(main, 'NetworkPolicy', draft.MONITOR_NAMESPACE), [],
        )
        result = draft.build_monitor_egress()
        self.assertEqual(result['apiVersion'], 'v1')
        self.assertEqual(result['kind'], 'List')
        self.assertEqual(len(result['items']), 1)
        policy = result['items'][0]
        self.assertEqual(policy['metadata'], {
            'name': 'cnpg-metrics-egress',
            'namespace': 'vault-chat-monitoring',
        })
        spec = policy['spec']
        self.assertEqual(spec['podSelector'], {
            'matchLabels': {'app': 'monitoring'},
        })
        self.assertEqual(spec['policyTypes'], ['Egress'])
        self.assertNotIn('ingress', spec)
        self.assertEqual(len(spec['egress']), 1)
        rule = spec['egress'][0]
        self.assertEqual(rule['ports'], [{'port': 9187, 'protocol': 'TCP'}])
        self.assertEqual(rule['to'], [{
            'namespaceSelector': {
                'matchLabels': {
                    'kubernetes.io/metadata.name': profile.namespace,
                },
            },
            'podSelector': {
                'matchLabels': {draft.CLUSTER_LABEL: profile.base},
            },
        } for profile in draft.DOMAIN_PROFILES.values()])
        serialized = json.dumps(policy, sort_keys=True)
        self.assertNotIn('5432', serialized)
        self.assertNotIn('8000', serialized)
        self.assertNotIn('ipBlock', serialized)


class InputValidationTests(unittest.TestCase):
    def test_interface_is_explicit_keyword_only_and_has_no_credential_inputs(self):
        parameters = inspect.signature(draft.build_manifests).parameters
        self.assertEqual(tuple(parameters), (
            'pod_cidr', 'api_cidr', 'api_port',
            'api_backend_cidr', 'api_backend_port',
        ))
        for name, parameter in parameters.items():
            self.assertEqual(parameter.kind, inspect.Parameter.KEYWORD_ONLY, name)
            self.assertIs(parameter.default, inspect.Parameter.empty, name)
            self.assertNotIn('password', name.lower())
            self.assertNotIn('secret', name.lower())
            self.assertNotIn('token', name.lower())
        with self.assertRaises(TypeError):
            draft.build_manifests()
        with self.assertRaises(TypeError):
            draft.build_manifests(
                POD_CIDR, API_CIDR, API_PORT, API_BACKEND_CIDR, API_BACKEND_PORT,
            )
        for overrides in (
            {'image': 'postgres:16'},
            {'operator_namespace': 'other'},
            {'operator_selector': {'app': 'operator'}},
            {'monitor_namespace': 'other'},
            {'monitor_label': {'app': 'vault-monitoring'}},
            {'dcs_backend_observation': {}},
            {'secrets': {}},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(TypeError):
                    render(**overrides)

    def test_pod_cidr_must_be_bounded_private_and_canonical(self):
        for invalid in (
            None, '', False, 1, [], '0.0.0.0/0', '10.0.0.0/8',
            '10.42.0.1/16', '127.0.0.1/32', '169.254.0.0/16',
            '203.0.113.0/24', '172.18.0.0/28', '172.18.0.0/25',
            '10.42.0.0/16\n', 'not-a-cidr', 'fd00::/64',
        ):
            with self.subTest(pod_cidr=invalid):
                with self.assertRaises(draft.CnpgNetworkProfileError):
                    render(pod_cidr=invalid)
        for valid in (
            '10.42.0.0/16', '172.18.0.0/20', '192.168.10.0/24',
        ):
            with self.subTest(pod_cidr=valid):
                self.assertEqual(
                    {item['metadata']['namespace'] for item in render(pod_cidr=valid)['items']},
                    {f'vault-cnpg-{domain}' for domain in draft.DOMAINS},
                )

    def test_api_and_backend_cidrs_must_be_private_exact_slashes(self):
        invalid_cidrs = (
            None, '', False, 1, [], '0.0.0.0/0', '10.0.0.0/8',
            '10.43.0.0/24', '10.43.0.1/24', '10.42.0.1/16',
            '127.0.0.1/32', '169.254.0.1/32', '100.64.0.1/32',
            '192.0.2.1/32', '203.0.113.10/32', '11.0.0.1/32',
            '10.43.0.1/32\n', 'not-a-cidr', 'fd00::1/128',
        )
        for field in ('api_cidr', 'api_backend_cidr'):
            for invalid in invalid_cidrs:
                with self.subTest(field=field, cidr=invalid):
                    with self.assertRaises(draft.CnpgNetworkProfileError):
                        render(**{field: invalid})
        with self.assertRaises(draft.CnpgNetworkProfileError):
            render(api_backend_cidr=API_CIDR)
        with self.assertRaises(draft.CnpgNetworkProfileError):
            render(api_cidr='10.42.0.17/32')
        with self.assertRaises(draft.CnpgNetworkProfileError):
            render(api_backend_cidr='10.42.0.18/32')

    def test_ports_must_be_explicit_integer_tcp_ports(self):
        for field in ('api_port', 'api_backend_port'):
            for invalid in (None, True, False, '443', 0, -1, 65536, 443.0, []):
                with self.subTest(field=field, port=invalid):
                    with self.assertRaises(draft.CnpgNetworkProfileError):
                        render(**{field: invalid})
        boundary = render(api_port=1, api_backend_port=65535)
        for profile in draft.DOMAIN_PROFILES.values():
            policy = policies_by_name(boundary, profile.namespace)[
                f'{profile.domain}-api-egress'
            ]
            self.assertEqual(policy['spec']['egress'][0]['ports'], [
                {'port': 1, 'protocol': 'TCP'},
            ])
            self.assertEqual(policy['spec']['egress'][1]['ports'], [
                {'port': 65535, 'protocol': 'TCP'},
            ])

    def test_other_private_k3s_verified_values_render_exactly(self):
        rendered = render(
            pod_cidr='172.18.0.0/16',
            api_cidr='192.168.1.1/32',
            api_port=6443,
            api_backend_cidr='172.16.0.2/32',
            api_backend_port=443,
        )
        for profile in draft.DOMAIN_PROFILES.values():
            policy = policies_by_name(rendered, profile.namespace)[
                f'{profile.domain}-api-egress'
            ]
            self.assertEqual(policy['spec']['egress'], [
                {
                    'to': [{'ipBlock': {'cidr': '192.168.1.1/32'}}],
                    'ports': [{'port': 6443, 'protocol': 'TCP'}],
                },
                {
                    'to': [{'ipBlock': {'cidr': '172.16.0.2/32'}}],
                    'ports': [{'port': 443, 'protocol': 'TCP'}],
                },
            ])


class DeterminismAndDocumentationTests(unittest.TestCase):
    def test_rendering_is_deterministic_serializable_and_side_effect_free(self):
        first = render()
        second = render()
        self.assertEqual(first, second)
        self.assertEqual(json.loads(json.dumps(first)), first)
        snapshot = copy.deepcopy(first)
        self.assertEqual(first, snapshot)
        first['items'][0]['metadata']['name'] = 'tampered'
        self.assertNotEqual(first, snapshot)
        self.assertEqual(render(), snapshot)
        self.assertEqual(draft.build_app_egress(), draft.build_app_egress())
        self.assertEqual(draft.build_monitor_egress(), draft.build_monitor_egress())

        source = Path(draft.__file__).read_text(encoding='utf-8')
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
            'subprocess', 'socket', 'urllib', 'requests', 'pathlib', 'os',
            'shutil', 'http', 'ssl', 'pathlib2', 'sys',
        }), imports)
        self.assertFalse(any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {'open', 'eval', 'exec', 'compile'}
            for node in ast.walk(tree)
        ))
        self.assertNotIn('if __name__', source)
        self.assertIn(draft.DRAFT_STATUS, source)
        self.assertIn('not safe to deploy standalone', draft.build_manifests.__doc__)
        self.assertIn('isolated draft', draft.build_manifests.__doc__)

    def test_official_docs_and_pending_acceptance_are_explicit(self):
        self.assertEqual(draft.DOCS_URLS, (
            'https://cloudnative-pg.io/documentation/1.31/networking/',
            'https://cloudnative-pg.io/documentation/1.31/security/',
            'https://cloudnative-pg.io/documentation/1.31/monitoring/',
        ))
        module_text = Path(draft.__file__).read_text(encoding='utf-8')
        for url in draft.DOCS_URLS:
            self.assertIn(url, module_text)
        self.assertEqual(draft.DRAFT_STATUS, 'isolated draft; not safe to deploy standalone')
        for phrase in (
            'isolated draft', 'not safe to deploy standalone', 'pending acceptance',
            'NetworkPolicy', 'TLS', 'roles/migrations', 'failover', 'SIEM',
            'backup/restore', 'real CNI', 'additive', 'operator namespace egress',
            'webhook API server', 'superuser', 'backup client',
        ):
            self.assertIn(phrase, module_text, phrase)
        for item in (
            'real CNI enforcement', 'operator live label verification',
            'roles/migrations', 'TLS', 'failover', 'SIEM', 'backup/restore',
            'future separately scoped backup client and operator namespace egress',
            'future webhook API server access',
        ):
            self.assertIn(item, draft.PENDING_ACCEPTANCE)


if __name__ == '__main__':
    unittest.main()


class LiveApiBackendTests(unittest.TestCase):
    def observations(self):
        # Pure fixtures only, no network connection; a routable /32 simulates
        # the observed K3s single-host node address.
        address = '93.184.216.34'
        nodes = {'kind': 'List', 'items': [{'kind': 'Node',
            'metadata': {'name': 'vault-chat', 'uid': 'node-uid'},
            'spec': {'podCIDR': '10.42.0.0/24'},
            'status': {'conditions': [{'type': 'Ready', 'status': 'True'}],
                'addresses': [{'type': 'InternalIP', 'address': address}]}}]}
        service = {'kind': 'Service', 'metadata': {'name': 'kubernetes', 'namespace': 'default', 'uid': 'service-uid'},
            'spec': {'type': 'ClusterIP', 'clusterIP': '10.43.0.1',
                'ports': [{'name': 'https', 'port': 443, 'protocol': 'TCP', 'targetPort': 6443}]}}
        ports = [{'name': 'https', 'port': 6443, 'protocol': 'TCP'}]
        endpoints = {'kind': 'Endpoints', 'metadata': {'name': 'kubernetes', 'namespace': 'default', 'uid': 'ep-uid'},
            'subsets': [{'ports': ports, 'addresses': [{'ip': address}]}]}
        slices = {'kind': 'List', 'items': [{'kind': 'EndpointSlice',
            'metadata': {'namespace': 'default', 'uid': 'slice-uid', 'labels': {'kubernetes.io/service-name': 'kubernetes'}},
            'addressType': 'IPv4', 'ports': [dict(ports[0])],
            'endpoints': [{'addresses': [address], 'conditions': {'ready': True}}]}]}
        return {'nodes': nodes, 'service': service, 'endpoints': endpoints, 'endpoint_slices': slices}

    def test_exact_observed_public_node_api_backend_only(self):
        observed = self.observations()
        result = draft.build_manifests_from_cluster_observations(**observed)
        for domain in draft.DOMAINS:
            policy = next(x for x in result['items'] if x['metadata']['name'] == domain + '-api-egress')
            rendered = policy['spec']['egress']
            self.assertIn({'to': [{'ipBlock': {'cidr': '93.184.216.34/32'}}],
                           'ports': [{'protocol': 'TCP', 'port': 6443}]}, rendered)
            self.assertNotIn('0.0.0.0/0', str(rendered))

    def test_disagreeing_or_unready_observations_refused(self):
        for case in ('other-node', 'wrong-slice', 'extra-slice', 'not-ready', 'wrong-port', 'wrong-namespace', 'extra-backend'):
            with self.subTest(case=case):
                obs = self.observations()
                node = obs['nodes']['items'][0]
                sl = obs['endpoint_slices']['items'][0]
                if case == 'other-node':
                    node['status']['addresses'][0]['address'] = '8.8.8.8'
                elif case == 'wrong-slice':
                    sl['endpoints'][0]['addresses'] = ['8.8.8.8']
                elif case == 'extra-slice':
                    obs['endpoint_slices']['items'].append(sl)
                elif case == 'not-ready':
                    sl['endpoints'][0]['conditions']['ready'] = False
                elif case == 'wrong-port':
                    sl['ports'][0]['port'] = 9999
                elif case == 'wrong-namespace':
                    sl['metadata']['namespace'] = 'other'
                else:
                    obs['endpoints']['subsets'][0]['addresses'].append({'ip': '8.8.8.8'})
                with self.assertRaises(draft.CnpgNetworkProfileError):
                    draft.build_manifests_from_cluster_observations(**obs)
