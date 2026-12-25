"""Source-only synthetic tests for the four-domain Patroni profile draft."""
from __future__ import annotations

import copy
import inspect
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.vps import patroni_four_profile as draft

IMAGE = 'registry.example.invalid/vault-chat/patroni:verified@sha256:' + 'a' * 64
POD_CIDR = '10.42.0.0/16'
DCS_CIDR = '10.43.0.1/32'
DCS_PORT = 443
DCS_BACKEND_CIDR = '10.0.2.15/32'
DCS_BACKEND_PORT = 6443


def render(**overrides):
    arguments = {
        'image': IMAGE,
        'pod_cidr': POD_CIDR,
        'dcs_cidr': DCS_CIDR,
        'dcs_port': DCS_PORT,
        'dcs_backend_cidr': DCS_BACKEND_CIDR,
        'dcs_backend_port': DCS_BACKEND_PORT,
    }
    arguments.update(overrides)
    return draft.build_manifests(**arguments)


def items_of(result, kind, namespace=None):
    return [
        item for item in result['items']
        if item['kind'] == kind
        and (namespace is None or item['metadata'].get('namespace') == namespace)
    ]


def one(result, kind, namespace):
    found = items_of(result, kind, namespace)
    assert len(found) == 1, (kind, namespace, len(found))
    return found[0]


def config_of(result, profile):
    config_map = one(result, 'ConfigMap', profile.namespace)
    return json.loads(config_map['data']['patroni.yml'])


def walk_mappings(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from walk_mappings(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_mappings(item)


class FixedDomainTests(unittest.TestCase):
    def test_exactly_four_fixed_domains_are_independent_and_uniquely_named(self):
        result = render()
        self.assertEqual(result['apiVersion'], 'v1')
        self.assertEqual(result['kind'], 'List')
        self.assertEqual(tuple(draft.DOMAIN_PROFILES), draft.DOMAINS)
        self.assertEqual(tuple(draft.DOMAIN_PROFILES), ('auth', 'chat', 'media', 'calls'))
        namespaces = items_of(result, 'Namespace')
        self.assertEqual(
            {item['metadata']['name'] for item in namespaces},
            {profile.namespace for profile in draft.DOMAIN_PROFILES.values()},
        )
        self.assertEqual(len(namespaces), 4)
        self.assertNotIn(draft.APP_NAMESPACE, {item['metadata']['name'] for item in namespaces})
        for attribute in ('namespace', 'base', 'rbac_name', 'secret_name', 'database', 'owner',
                          'runtime', 'superuser', 'replication', 'rewind'):
            values = [getattr(profile, attribute) for profile in draft.DOMAIN_PROFILES.values()]
            self.assertEqual(len(set(values)), 4, attribute)
        for profile in draft.DOMAIN_PROFILES.values():
            namespaced = [
                item for item in result['items']
                if item['kind'] != 'Namespace'
            ]
            self.assertTrue(all(item['metadata'].get('namespace') in
                                {p.namespace for p in draft.DOMAIN_PROFILES.values()}
                                for item in namespaced))
            for kind in ('ServiceAccount', 'Role', 'RoleBinding', 'ConfigMap', 'StatefulSet',
                         'Service', 'NetworkPolicy', 'PodDisruptionBudget'):
                self.assertTrue(items_of(result, kind, profile.namespace), (profile.domain, kind))
        seen = set()
        for item in result['items']:
            if item['kind'] == 'Namespace':
                continue
            key = (item['kind'], item['metadata']['namespace'], item['metadata']['name'])
            self.assertNotIn(key, seen)
            seen.add(key)


class WorkloadTests(unittest.TestCase):
    def test_each_domain_has_strict_sync_three_replicas_and_soft_anti_affinity(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            statefulset = one(result, 'StatefulSet', profile.namespace)
            self.assertEqual(statefulset['metadata']['name'], profile.base)
            self.assertEqual(statefulset['spec']['replicas'], 3)
            self.assertEqual(statefulset['spec']['podManagementPolicy'], 'Parallel')
            self.assertEqual(statefulset['spec']['serviceName'], profile.peer_service)
            self.assertEqual(
                statefulset['spec']['persistentVolumeClaimRetentionPolicy'],
                {'whenDeleted': 'Retain', 'whenScaled': 'Retain'},
            )
            pvc = statefulset['spec']['volumeClaimTemplates']
            self.assertEqual(len(pvc), 1)
            self.assertEqual(pvc[0]['metadata']['name'], 'data')
            self.assertEqual(pvc[0]['spec']['storageClassName'], 'vault-retain')
            self.assertEqual(pvc[0]['spec']['accessModes'], ['ReadWriteOnce'])
            self.assertEqual(pvc[0]['spec']['resources']['requests']['storage'], '1Gi')
            self.assertNotIn('requiredDuringSchedulingIgnoredDuringExecution',
                             statefulset['spec']['template']['spec'].get('affinity', {})
                             .get('podAntiAffinity', {}))
            preferred = statefulset['spec']['template']['spec']['affinity']['podAntiAffinity'][
                'preferredDuringSchedulingIgnoredDuringExecution']
            self.assertEqual(len(preferred), 1)
            self.assertEqual(preferred[0]['weight'], 100)
            self.assertEqual(preferred[0]['podAffinityTerm']['topologyKey'],
                             'kubernetes.io/hostname')
            self.assertEqual(preferred[0]['podAffinityTerm']['labelSelector']['matchLabels'],
                             {'application': 'patroni', 'cluster-name': profile.base})
            pod = statefulset['spec']['template']['spec']
            self.assertEqual(pod['serviceAccountName'], profile.service_account)
            self.assertTrue(pod['automountServiceAccountToken'])
            self.assertFalse(pod['enableServiceLinks'])
            self.assertEqual(pod['securityContext']['runAsUser'], 70)
            self.assertEqual(pod['securityContext']['seccompProfile'], {'type': 'RuntimeDefault'})
            container = pod['containers'][0]
            self.assertEqual(container['image'], IMAGE)
            self.assertEqual(container['ports'], [
                {'name': 'postgresql', 'containerPort': 5432, 'protocol': 'TCP'},
            ])
            self.assertFalse(container['securityContext']['allowPrivilegeEscalation'])
            self.assertTrue(container['securityContext']['readOnlyRootFilesystem'])
            self.assertEqual(container['securityContext']['capabilities'], {'drop': ['ALL']})
            mounts = {mount['name']: mount for mount in container['volumeMounts']}
            self.assertEqual(mounts['config']['mountPath'], '/etc/patroni/patroni.yml')
            self.assertTrue(mounts['config']['readOnly'])
            config = config_of(result, profile)
            dcs = config['bootstrap']['dcs']
            self.assertTrue(dcs['synchronous_mode'])
            self.assertTrue(dcs['synchronous_mode_strict'])
            self.assertEqual(dcs['synchronous_node_count'], 1)
            self.assertEqual(config['scope'], profile.base)
            self.assertEqual(config['kubernetes']['namespace'], profile.namespace)
            self.assertEqual(config['kubernetes']['labels'], {'application': 'patroni'})
            self.assertEqual(config['postgresql']['data_dir'], '/var/lib/postgresql/data/pgdata')

    def test_no_host_networking_privilege_or_secret_objects_in_output(self):
        result = render()
        for mapping in walk_mappings(result):
            for forbidden in ('hostNetwork', 'hostPID', 'hostIPC', 'hostPort', 'nodePort',
                              'externalIPs', 'stringData'):
                self.assertNotIn(forbidden, mapping)
            if 'type' in mapping and isinstance(mapping['type'], str):
                self.assertNotIn(mapping['type'], ('NodePort', 'LoadBalancer', 'ExternalName'))
        self.assertEqual(items_of(result, 'Secret'), [])
        self.assertEqual(items_of(result, 'Ingress'), [])


class ServiceAndRbacTests(unittest.TestCase):
    def test_primary_service_is_selectorless_and_no_rest_or_public_endpoint_exists(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            # There is one peer Service and one primary Service; find by name.
            services = {item['metadata']['name']: item
                        for item in items_of(result, 'Service', profile.namespace)}
            self.assertEqual(set(services), {profile.base, profile.peer_service})
            primary = services[profile.base]
            self.assertEqual(primary['spec']['type'], 'ClusterIP')
            self.assertNotIn('selector', primary['spec'])
            self.assertEqual(primary['spec']['ports'], [
                {'name': 'postgresql', 'port': 5432, 'targetPort': 5432, 'protocol': 'TCP'},
            ])
            peer = services[profile.peer_service]
            self.assertEqual(peer['spec']['clusterIP'], 'None')
            self.assertTrue(peer['spec']['publishNotReadyAddresses'])
            self.assertEqual(peer['spec']['selector'], {
                'application': 'patroni', 'cluster-name': profile.base,
            })
            self.assertEqual(peer['spec']['ports'], [
                {'name': 'postgresql', 'port': 5432, 'targetPort': 5432, 'protocol': 'TCP'},
            ])
            for service in services.values():
                self.assertNotIn(8008, [port['port'] for port in service['spec']['ports']])
                self.assertEqual(service['spec'].get('type', 'ClusterIP'), 'ClusterIP')

    def test_dcs_rbac_is_namespaced_minimal_and_never_grants_secret_access(self):
        result = render()
        self.assertEqual(items_of(result, 'ClusterRole'), [])
        self.assertEqual(items_of(result, 'ClusterRoleBinding'), [])
        for profile in draft.DOMAIN_PROFILES.values():
            role = one(result, 'Role', profile.namespace)
            binding = one(result, 'RoleBinding', profile.namespace)
            account = one(result, 'ServiceAccount', profile.namespace)
            self.assertEqual(role['metadata']['name'], profile.rbac_name)
            self.assertEqual(binding['metadata']['name'], profile.rbac_name)
            self.assertEqual(account['metadata']['name'], profile.service_account)
            self.assertEqual(binding['roleRef'], {
                'apiGroup': 'rbac.authorization.k8s.io',
                'kind': 'Role',
                'name': profile.rbac_name,
            })
            self.assertEqual(binding['subjects'], [{
                'kind': 'ServiceAccount',
                'name': profile.service_account,
                'namespace': profile.namespace,
            }])
            resources = {resource for rule in role['rules'] for resource in rule['resources']}
            self.assertEqual(resources, {'endpoints', 'pods', 'configmaps'})
            self.assertNotIn('secrets', resources)
            self.assertNotIn('*', resources)
            self.assertNotIn('*', [verb for rule in role['rules'] for verb in rule['verbs']])
            for rule in role['rules']:
                self.assertEqual(rule['apiGroups'], [''])
            for flow in ('escalate', 'bind', 'impersonate'):
                self.assertNotIn(flow, [verb for rule in role['rules'] for verb in rule['verbs']])


class PolicyAndCredentialTests(unittest.TestCase):
    def test_policies_are_bidirectional_default_deny_with_least_privilege_peers(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            policies = {
                item['metadata']['name']: item
                for item in items_of(result, 'NetworkPolicy', profile.namespace)
            }
            self.assertEqual(set(policies), {
                f'{profile.domain}-default-deny-ingress',
                f'{profile.domain}-default-deny-egress',
                f'{profile.domain}-peer-ingress',
                f'{profile.domain}-app-ingress',
                f'{profile.domain}-peer-egress',
                f'{profile.domain}-dns-egress',
                f'{profile.domain}-dcs-egress',
            })
            for name, policy in policies.items():
                self.assertEqual(len(policy['spec']['policyTypes']), 1, name)
                if name.endswith('ingress') or name.endswith('app-ingress'):
                    self.assertEqual(policy['spec']['policyTypes'], ['Ingress'], name)
                    self.assertNotIn('egress', policy['spec'])
                else:
                    self.assertEqual(policy['spec']['policyTypes'], ['Egress'], name)
                    self.assertNotIn('ingress', policy['spec'])
            self.assertEqual(policies[f'{profile.domain}-default-deny-ingress']['spec'], {
                'podSelector': {}, 'policyTypes': ['Ingress'], 'ingress': [],
            })
            self.assertEqual(policies[f'{profile.domain}-default-deny-egress']['spec'], {
                'podSelector': {}, 'policyTypes': ['Egress'], 'egress': [],
            })
            peer_ingress = policies[f'{profile.domain}-peer-ingress']['spec']['ingress'][0]
            self.assertEqual(peer_ingress['from'], [{'podSelector': {
                'matchLabels': {'application': 'patroni', 'cluster-name': profile.base},
            }}])
            self.assertEqual(peer_ingress['ports'], [
                {'port': 5432, 'protocol': 'TCP'}, {'port': 8008, 'protocol': 'TCP'},
            ])
            app_policy = policies[f'{profile.domain}-app-ingress']['spec']
            self.assertEqual(app_policy['podSelector']['matchLabels'], {
                'application': 'patroni', 'cluster-name': profile.base, 'spilo-role': 'primary',
            })
            app_ingress = app_policy['ingress'][0]
            self.assertEqual(app_ingress['from'], [{
                'namespaceSelector': {'matchLabels': {
                    'kubernetes.io/metadata.name': 'vault-chat',
                }},
                'podSelector': {'matchExpressions': [{
                    'key':'app', 'operator':'In', 'values': [profile.domain, f'{profile.domain}-migrate'],
                }]},
            }])
            self.assertEqual(app_ingress['ports'], [{'port': 5432, 'protocol': 'TCP'}])
            peer_egress = policies[f'{profile.domain}-peer-egress']['spec']['egress'][0]
            self.assertEqual(peer_egress['to'], [{'podSelector': {
                'matchLabels': {'application': 'patroni', 'cluster-name': profile.base},
            }}])
            self.assertEqual(peer_egress['ports'], [
                {'port': 5432, 'protocol': 'TCP'}, {'port': 8008, 'protocol': 'TCP'},
            ])
            dns_egress = policies[f'{profile.domain}-dns-egress']['spec']['egress'][0]
            self.assertEqual(dns_egress['to'], [{
                'namespaceSelector': {'matchLabels': {
                    'kubernetes.io/metadata.name': 'kube-system',
                }},
                'podSelector': {'matchLabels': {'k8s-app': 'kube-dns'}},
            }])
            self.assertEqual(dns_egress['ports'], [
                {'port': 53, 'protocol': 'UDP'}, {'port': 53, 'protocol': 'TCP'},
            ])
            dcs_egress = policies[f'{profile.domain}-dcs-egress']['spec']['egress'][0]
            self.assertEqual(dcs_egress['to'], [{'ipBlock': {'cidr': DCS_CIDR}}])
            self.assertEqual(dcs_egress['ports'], [{'port': DCS_PORT, 'protocol': 'TCP'}])
            self.assertEqual(policies[f'{profile.domain}-dcs-egress']['spec']['egress'][1], {
                'to': [{'ipBlock': {'cidr': DCS_BACKEND_CIDR}}],
                'ports': [{'port': DCS_BACKEND_PORT, 'protocol': 'TCP'}],
            })
            for item in result['items']:
                for mapping in walk_mappings(item):
                    if isinstance(mapping.get('ipBlock'), dict):
                        self.assertNotIn(mapping['ipBlock']['cidr'], ('0.0.0.0/0', '::/0'))
            for other in draft.DOMAIN_PROFILES.values():
                if other == profile:
                    continue
                self.assertNotIn(f'cluster-name="{other.base}"', json.dumps(policies))

    def test_app_egress_is_separately_opt_in_and_only_own_primary(self):
        rendered = render()
        self.assertFalse(any(item['metadata'].get('namespace') == 'vault-chat'
                             for item in rendered['items']))
        policies = draft.build_app_egress()['items']
        self.assertEqual(len(policies), 4)
        for domain, policy in zip(draft.DOMAIN_PROFILES.values(), policies):
            self.assertEqual(policy['kind'], 'NetworkPolicy')
            self.assertEqual(policy['metadata']['namespace'], 'vault-chat')
            self.assertEqual(policy['metadata']['name'], domain.domain + '-patroni-egress')
            self.assertEqual(policy['spec']['podSelector'], domain.app_selector())
            self.assertEqual(policy['spec']['egress'], [{
                'to': [{
                    'namespaceSelector': {'matchLabels': {'kubernetes.io/metadata.name': domain.namespace}},
                    'podSelector': domain.primary_selector(),
                }],
                'ports': [{'port': 5432, 'protocol': 'TCP'}],
            }])
            self.assertEqual(domain.primary_fqdn, f'{domain.base}.{domain.namespace}.svc.cluster.local')

    def test_secret_references_are_unique_per_domain_and_never_contain_values(self):
        result = render()
        self.assertEqual(items_of(result, 'Secret'), [])
        secrets = {}
        usernames = {}
        for profile in draft.DOMAIN_PROFILES.values():
            statefulset = one(result, 'StatefulSet', profile.namespace)
            env = {item['name']: item for item in statefulset['spec']['template']['spec']
                   ['containers'][0]['env']}
            expected_keys = {
                'PATRONI_SUPERUSER_PASSWORD': 'superuser-password',
                'PATRONI_REPLICATION_PASSWORD': 'replication-password',
                'PATRONI_REWIND_PASSWORD': 'rewind-password',
            }
            for env_name, secret_key in expected_keys.items():
                item = env[env_name]
                self.assertNotIn('value', item)
                self.assertEqual(item['valueFrom']['secretKeyRef'], {
                    'name': profile.secret_name, 'key': secret_key,
                })
            self.assertEqual(
                env['PATRONI_SUPERUSER_USERNAME']['value'], profile.superuser,
            )
            self.assertEqual(
                env['PATRONI_REPLICATION_USERNAME']['value'], profile.replication,
            )
            self.assertEqual(env['PATRONI_REWIND_USERNAME']['value'], profile.rewind)
            self.assertNotIn(profile.superuser, ('postgres',))
            secrets[profile.domain] = profile.secret_name
            usernames[profile.domain] = {
                profile.superuser, profile.replication, profile.rewind,
            }
            self.assertEqual(len(usernames[profile.domain]), 3)
        self.assertEqual(len(set(secrets.values())), 4)
        flattened = [name for names in usernames.values() for name in names]
        self.assertEqual(len(set(flattened)), 12)

    def test_pg_hba_is_bounded_specific_and_has_no_cross_domain_or_wildcard_entries(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            config = config_of(result, profile)
            hba = config['postgresql']['pg_hba']
            self.assertEqual(hba[0], 'local all all peer')
            rendered = '\n'.join(hba)
            self.assertNotIn('0.0.0.0/0', rendered)
            self.assertNotIn('::/0', rendered)
            self.assertNotIn('trust', rendered)
            self.assertNotIn('10.244.0.0/16', rendered)
            self.assertIn(f'host {profile.database} {profile.owner},{profile.runtime} '
                          f'{POD_CIDR} scram-sha-256', hba)
            self.assertIn(f'host postgres {profile.superuser},{profile.rewind} '
                          f'{POD_CIDR} scram-sha-256', hba)
            self.assertIn(f'host replication {profile.replication} '
                          f'{POD_CIDR} scram-sha-256', hba)
            for other in draft.DOMAIN_PROFILES.values():
                if other == profile:
                    continue
                for role in (other.owner, other.runtime, other.superuser,
                             other.replication, other.rewind):
                    self.assertNotIn(role, hba)
            for line in hba:
                fields = line.split()
                if fields[0] == 'local':
                    continue
                self.assertIn(fields[3], (POD_CIDR, '127.0.0.1/32', '::1/128'))
                self.assertEqual(fields[-1], 'scram-sha-256')


class InputValidationTests(unittest.TestCase):
    def test_interface_has_no_secret_inputs_and_requires_explicit_digest_image(self):
        parameters = inspect.signature(draft.build_manifests).parameters
        self.assertEqual(tuple(parameters), ('image', 'pod_cidr', 'dcs_cidr', 'dcs_port', 'dcs_backend_cidr', 'dcs_backend_port', 'dcs_backend_observation'))
        for name in parameters:
            self.assertNotIn('password', name.lower())
            self.assertNotIn('secret', name.lower())
            self.assertNotIn('token', name.lower())
        for invalid in (
            None, '', False, 1, [], 'vault-chat/patroni:course-ha-lab',
            'vault-chat/patroni', 'postgres:16', 'postgres@sha256:' + 'a' * 63,
            'postgres@sha256:' + 'A' * 64, 'postgres@sha256:' + 'g' * 64,
            'postgres@sha256:' + 'a' * 64 + '\n',
            'registry.example.invalid/team/patroni:tag@sha256:' + 'a' * 64 + 'x',
        ):
            with self.subTest(image=invalid):
                with self.assertRaises(draft.PatroniProfileError):
                    render(image=invalid)
        for valid in (
            'postgres@sha256:' + '0' * 64,
            'registry.example:5000/team/patroni:v1@sha256:' + 'f' * 64,
        ):
            with self.subTest(image=valid):
                rendered = render(image=valid)
                self.assertEqual(
                    one(rendered, 'StatefulSet', 'vault-patroni-auth')['spec']['template']
                    ['spec']['containers'][0]['image'], valid,
                )
        with self.assertRaises(TypeError):
            draft.build_manifests(pod_cidr=POD_CIDR, dcs_cidr=DCS_CIDR, dcs_port=DCS_PORT)

    def test_pod_and_dcs_parameters_are_explicit_private_and_bounded(self):
        for invalid in (
            None, '', False, [], '0.0.0.0/0', '10.0.0.0/8', '10.42.0.1/16',
            '127.0.0.1/32', '169.254.0.0/16', '203.0.113.0/24',
            '10.42.0.0/16\n', 'not-a-cidr',
        ):
            with self.subTest(pod_cidr=invalid):
                with self.assertRaises(draft.PatroniProfileError):
                    render(pod_cidr=invalid)
        for invalid in (
            None, '', False, [], '0.0.0.0/0', '10.43.0.0/16', '203.0.113.10/32',
            '127.0.0.1/32', '10.43.0.1/32\n', 'not-a-cidr',
        ):
            with self.subTest(dcs_cidr=invalid):
                with self.assertRaises(draft.PatroniProfileError):
                    render(dcs_cidr=invalid)
        for invalid in (None, True, False, '443', 0, -1, 65536, 443.0):
            with self.subTest(dcs_port=invalid):
                with self.assertRaises(draft.PatroniProfileError):
                    render(dcs_port=invalid)
        for invalid in (
            {'pod_cidr': 'fd00:1234::/64'},
            {'dcs_cidr': 'fd00::1/128'},
            {'dcs_cidr': '10.42.0.17/32'},
            {'pod_cidr': '10.42.0.0/28'},
            {'dcs_backend_cidr': '0.0.0.0/0'},
            {'dcs_backend_cidr': '10.42.0.17/32'},
            {'dcs_backend_cidr': DCS_CIDR},
            {'dcs_backend_port': True},
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(draft.PatroniProfileError):
                    render(**invalid)
        rendered = render(pod_cidr='172.18.0.0/16', dcs_cidr='192.168.1.1/32', dcs_port=6443)
        for profile in draft.DOMAIN_PROFILES.values():
            config = config_of(rendered, profile)
            self.assertIn('172.18.0.0/16', '\n'.join(config['postgresql']['pg_hba']))
            policy = next(item for item in items_of(rendered, 'NetworkPolicy', profile.namespace)
                          if item['metadata']['name'].endswith('-dcs-egress'))
            self.assertEqual(policy['spec']['egress'][0], {
                'to': [{'ipBlock': {'cidr': '192.168.1.1/32'}}],
                'ports': [{'port': 6443, 'protocol': 'TCP'}],
            })

    def test_public_node_backend_requires_exact_trusted_observations(self):
        # Pure synthetic fixture: no network or access to the named address.
        address = '11.0.0.1'
        observed = {
            'service': {'apiVersion':'v1','kind':'Service','metadata':{'name':'kubernetes','namespace':'default'},
                        'spec':{'type':'ClusterIP','clusterIP':'10.43.0.1','ports':[{'port':443,'protocol':'TCP'}]}},
            'endpoints': {'apiVersion':'v1','kind':'Endpoints','metadata':{'name':'kubernetes','namespace':'default'},
                          'subsets':[{'addresses':[{'ip':address}],'ports':[{'name':'https','port':6443,'protocol':'TCP'}]}]},
            'nodes': {'apiVersion':'v1','kind':'List','items':[{'apiVersion':'v1','kind':'Node','metadata':{'name':'synthetic'},
                      'status':{'addresses':[{'type':'InternalIP','address':address}],'conditions':[{'type':'Ready','status':'True'}]}}]},
        }
        args = {'dcs_backend_cidr':address+'/32','dcs_backend_port':6443}
        with self.assertRaises(draft.PatroniProfileError):
            render(**args)
        result=render(**args,dcs_backend_observation=observed)
        for profile in draft.DOMAIN_PROFILES.values():
            policy=next(item for item in items_of(result,'NetworkPolicy',profile.namespace)
                        if item['metadata']['name'].endswith('-dcs-egress'))
            self.assertEqual(policy['spec']['egress'][1],{'to':[{'ipBlock':{'cidr':address+'/32'}}],'ports':[{'port':6443,'protocol':'TCP'}]})
        for failure in ('wrong-node','extra-node','wrong-endpoint','wrong-port','wrong-service','not-ready','external-only'):
            bad=copy.deepcopy(observed)
            if failure=='wrong-node':bad['nodes']['items'][0]['status']['addresses'][0]['address']='11.0.0.2'
            elif failure=='extra-node':bad['nodes']['items'].append(bad['nodes']['items'][0])
            elif failure=='wrong-endpoint':bad['endpoints']['subsets'][0]['addresses'][0]['ip']='11.0.0.2'
            elif failure=='wrong-port':bad['endpoints']['subsets'][0]['ports'][0]['port']=443
            elif failure=='wrong-service':bad['service']['metadata']['namespace']='other'
            elif failure=='not-ready':bad['nodes']['items'][0]['status']['conditions'][0]['status']='False'
            else:bad['nodes']['items'][0]['status']['addresses'][0]['type']='ExternalIP'
            with self.subTest(failure=failure),self.assertRaises(draft.PatroniProfileError):
                render(**args,dcs_backend_observation=bad)

    def test_pure_builder_is_deterministic_json_and_has_no_io_imports(self):
        first = render()
        second = render()
        self.assertEqual(first, second)
        self.assertEqual(json.loads(json.dumps(first)), first)
        before = copy.deepcopy(first)
        self.assertEqual(first, before)
        source = Path(draft.__file__).read_text(encoding='utf-8')
        import ast
        tree = ast.parse(source)
        imports = {alias.name.split('.')[0] for node in ast.walk(tree)
                   if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module.split('.')[0] for node in ast.walk(tree)
                       if isinstance(node, ast.ImportFrom) and node.module)
        self.assertFalse(imports & {'subprocess', 'socket', 'urllib', 'requests', 'pathlib', 'os'})
        self.assertFalse(any(isinstance(node, ast.Call) and
                             isinstance(node.func, ast.Name) and node.func.id == 'open'
                             for node in ast.walk(tree)))
        self.assertNotIn('if __name__', source)
        for profile in draft.DOMAIN_PROFILES.values():
            names = {item['metadata']['name'] for item in first['items']}
            self.assertNotIn('auth-postgres', names)
            self.assertNotIn('chat-postgres', names)
            self.assertNotIn('media-postgres', names)
            self.assertNotIn('calls-postgres', names)
            pvc_names = {
                f'data-{profile.base}-{ordinal}' for ordinal in range(3)
            }
            self.assertEqual(len(pvc_names), 3)
            self.assertNotIn(f'data-{profile.domain}-postgres-0', pvc_names)


if __name__ == '__main__':
    unittest.main()
