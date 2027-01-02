"""Focused unit tests for the source-only compact SIEM staging API.

All fixtures are synthetic parsed Kubernetes objects. No cluster, Kustomize
subprocess, external command, network access or real credential is used.
"""
from __future__ import annotations

import base64
import copy
from pathlib import Path
import sys
import tempfile
import shutil
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import siem_staging as staging  # noqa: E402

NODE_TLS_SECRET = staging.NODE_TLS_SECRET_NAME
COLLECTOR_CA_SECRET = staging.COLLECTOR_CA_SECRET_NAME
WRITER_SECRET = staging.WRITER_SECRET_NAME


def role(namespace):
    return {
        'apiVersion': 'rbac.authorization.k8s.io/v1',
        'kind': 'Role',
        'metadata': {
            'name': 'vault-siem-collector-pods',
            'namespace': namespace,
        },
        'rules': [{
            'apiGroups': [''],
            'resources': ['pods'],
            'verbs': ['get', 'list', 'watch'],
        }],
    }


def role_binding(namespace):
    return {
        'apiVersion': 'rbac.authorization.k8s.io/v1',
        'kind': 'RoleBinding',
        'metadata': {
            'name': 'vault-siem-collector-pods',
            'namespace': namespace,
        },
        'subjects': [{
            'kind': 'ServiceAccount',
            'name': 'vault-siem-collector',
            'namespace': 'vault-siem',
        }],
        'roleRef': {
            'apiGroup': 'rbac.authorization.k8s.io',
            'kind': 'Role',
            'name': 'vault-siem-collector-pods',
        },
    }


def base_objects(
    preview=False,
    *,
    opensearch_config_name='vault-siem-opensearch-config',
    collector_config_name='vault-siem-collector-config',
):
    objects = [
        {
            'apiVersion': 'v1',
            'kind': 'Namespace',
            'metadata': {'name': 'vault-siem'},
        },
        {
            'apiVersion': 'v1',
            'kind': 'ServiceAccount',
            'metadata': {
                'name': 'vault-siem-collector',
                'namespace': 'vault-siem',
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'ConfigMap',
            'metadata': {
                'name': opensearch_config_name,
                'namespace': 'vault-siem',
            },
            'data': {'opensearch.yml': 'cluster.name: synthetic-lab\n'},
        },
        {
            'apiVersion': 'v1',
            'kind': 'ConfigMap',
            'metadata': {
                'name': collector_config_name,
                'namespace': 'vault-siem',
            },
            'data': {
                'fluent-bit.conf': 'synthetic collector config\n',
                'normalize.lua': 'synthetic normalizer\n',
            },
        },
        role('vault-chat'),
        role_binding('vault-chat'),
        role('vault-chat-edge'),
        role_binding('vault-chat-edge'),
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {
                'name': 'opensearch',
                'namespace': 'vault-siem',
            },
            'spec': {
                'type': 'ClusterIP',
                'selector': {'app': 'opensearch'},
                'ports': [{
                    'name': 'http',
                    'port': 9200,
                    'targetPort': 9200,
                    'protocol': 'TCP',
                }],
            },
        },
        {
            'apiVersion': 'apps/v1',
            'kind': 'StatefulSet',
            'metadata': {
                'name': 'opensearch',
                'namespace': 'vault-siem',
            },
            'spec': {
                'serviceName': 'opensearch',
                'replicas': 1,
                'selector': {'matchLabels': {'app': 'opensearch'}},
                'template': {
                    'metadata': {'labels': {'app': 'opensearch'}},
                    'spec': {
                        'automountServiceAccountToken': False,
                        'containers': [{
                            'name': 'opensearch',
                            'env': [{
                                'name': 'OPENSEARCH_JAVA_OPTS',
                                'value': '-Xms384m -Xmx384m',
                            }],
                        }],
                        'volumes': [
                            {
                                'name': 'config',
                                'configMap': {
                                    'name': opensearch_config_name,
                                    'items': [{
                                        'key': 'opensearch.yml',
                                        'path': 'opensearch.yml',
                                    }],
                                },
                            },
                            {
                                'name': 'tls',
                                'secret': {
                                    'secretName': NODE_TLS_SECRET,
                                    'items': [
                                        {'key': 'ca.crt', 'path': 'ca.crt'},
                                        {'key': 'node.crt', 'path': 'node.crt'},
                                        {'key': 'node.key', 'path': 'node.key'},
                                    ],
                                },
                            },
                        ],
                    },
                },
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {
                'name': 'opensearch',
                'namespace': 'vault-siem',
            },
            'spec': {
                'podSelector': {'matchLabels': {'app': 'opensearch'}},
                'policyTypes': ['Ingress', 'Egress'],
                'ingress': [{
                    'from': [{
                        'podSelector': {
                            'matchLabels': {'app': 'vault-siem-collector'},
                        },
                    }],
                    'ports': [{'port': 9200, 'protocol': 'TCP'}],
                }],
                'egress': [],
            },
        },
        {
            'apiVersion': 'apps/v1',
            'kind': 'DaemonSet',
            'metadata': {
                'name': 'vault-siem-collector',
                'namespace': 'vault-siem',
            },
            'spec': {
                'template': {
                    'spec': {
                        'serviceAccountName': 'vault-siem-collector',
                        'automountServiceAccountToken': True,
                        'containers': [{
                            'name': 'fluent-bit',
                            'env': [
                                {
                                    'name': 'OPENSEARCH_USER',
                                    'valueFrom': {
                                        'secretKeyRef': {
                                            'name': WRITER_SECRET,
                                            'key': 'username',
                                        },
                                    },
                                },
                                {
                                    'name': 'OPENSEARCH_PASSWORD',
                                    'valueFrom': {
                                        'secretKeyRef': {
                                            'name': WRITER_SECRET,
                                            'key': 'password',
                                        },
                                    },
                                },
                            ],
                        }],
                        'volumes': [
                            {
                                'name': 'config',
                                'configMap': {
                                    'name': collector_config_name,
                                    'items': [
                                        {
                                            'key': 'fluent-bit.conf',
                                            'path': 'fluent-bit.conf',
                                        },
                                        {
                                            'key': 'normalize.lua',
                                            'path': 'normalize.lua',
                                        },
                                    ],
                                },
                            },
                            {
                                'name': 'opensearch-ca',
                                'secret': {
                                    'secretName': COLLECTOR_CA_SECRET,
                                    'items': [{'key': 'ca.crt', 'path': 'ca.crt'}],
                                },
                            },
                        ],
                    },
                },
            },
        },
    ]
    # Model the security boundaries of the actual reviewed rendered profile.
    for item in objects:
        if item['kind'] not in ('StatefulSet', 'DaemonSet'):
            continue
        collector = item['kind'] == 'DaemonSet'
        pod = item['spec']['template']['spec']
        uid = 0 if collector else 1000
        pod['securityContext'] = {
            'runAsNonRoot': not collector, 'runAsUser': uid, 'runAsGroup': uid,
            'seccompProfile': {'type': 'RuntimeDefault'},
        }
        security = {'allowPrivilegeEscalation': False, 'readOnlyRootFilesystem': True,
                    'capabilities': {'drop': ['ALL']}}
        container = pod['containers'][0]
        container['securityContext'] = copy.deepcopy(security)
        container['image'] = staging.COLLECTOR_IMAGE if collector else staging.OPENSEARCH_IMAGE
        if collector:
            mounts = container.setdefault('volumeMounts', [])
            for name, (path, kind, readonly) in staging.COLLECTOR_HOST_PATHS.items():
                pod['volumes'].append({'name': name, 'hostPath': {'path': path, 'type': kind}})
                mounts.append({'name': name, 'mountPath': path, 'readOnly': readonly})
        else:
            pod['initContainers'] = [{'name': 'initialize-config', 'image': staging.OPENSEARCH_IMAGE,
                                      'securityContext': copy.deepcopy(security)}]
    if preview:
        objects.extend([
            role('vault-chat-preview'),
            role_binding('vault-chat-preview'),
        ])
    return objects


def find(objects, kind, name=None, namespace=None):
    matches = []
    for obj in objects:
        metadata = obj.get('metadata', {})
        if obj.get('kind') != kind:
            continue
        if name is not None and metadata.get('name') != name:
            continue
        if namespace is not None and metadata.get('namespace') != namespace:
            continue
        matches.append(obj)
    if len(matches) != 1:
        raise AssertionError(f'expected one {kind}/{name}/{namespace}, found {len(matches)}')
    return matches[0]


class CompactProfileValidationTests(unittest.TestCase):
    def test_valid_default_plan_is_ordered_and_collector_is_gated(self):
        objects = base_objects()
        plan = staging.build_plan(objects)

        self.assertFalse(plan.preview)
        self.assertEqual(
            [stage.name for stage in plan.stages],
            ['foundation', 'opensearch', 'collector'],
        )
        foundation, opensearch, collector = plan.stages
        foundation_kinds = [obj['kind'] for obj in foundation.objects]
        self.assertIn('Namespace', foundation_kinds)
        self.assertIn('ServiceAccount', foundation_kinds)
        self.assertEqual(foundation_kinds.count('ConfigMap'), 2)
        self.assertEqual(foundation_kinds.count('Role'), 2)
        self.assertEqual(foundation_kinds.count('RoleBinding'), 2)
        self.assertIn('NetworkPolicy', foundation_kinds)
        self.assertNotIn('StatefulSet', foundation_kinds)
        self.assertNotIn('DaemonSet', foundation_kinds)
        self.assertNotIn('Service', foundation_kinds)
        self.assertEqual(len(foundation.objects), 9)

        self.assertEqual(
            [obj['kind'] for obj in opensearch.objects],
            ['Service', 'StatefulSet'],
        )
        self.assertEqual(opensearch.required_secrets, (NODE_TLS_SECRET,))
        self.assertEqual(opensearch.blocked_until, ())
        self.assertEqual([obj['kind'] for obj in collector.objects], ['DaemonSet'])
        self.assertEqual(collector.blocked_until, staging.COLLECTOR_BLOCKED_UNTIL)
        self.assertEqual(
            set(collector.blocked_until),
            {
                'security-index-initialized',
                'authenticated-rbac-verified',
                'tls-verified',
                'index-template-verified',
                'retention-policy-verified',
                'alert-monitors-verified',
            },
        )
        self.assertEqual(
            set(collector.required_secrets),
            {COLLECTOR_CA_SECRET, WRITER_SECRET},
        )
        for stage in plan.stages:
            self.assertNotIn('Secret', {obj['kind'] for obj in stage.objects})
        self.assertEqual(sum(len(stage.objects) for stage in plan.stages), 12)
        self.assertEqual(len(foundation.apply_list), 9)
        self.assertEqual(plan.stage('collector'), collector)
        with self.assertRaises(KeyError):
            plan.stage('install')

    def test_configmap_hash_suffix_is_accepted_when_references_match(self):
        hashed_opensearch = 'vault-siem-opensearch-config-abcdefghij'
        hashed_collector = 'vault-siem-collector-config-1234567890'
        objects = base_objects(
            opensearch_config_name=hashed_opensearch,
            collector_config_name=hashed_collector,
        )
        plan = staging.build_plan(objects)
        foundation = plan.stage('foundation')
        self.assertIn(
            hashed_opensearch,
            [obj['metadata']['name'] for obj in foundation.objects],
        )
        self.assertIn(
            hashed_collector,
            [obj['metadata']['name'] for obj in foundation.objects],
        )

        broken = copy.deepcopy(objects)
        volumes = find(broken, 'StatefulSet')['spec']['template']['spec']['volumes']
        volumes[0]['configMap']['name'] = 'vault-siem-opensearch-config'
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(broken)

        broken_collector = copy.deepcopy(objects)
        volumes = find(broken_collector, 'DaemonSet')['spec']['template']['spec']['volumes']
        config_volume = next(volume for volume in volumes if 'configMap' in volume)
        config_volume['configMap']['name'] = staging.COLLECTOR_CONFIG_NAME
        with self.assertRaisesRegex(
            staging.SiemStagingError,
            '^collector must mount the rendered collector ConfigMap$',
        ):
            staging.build_plan(broken_collector)

        bad_suffix = base_objects(
            opensearch_config_name='vault-siem-opensearch-config-short',
        )
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(bad_suffix)

    def test_validate_rendered_returns_detached_objects(self):
        objects = base_objects()
        validated = staging.validate_rendered(objects)
        self.assertEqual(len(validated), 12)
        validated[0]['metadata']['name'] = 'mutated'
        self.assertEqual(objects[0]['metadata']['name'], 'vault-siem')

    def test_preview_is_explicit_boolean_and_requires_scoped_preview_rbac(self):
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(base_objects(), preview=True)
        preview_objects = base_objects(preview=True)
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(preview_objects, preview=False)
        plan = staging.build_plan(preview_objects, preview=True)
        self.assertTrue(plan.preview)
        preview_foundation = plan.stage('foundation')
        preview_rbac = [
            obj for obj in preview_foundation.objects
            if obj['metadata'].get('namespace') == 'vault-chat-preview'
        ]
        self.assertEqual(
            sorted(obj['kind'] for obj in preview_rbac),
            ['Role', 'RoleBinding'],
        )
        self.assertEqual(
            [obj['metadata']['name'] for obj in preview_objects if obj['kind'] == 'Namespace'],
            ['vault-siem'],
        )
        for bad_preview in (1, 0, 'true', 'false', None):
            with self.subTest(preview=bad_preview):
                with self.assertRaises(staging.SiemStagingError):
                    staging.build_plan(base_objects(), preview=bad_preview)

    def test_missing_scope_and_duplicate_resources_are_rejected(self):
        missing_namespace = base_objects()
        missing_namespace = [
            obj for obj in missing_namespace if obj['kind'] != 'Namespace'
        ]
        with self.assertRaisesRegex(staging.SiemStagingError, 'missing required resource'):
            staging.build_plan(missing_namespace)

        missing_edge = base_objects()
        missing_edge = [
            obj for obj in missing_edge
            if not (
                obj['kind'] == 'Role'
                and obj['metadata'].get('namespace') == 'vault-chat-edge'
            )
        ]
        with self.assertRaisesRegex(staging.SiemStagingError, 'missing required resource'):
            staging.build_plan(missing_edge)

        extra_namespace = base_objects()
        extra_namespace.append({
            'apiVersion': 'v1',
            'kind': 'Namespace',
            'metadata': {'name': 'vault-chat-preview'},
        })
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(extra_namespace)

        wrong_service_namespace = base_objects()
        find(wrong_service_namespace, 'Service')['metadata']['namespace'] = 'default'
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(wrong_service_namespace)

        duplicate = base_objects()
        duplicate.append(copy.deepcopy(duplicate[0]))
        with self.assertRaisesRegex(staging.SiemStagingError, 'duplicate resource'):
            staging.build_plan(duplicate)

        wrong_api = base_objects()
        wrong_api[0]['apiVersion'] = 'v2'
        with self.assertRaisesRegex(staging.SiemStagingError, 'apiVersion'):
            staging.build_plan(wrong_api)

    def test_unexpected_resources_and_cluster_wide_rbac_are_rejected(self):
        for extra in (
            {
                'apiVersion': 'v1',
                'kind': 'Secret',
                'metadata': {'name': 'unexpected', 'namespace': 'vault-siem'},
                'data': {'token': 'c3ludGhldGlj'},
            },
            {
                'apiVersion': 'networking.k8s.io/v1',
                'kind': 'Ingress',
                'metadata': {'name': 'unexpected', 'namespace': 'vault-siem'},
                'spec': {},
            },
            {
                'apiVersion': 'rbac.authorization.k8s.io/v1',
                'kind': 'ClusterRole',
                'metadata': {'name': 'unexpected'},
                'rules': [],
            },
            {
                'apiVersion': 'rbac.authorization.k8s.io/v1',
                'kind': 'ClusterRoleBinding',
                'metadata': {'name': 'unexpected'},
                'roleRef': {
                    'apiGroup': 'rbac.authorization.k8s.io',
                    'kind': 'ClusterRole',
                    'name': 'cluster-admin',
                },
                'subjects': [],
            },
        ):
            with self.subTest(kind=extra['kind']):
                objects = base_objects()
                objects.append(extra)
                with self.assertRaisesRegex(staging.SiemStagingError, 'unexpected'):
                    staging.build_plan(objects)

        cluster_role_ref = base_objects()
        binding = find(cluster_role_ref, 'RoleBinding', namespace='vault-chat')
        binding['roleRef']['kind'] = 'ClusterRole'
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(cluster_role_ref)

        wildcard_role = base_objects()
        role_obj = find(wildcard_role, 'Role', namespace='vault-chat')
        role_obj['rules'][0]['resources'] = ['*']
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(wildcard_role)

        secrets_role = base_objects()
        role_obj = find(secrets_role, 'Role', namespace='vault-chat')
        role_obj['rules'][0]['resources'] = ['pods', 'secrets']
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(secrets_role)

        wildcard_verbs = base_objects()
        role_obj = find(wildcard_verbs, 'Role', namespace='vault-chat')
        role_obj['rules'][0]['verbs'] = ['get', 'list', 'watch', 'delete']
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(wildcard_verbs)

        other_subject = base_objects()
        binding = find(other_subject, 'RoleBinding', namespace='vault-chat')
        binding['subjects'][0]['namespace'] = 'vault-chat'
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(other_subject)

        extra_namespace_role = base_objects()
        extra_namespace_role.append(role('kube-system'))
        with self.assertRaisesRegex(staging.SiemStagingError, 'unexpected'):
            staging.build_plan(extra_namespace_role)

    def test_public_service_wide_policy_and_wrong_mounts_are_rejected(self):
        for mutate in (
            lambda obj: obj['spec'].__setitem__('type', 'NodePort'),
            lambda obj: obj['spec'].__setitem__('type', 'LoadBalancer'),
            lambda obj: obj['spec'].__setitem__('externalIPs', ['203.0.113.10']),
            lambda obj: obj['spec']['ports'][0].__setitem__('nodePort', 30920),
            lambda obj: obj['spec']['ports'].append({
                'name': 'transport',
                'port': 9300,
                'targetPort': 9300,
                'protocol': 'TCP',
            }),
        ):
            with self.subTest():
                objects = base_objects()
                mutate(find(objects, 'Service'))
                with self.assertRaises(staging.SiemStagingError):
                    staging.build_plan(objects)

        open_egress = base_objects()
        find(open_egress, 'NetworkPolicy')['spec']['egress'] = [{}]
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(open_egress)

        namespace_ingress = base_objects()
        ingress = find(namespace_ingress, 'NetworkPolicy')['spec']['ingress']
        ingress[0]['from'][0] = {'namespaceSelector': {}}
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(namespace_ingress)

        extra_tls_key = base_objects()
        volumes = find(extra_tls_key, 'StatefulSet')['spec']['template']['spec']['volumes']
        tls = [volume for volume in volumes if volume['name'] == 'tls'][0]
        tls['secret']['items'].append({'key': 'admin.crt', 'path': 'admin.crt'})
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(extra_tls_key)

        extra_ca_key = base_objects()
        volumes = find(extra_ca_key, 'DaemonSet')['spec']['template']['spec']['volumes']
        ca = [volume for volume in volumes if volume['name'] == 'opensearch-ca'][0]
        ca['secret']['items'].append({'key': 'node.key', 'path': 'node.key'})
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(extra_ca_key)

    def test_unreviewed_workload_host_and_image_boundary_rejected(self):
        for kind, change in (
            ('StatefulSet', lambda p: p['volumes'].append({'name': 'host', 'hostPath': {'path': '/', 'type': 'Directory'}})),
            ('StatefulSet', lambda p: p['containers'][0].__setitem__('image', 'unexpected:latest')),
            ('DaemonSet', lambda p: p['containers'][0]['volumeMounts'][0].__setitem__('readOnly', False)),
            ('DaemonSet', lambda p: p['containers'][0]['securityContext'].__setitem__('allowPrivilegeEscalation', True)),
            ('DaemonSet', lambda p: p['volumes'][-1]['hostPath'].__setitem__('path', '/')),
            ('DaemonSet', lambda p: p['containers'].append({'name': 'unreviewed'})),
        ):
            with self.subTest(kind=kind, mutation=change):
                objects = base_objects()
                change(find(objects, kind)['spec']['template']['spec'])
                with self.assertRaises(staging.SiemStagingError):
                    staging.build_plan(objects)

    def test_admin_key_ca_key_and_literal_credentials_are_rejected(self):
        admin_ref = base_objects()
        stateful = find(admin_ref, 'StatefulSet')
        volumes = stateful['spec']['template']['spec']['volumes']
        tls = [volume for volume in volumes if volume['name'] == 'tls'][0]
        tls['secret']['items'][0] = {'key': 'admin.key', 'path': 'admin.key'}
        with self.assertRaisesRegex(staging.SiemStagingError, 'private material'):
            staging.build_plan(admin_ref)

        ca_key_text = base_objects()
        find(ca_key_text, 'ConfigMap', name=staging.OPENSEARCH_CONFIG_NAME)['data']['opensearch.yml'] = 'secret: ca.key\n'
        with self.assertRaisesRegex(staging.SiemStagingError, 'private material'):
            staging.build_plan(ca_key_text)

        embedded_key = base_objects()
        find(embedded_key, 'ConfigMap', name=staging.OPENSEARCH_CONFIG_NAME)['data']['opensearch.yml'] = (
            '-----BEGIN PRIVATE KEY-----\nsynthetic\n'
        )
        with self.assertRaisesRegex(staging.SiemStagingError, 'private key'):
            staging.build_plan(embedded_key)

        literal_password = base_objects()
        collector = find(literal_password, 'DaemonSet')
        env = collector['spec']['template']['spec']['containers'][0]['env']
        env[1] = {'name': 'OPENSEARCH_PASSWORD', 'value': 'synthetic-literal'}
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(literal_password)

        extra_secret_volume = base_objects()
        collector = find(extra_secret_volume, 'DaemonSet')
        collector['spec']['template']['spec']['volumes'].append({
            'name': 'unexpected',
            'secret': {
                'secretName': 'vault-siem-operator-admin',
                'items': [{'key': 'tls.crt', 'path': 'tls.crt'}],
            },
        })
        with self.assertRaises(staging.SiemStagingError):
            staging.build_plan(extra_secret_volume)


class IntegratedCollectorTests(unittest.TestCase):
    def observation(self):
        return {
            'service': {'apiVersion':'v1','kind':'Service','metadata':{'name':'kubernetes','namespace':'default'},
                        'spec':{'type':'ClusterIP','clusterIP':'10.43.0.1','ports':[{'port':443,'protocol':'TCP'}]}},
            'endpoints': {'apiVersion':'v1','kind':'Endpoints','metadata':{'name':'kubernetes','namespace':'default'},
                          'subsets':[{'addresses':[{'ip':'10.0.2.15'}],'ports':[{'port':6443,'name':'https','protocol':'TCP'}]}]},
            'nodes': {'apiVersion':'v1','kind':'List','items':[{'apiVersion':'v1','kind':'Node','metadata':{'name':'synthetic'},
                      'spec':{'podCIDR':'10.42.0.0/24'},'status':{'addresses':[{'type':'InternalIP','address':'10.0.2.15'}],
                      'conditions':[{'type':'Ready','status':'True'}]}}]},
        }

    def objects(self):
        items=base_objects(preview=True)
        for ns in staging.INTEGRATED_NAMESPACES:
            items.extend([role(ns),role_binding(ns)])
        cm=find(items,'ConfigMap','vault-siem-collector-config')
        cm['data']['fluent-bit.conf']=(ROOT/'deployments/k8s/siem-single-vps-integrated/fluent-bit-integrated.conf').read_text()
        return items

    def test_explicit_integrated_plan_and_scoped_egress(self):
        items=self.objects()
        plan=staging.build_plan(items,preview=True,integrated=True,dcs_observation=self.observation())
        self.assertTrue(plan.integrated)
        foundation=plan.stage('foundation').objects
        self.assertEqual(len(foundation),24)
        self.assertEqual(len(plan.stage('collector').objects),1)
        policy=find(foundation,'NetworkPolicy','vault-siem-collector-egress')
        self.assertEqual(policy['spec']['ingress'],[])
        self.assertEqual(len(policy['spec']['egress']),4)
        self.assertEqual(policy['spec']['egress'][2],{'to':[{'ipBlock':{'cidr':'10.43.0.1/32'}}],'ports':[{'port':443,'protocol':'TCP'}]})
        self.assertEqual(policy['spec']['egress'][3],{'to':[{'ipBlock':{'cidr':'10.0.2.15/32'}}],'ports':[{'port':6443,'protocol':'TCP'}]})
        self.assertEqual(policy['spec']['egress'][0]['ports'],[{'port':9200,'protocol':'TCP'}])
        with self.assertRaises(staging.SiemStagingError):staging.build_plan(items,preview=True)
        with self.assertRaises(staging.SiemStagingError):staging.build_plan(items,preview=True,integrated=True)

    def test_refuse_missing_rbac_extra_log_path_and_unverified_api(self):
        for fault in ('missing-role','extra-path','api-mismatch','unexpected-workload','inotify','missing-label-enrichment'):
            items=self.objects();obs=self.observation()
            if fault=='missing-role':
                items.remove(find(items,'Role','vault-siem-collector-pods','vault-patroni-auth'))
            elif fault=='extra-path':
                find(items,'ConfigMap','vault-siem-collector-config')['data']['fluent-bit.conf']+='\n[INPUT]\n Path /var/log/containers/*_default_*.log\n'
            elif fault=='api-mismatch':
                obs['endpoints']['subsets'][0]['addresses'][0]['ip']='10.0.2.16'
            elif fault=='inotify':
                cm=find(items,'ConfigMap','vault-siem-collector-config')
                cm['data']['fluent-bit.conf']=cm['data']['fluent-bit.conf'].replace('Inotify_Watcher false','Inotify_Watcher true',1)
            elif fault=='missing-label-enrichment':
                cm=find(items,'ConfigMap','vault-siem-collector-config')
                cm['data']['fluent-bit.conf']=cm['data']['fluent-bit.conf'].replace('Labels On','Labels Off')
            else:
                items.append(role('default'))
            with self.subTest(fault=fault),self.assertRaises(staging.SiemStagingError):
                staging.build_plan(items,preview=True,integrated=True,dcs_observation=obs)


class CnpgCollectorTests(unittest.TestCase):
    def objects(self, preview=False):
        items = base_objects(preview=preview)
        for ns in staging.CNPG_SCOPED_NAMESPACES:
            items.extend([role(ns), role_binding(ns)])
        cm = find(items, 'ConfigMap', 'vault-siem-collector-config')
        name = 'siem-single-vps-cnpg-preview/fluent-bit-cnpg-preview.conf' if preview else 'siem-single-vps-cnpg/fluent-bit-cnpg.conf'
        cm['data']['fluent-bit.conf'] = (ROOT / 'deployments/k8s' / name).read_text()
        return items

    def test_exact_cnpg_profiles_keep_tls_and_egress_gates(self):
        for preview in (False, True):
            with self.subTest(preview=preview):
                items = self.objects(preview)
                plan = staging.build_plan(items, preview=preview, cnpg=True,
                    dcs_observation=IntegratedCollectorTests().observation())
                self.assertTrue(plan.cnpg)
                self.assertFalse(plan.integrated)
                self.assertEqual(len(plan.stage('collector').objects), 1)
                self.assertEqual(plan.stage('collector').blocked_until, staging.COLLECTOR_BLOCKED_UNTIL)
                policy = find(plan.stage('foundation').objects, 'NetworkPolicy', 'vault-siem-collector-egress')
                self.assertEqual(len(policy['spec']['egress']), 4)
                self.assertEqual(policy['spec']['egress'][-1]['to'], [{'ipBlock': {'cidr': '10.0.2.15/32'}}])
                self.assertTrue(staging.validate_rendered(items, preview=preview, cnpg=True))
                for kwargs in ({'cnpg':True,'integrated':True}, {'cnpg':True}, {'integrated':True}):
                    with self.assertRaises(staging.SiemStagingError):
                        staging.build_plan(items, preview=preview, **kwargs)

    def test_cross_profile_and_raw_log_paths_refused(self):
        for fault in ('missing-role','patroni-role','extra-path','labels-off','mixed-path'):
            items=self.objects(True)
            cm=find(items,'ConfigMap','vault-siem-collector-config')
            if fault=='missing-role':
                items.remove(find(items,'Role','vault-siem-collector-pods','cnpg-system'))
            elif fault=='patroni-role':
                items.append(role('vault-patroni-auth'))
            elif fault=='extra-path':
                cm['data']['fluent-bit.conf'] += '\n[INPUT]\n Path /var/log/containers/*_default_*.log\n'
            elif fault=='labels-off':
                cm['data']['fluent-bit.conf'] = cm['data']['fluent-bit.conf'].replace('Labels On','Labels Off')
            else:
                cm['data']['fluent-bit.conf'] = cm['data']['fluent-bit.conf'].replace('vault-cnpg-auth','vault-patroni-auth')
            with self.subTest(fault=fault),self.assertRaises(staging.SiemStagingError):
                staging.build_plan(items,preview=True,cnpg=True,dcs_observation=IntegratedCollectorTests().observation())


class CnpgBackupProfileTests(unittest.TestCase):
    def objects(self, preview=False):
        items = CnpgCollectorTests().objects(preview)
        cm = find(items, 'ConfigMap', 'vault-siem-opensearch-config')
        cm['data']['opensearch.yml'] = (ROOT / 'deployments/k8s/siem-single-vps-cnpg-backup/opensearch-backup.yml').read_text()
        pod = find(items, 'StatefulSet', 'opensearch')['spec']['template']['spec']
        pod['securityContext']['fsGroup'] = 1000
        pod['volumes'].append({'name': staging.BACKUP_VOLUME_NAME,
                               'persistentVolumeClaim': {'claimName': staging.BACKUP_PVC_NAME}})
        pod['containers'][0].setdefault('volumeMounts', []).append({'name': staging.BACKUP_VOLUME_NAME,
            'mountPath': staging.BACKUP_REPOSITORY_PATH})
        items.append({'apiVersion': 'v1', 'kind': 'PersistentVolumeClaim',
                      'metadata': {'name': staging.BACKUP_PVC_NAME, 'namespace': 'vault-siem'},
                      'spec': {'accessModes': ['ReadWriteOnce'], 'resources': {'requests': {'storage': '10Gi'}}}})
        return items

    def plan(self, items, preview=False, **kwargs):
        return staging.build_plan(items, preview=preview, cnpg=True, backup=True,
            dcs_observation=IntegratedCollectorTests().observation(), **kwargs)

    def test_exact_backup_profile_in_both_preview_variants(self):
        for preview in (False, True):
            with self.subTest(preview=preview):
                items = self.objects(preview)
                plan = self.plan(items, preview)
                self.assertTrue(plan.backup)
                self.assertEqual(plan.backup_pvc_size, '10Gi')
                self.assertEqual([x['kind'] for x in plan.stage('opensearch').objects],
                                 ['PersistentVolumeClaim', 'Service', 'StatefulSet'])
                self.assertEqual(plan.stage('collector').blocked_until, staging.COLLECTOR_BLOCKED_UNTIL)
                with self.assertRaises(staging.SiemStagingError):
                    staging.build_plan(items, preview=preview, cnpg=True,
                        dcs_observation=IntegratedCollectorTests().observation())
                with self.assertRaises(staging.SiemStagingError):
                    staging.build_plan(items, preview=preview, backup=True)

    def test_backup_size_and_tampering_fail_closed(self):
        for fault in ('missing-pvc', 'wrong-claim', 'other-storage-class', 'owner-reference', 'wrong-mount',
                      'init-mount', 'readonly', 'wrong-size', 'wrong-mode', 'hostpath', 'config-change',
                      'repo-extra', 'repo-nested', 'fsgroup', 'override-env', 'privileged'):
            items = self.objects()
            pvc = find(items, 'PersistentVolumeClaim', staging.BACKUP_PVC_NAME)
            cm = find(items, 'ConfigMap', 'vault-siem-opensearch-config')
            pod = find(items, 'StatefulSet', 'opensearch')['spec']['template']['spec']
            mount = pod['containers'][0]['volumeMounts'][-1]
            vol = pod['volumes'][-1]
            if fault == 'missing-pvc': items.remove(pvc)
            elif fault == 'wrong-claim': vol['persistentVolumeClaim']['claimName'] = 'other'
            elif fault == 'other-storage-class': pvc['spec']['storageClassName'] = 'other'
            elif fault == 'owner-reference': pvc['metadata']['ownerReferences'] = [{'name':'other'}]
            elif fault == 'wrong-mount': mount['mountPath'] += '/foo'
            elif fault == 'init-mount': pod['initContainers'][0]['volumeMounts'] = [dict(mount)]
            elif fault == 'readonly': mount['readOnly'] = True
            elif fault == 'wrong-size': pvc['spec']['resources']['requests']['storage'] = '11Gi'
            elif fault == 'wrong-mode': pvc['spec']['accessModes'] = ['ReadWriteMany']
            elif fault == 'hostpath': vol.pop('persistentVolumeClaim'); vol['hostPath'] = {'path':'/tmp'}
            elif fault == 'config-change': cm['data']['opensearch.yml'] += '\nplugins.security.disabled: true\n'
            elif fault == 'repo-extra': cm['data']['opensearch.yml'] += '  - /tmp\n'
            elif fault == 'repo-nested': cm['data']['opensearch.yml'] += 'path:\n  repo: [/tmp]\n'
            elif fault == 'fsgroup': pod['securityContext']['fsGroup'] = 0
            elif fault == 'override-env': pod['containers'][0]['env'].append({'name':'PATH_REPO','value':'/tmp'})
            elif fault == 'privileged': pod['containers'][0]['securityContext']['allowPrivilegeEscalation'] = True
            with self.subTest(fault=fault), self.assertRaises(staging.SiemStagingError):
                self.plan(items)
        for size in ('0Gi','0','1Ti','0.5Gi','1048577Mi'):
            with self.subTest(size=size),self.assertRaises(staging.SiemStagingError):
                self.plan(self.objects(), backup_pvc_size=size)


class SecretAdapterTests(unittest.TestCase):
    def test_node_tls_adapter_requires_exact_bytes_and_no_extra_keys(self):
        mapping = {
            'ca.crt': b'synthetic-ca-certificate',
            'node.crt': b'synthetic-node-certificate',
            'node.key': b'synthetic-node-key',
        }
        secret = staging.node_tls_secret(mapping)
        self.assertEqual(secret['apiVersion'], 'v1')
        self.assertEqual(secret['kind'], 'Secret')
        self.assertEqual(secret['metadata'], {
            'name': NODE_TLS_SECRET,
            'namespace': 'vault-siem',
        })
        self.assertEqual(set(secret['data']), {'ca.crt', 'node.crt', 'node.key'})
        for key, value in mapping.items():
            self.assertEqual(base64.b64decode(secret['data'][key]), value)

        for bad in (
            {**mapping, 'admin.key': b'synthetic-admin-key'},
            {**mapping, 'ca.key': b'synthetic-ca-key'},
            {key: value for key, value in mapping.items() if key != 'node.key'},
            {'ca.crt': 'synthetic-string', 'node.crt': b'c', 'node.key': b'k'},
            {'ca.crt': b'', 'node.crt': b'c', 'node.key': b'k'},
            {b'ca.crt': b'c'},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(staging.SiemStagingError) as context:
                    staging.node_tls_secret(bad)
                self.assertNotIn('synthetic-admin-key', str(context.exception))

    def test_collector_ca_and_writer_adapters_require_exact_keys(self):
        ca_secret = staging.collector_ca_secret({'ca.crt': b'synthetic-ca-certificate'})
        self.assertEqual(ca_secret['metadata'], {
            'name': COLLECTOR_CA_SECRET,
            'namespace': 'vault-siem',
        })
        self.assertEqual(set(ca_secret['data']), {'ca.crt'})
        for bad in (
            {'ca.crt': b'ca', 'node.key': b'key'},
            {'ca.crt': 'string'},
            {},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(staging.SiemStagingError):
                    staging.collector_ca_secret(bad)

        writer_mapping = {
            'username': b'synthetic-writer-user',
            'password': b'synthetic-writer-password',
        }
        writer = staging.writer_secret(writer_mapping)
        self.assertEqual(writer['metadata'], {
            'name': WRITER_SECRET,
            'namespace': 'vault-siem',
        })
        self.assertEqual(set(writer['data']), {'username', 'password'})
        for key, value in writer_mapping.items():
            self.assertEqual(base64.b64decode(writer['data'][key]), value)
        for bad in (
            {**writer_mapping, 'analyst_username': b'synthetic-analyst'},
            {**writer_mapping, 'analyst_password': b'synthetic-analyst'},
            {**writer_mapping, 'admin.key': b'synthetic-admin'},
            {'username': b'user'},
            {'username': b'user', 'password': 'string'},
            {'username': b'user', 'password': b''},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(staging.SiemStagingError) as context:
                    staging.writer_secret(bad)
                self.assertNotIn('synthetic-analyst', str(context.exception))


    @unittest.skipUnless(shutil.which('htpasswd') and shutil.which('openssl'),
                         'real material tools required')
    def test_real_material_helper_adapter_separation(self):
        from scripts.vps import siem_material as material
        with tempfile.TemporaryDirectory(prefix='siem-stage-synthetic-') as name:
            root = Path(name) / 'material'
            material.prepare_material(root)
            node = staging.node_tls_secret({
                k: v.encode() for k, v in material.node_secret_mapping(root).items()
            })
            ca = staging.collector_ca_secret({
                k: v.encode() for k, v in material.collector_ca_secret_mapping(root).items()
            })
            writer = staging.writer_secret({
                k: v.encode() for k, v in material.writer_credential_mapping(root)[WRITER_SECRET].items()
            })
            for obj, keys in ((node, {'ca.crt', 'node.crt', 'node.key'}),
                              (ca, {'ca.crt'}), (writer, {'username', 'password'})):
                self.assertEqual(set(obj['data']), keys)
                self.assertEqual(obj['metadata']['namespace'], 'vault-siem')
                self.assertTrue(all(base64.b64decode(v, validate=True) for v in obj['data'].values()))
            # Avoid assertEqual/NotEqual on actual key bytes; no key may be printed.
            node_key = base64.b64decode(node['data']['node.key'])
            self.assertTrue(node_key != (root / 'ca.key').read_bytes())
            self.assertTrue(node_key != (root / 'admin.key').read_bytes())


class SourceDocumentationTests(unittest.TestCase):
    def test_sibling_preview_overlay_reuses_compact_and_preview_rbac(self):
        overlay = ROOT / 'deployments/k8s/siem-single-vps-preview/kustomization.yaml'
        text = overlay.read_text()
        self.assertIn('- ../siem-single-vps\n', text)
        self.assertIn('- ../siem/preview/rbac.yaml\n', text)
        self.assertNotIn('kind: Namespace', text)
        self.assertNotIn('vault-chat-preview\n', text)

        default = (ROOT / 'deployments/k8s/siem-single-vps/kustomization.yaml').read_text()
        self.assertNotIn('preview', default)
        preview_rbac = (ROOT / 'deployments/k8s/siem/preview/rbac.yaml').read_text()
        self.assertNotIn('kind: Namespace', preview_rbac)
        self.assertEqual(preview_rbac.count('namespace: vault-chat-preview'), 2)

    def test_documentation_lists_stage_order_and_blocked_work(self):
        doc = (ROOT / 'docs/siem-staged-compact-profile.md').read_text()
        for phrase in (
            'foundation',
            'opensearch',
            'collector',
            'security-index-initialized',
            'authenticated-rbac-verified',
            'index-template-verified',
            'retention-policy-verified',
            'alert-monitors-verified',
            'securityadmin',
            'negative access tests',
            'combined capacity and load',
            'backup, restore and rollback',
            'node_tls_secret',
            'collector_ca_secret',
            'writer_secret',
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, doc)
        overview = (ROOT / 'docs/siem.md').read_text()
        self.assertIn('siem-staged-compact-profile.md', overview)
        self.assertIn('siem-single-vps-preview', overview)


if __name__ == '__main__':
    unittest.main()
