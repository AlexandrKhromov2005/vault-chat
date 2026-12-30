"""Focused source-only tests for the four-domain CloudNativePG draft."""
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

from scripts.vps import cnpg_four_profile as draft
from scripts.vps import patroni_four_profile as existing

IMAGE = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64


def render(**overrides):
    arguments = {'image': IMAGE}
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


def clusters(result):
    return items_of(result, 'Cluster')


def walk_mappings(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from walk_mappings(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_mappings(item)


class FixedDomainTests(unittest.TestCase):
    def test_four_isolated_domains_have_separate_namespaces_clusters_and_endpoints(self):
        result = render()
        self.assertEqual(result['apiVersion'], 'v1')
        self.assertEqual(result['kind'], 'List')
        self.assertEqual(tuple(draft.DOMAIN_PROFILES), draft.DOMAINS)
        self.assertEqual(tuple(draft.DOMAIN_PROFILES), ('auth', 'chat', 'media', 'calls'))
        self.assertEqual(draft.domain_profiles(), tuple(draft.DOMAIN_PROFILES.values()))

        namespaces = items_of(result, 'Namespace')
        self.assertEqual(len(namespaces), 4)
        expected_namespaces = {
            f'vault-cnpg-{domain}' for domain in ('auth', 'chat', 'media', 'calls')
        }
        self.assertEqual(
            {item['metadata']['name'] for item in namespaces},
            expected_namespaces,
        )
        self.assertNotIn(draft.APP_NAMESPACE, expected_namespaces)

        rendered_clusters = clusters(result)
        self.assertEqual(len(rendered_clusters), 4)
        seen = set()
        for profile in draft.DOMAIN_PROFILES.values():
            self.assertEqual(profile.namespace, f'vault-cnpg-{profile.domain}')
            self.assertEqual(profile.cluster_name, f'{profile.domain}-postgres-ha')
            expected_endpoint = (
                f'{profile.domain}-postgres-ha-rw.vault-cnpg-{profile.domain}'
                '.svc.cluster.local'
            )
            self.assertEqual(profile.primary_endpoint, expected_endpoint)
            self.assertEqual(profile.primary_fqdn, expected_endpoint)
            cluster = one(result, 'Cluster', profile.namespace)
            self.assertEqual(cluster['apiVersion'], 'postgresql.cnpg.io/v1')
            self.assertEqual(cluster['metadata']['name'], profile.base)
            self.assertEqual(cluster['spec']['instances'], 3)
            old = existing.DOMAIN_PROFILES[profile.domain]
            self.assertEqual(profile.database, old.database)
            self.assertEqual(profile.owner, old.owner)
            self.assertEqual(profile.runtime, old.runtime)
            self.assertNotEqual(profile.owner, profile.runtime)
            self.assertNotIn('postgres', (profile.owner, profile.runtime))
            for attribute in (
                'namespace', 'base', 'database', 'owner', 'runtime',
                'owner_secret_name', 'runtime_secret_name',
            ):
                values = [
                    getattr(p, attribute) for p in draft.DOMAIN_PROFILES.values()
                ]
                self.assertEqual(len(set(values)), 4, attribute)

        self.assertEqual(
            {item['kind'] for item in result['items']}, {'Namespace', 'Cluster'},
        )
        for item in result['items']:
            if item['kind'] == 'Namespace':
                self.assertEqual(set(item['metadata']), {'name'})
                continue
            namespace = item['metadata'].get('namespace')
            self.assertIn(namespace, expected_namespaces)
            key = (item['kind'], namespace, item['metadata']['name'])
            self.assertNotIn(key, seen)
            seen.add(key)

        with self.assertRaises(TypeError):
            draft.DOMAIN_PROFILES['other'] = draft.DOMAIN_PROFILES['auth']

    def test_storage_and_credentials_are_never_shared_between_domains(self):
        result = render()
        self.assertEqual(items_of(result, 'Secret'), [])
        self.assertEqual(items_of(result, 'PersistentVolumeClaim'), [])
        owner_secrets = set()
        runtime_secrets = set()
        for profile in draft.DOMAIN_PROFILES.values():
            cluster = one(result, 'Cluster', profile.namespace)
            spec = cluster['spec']
            self.assertEqual(spec['storage'], {
                'size': '1Gi',
                'storageClass': 'vault-retain',
            })
            self.assertNotIn('pvcTemplate', spec['storage'])
            initdb = spec['bootstrap']['initdb']
            self.assertEqual(initdb['secret'], {'name': profile.owner_secret_name})
            role, = spec['managed']['roles']
            self.assertEqual(
                role['passwordSecret'], {'name': profile.runtime_secret_name},
            )
            self.assertNotEqual(profile.owner_secret_name, profile.runtime_secret_name)
            self.assertNotEqual(initdb['secret']['name'], role['passwordSecret']['name'])
            owner_secrets.add(profile.owner_secret_name)
            runtime_secrets.add(profile.runtime_secret_name)
        self.assertEqual(len(owner_secrets), 4)
        self.assertEqual(len(runtime_secrets), 4)
        self.assertTrue(owner_secrets.isdisjoint(runtime_secrets))
        self.assertEqual(len(owner_secrets | runtime_secrets), 8)

        rendered_clusters = clusters(result)
        for index, cluster in enumerate(rendered_clusters):
            for other in rendered_clusters[index + 1:]:
                self.assertIsNot(cluster['spec']['storage'], other['spec']['storage'])
                self.assertIsNot(cluster['spec']['resources'], other['spec']['resources'])
                self.assertIsNot(
                    cluster['spec']['resources']['requests'],
                    other['spec']['resources']['requests'],
                )


class WorkloadAndSecurityTests(unittest.TestCase):
    def test_three_members_conservative_resources_and_soft_host_anti_affinity(self):
        result = render()
        for profile in draft.DOMAIN_PROFILES.values():
            cluster = one(result, 'Cluster', profile.namespace)
            spec = cluster['spec']
            self.assertEqual(spec['instances'], 3)
            self.assertEqual(spec['imageName'], IMAGE)
            self.assertEqual(spec['resources'], {
                'requests': {'cpu': '40m', 'memory': '80Mi'},
                'limits': {'cpu': '300m', 'memory': '320Mi'},
            })
            self.assertEqual(spec['affinity'], {
                'enablePodAntiAffinity': True,
                'podAntiAffinityType': 'preferred',
                'topologyKey': 'kubernetes.io/hostname',
            })
            self.assertNotIn(
                'requiredDuringSchedulingIgnoredDuringExecution', spec['affinity'],
            )
            self.assertNotIn('nodeSelector', spec)

    def test_strict_synchronous_configuration_is_exact_and_never_relaxed(self):
        expected_sync = {
            'method': 'any',
            'number': 1,
            'dataDurability': 'required',
            'failoverQuorum': True,
        }
        expected_parameters = {
            'max_connections': '20',
            'shared_buffers': '16MB',
            'work_mem': '2MB',
            'maintenance_work_mem': '32MB',
            'wal_buffers': '1MB',
        }
        for result in (render(), render(max_connections=100)):
            for profile in draft.DOMAIN_PROFILES.values():
                cluster = one(result, 'Cluster', profile.namespace)
                postgresql = cluster['spec']['postgresql']
                self.assertEqual(postgresql['synchronous'], expected_sync)
                parameters = postgresql['parameters']
                self.assertEqual(set(parameters), set(expected_parameters))
                for name, value in expected_parameters.items():
                    if name == 'max_connections':
                        continue
                    self.assertEqual(parameters[name], value)
                self.assertNotIn('max_wal_size', parameters)
                self.assertNotIn('min_wal_size', parameters)
                self.assertNotIn('wal_keep_size', parameters)
                self.assertNotIn('archive_mode', parameters)
                self.assertNotIn('ssl', parameters)
        for cluster in clusters(render(max_connections=100)):
            self.assertEqual(
                cluster['spec']['postgresql']['parameters']['max_connections'],
                '100',
            )
            self.assertEqual(
                cluster['spec']['postgresql']['synchronous'], expected_sync,
            )

    def test_domain_network_sql_requires_tls_and_does_not_fall_back(self):
        for profile in draft.domain_profiles():
            spec = one(render(), 'Cluster', profile.namespace)['spec']
            self.assertEqual(spec['certificates'], {
                'serverAltDNSNames': [profile.primary_fqdn],
            })
            self.assertEqual(spec['postgresql']['pg_hba'], [
                f'hostssl {profile.database} {profile.owner},{profile.runtime} all scram-sha-256',
                'host all all all reject',
            ])

    def test_owner_and_runtime_are_separate_and_no_secret_or_grant_is_rendered(self):
        result = render()
        forbidden_keys = {
            'value', 'stringData', 'data', 'username', 'password',
            'superuserSecret', 'postInitSQL', 'postInitApplicationSQL',
            'postInitTemplateSQL', 'inRoles', 'grants', 'recovery', 'backup',
            'status',
        }
        for profile in draft.DOMAIN_PROFILES.values():
            cluster = one(result, 'Cluster', profile.namespace)
            spec = cluster['spec']
            self.assertFalse(spec['enableSuperuserAccess'])
            self.assertNotIn('superuserSecret', spec)
            self.assertEqual(set(spec['bootstrap']), {'initdb'})
            initdb = spec['bootstrap']['initdb']
            self.assertEqual(initdb['database'], profile.database)
            self.assertEqual(initdb['owner'], profile.owner)
            self.assertTrue(initdb['dataChecksums'])
            self.assertEqual(initdb['secret'], {'name': profile.owner_secret_name})
            self.assertEqual(len(spec['managed']['roles']), 1)
            role = spec['managed']['roles'][0]
            self.assertEqual(role, {
                'name': profile.runtime,
                'ensure': 'present',
                'login': True,
                'superuser': False,
                'createdb': False,
                'createrole': False,
                'passwordSecret': {'name': profile.runtime_secret_name},
            })
            self.assertNotEqual(role['name'], initdb['owner'])
            self.assertNotEqual(
                role['passwordSecret']['name'], initdb['secret']['name'],
            )
        for mapping in walk_mappings(result):
            self.assertTrue(forbidden_keys.isdisjoint(mapping), mapping)

    def test_no_operator_network_monitoring_backup_or_cutover_objects_exist(self):
        result = render()
        self.assertEqual(
            {item['kind'] for item in result['items']}, {'Namespace', 'Cluster'},
        )
        for kind in (
            'Secret', 'NetworkPolicy', 'Service', 'Deployment', 'StatefulSet',
            'Backup', 'ScheduledBackup', 'PodMonitor', 'ServiceMonitor',
            'Role', 'RoleBinding', 'ClusterRole', 'ClusterRoleBinding',
        ):
            self.assertEqual(items_of(result, kind), [], kind)


class InputValidationTests(unittest.TestCase):
    def test_requires_explicit_digest_pinned_postgres16_image_and_no_credentials(self):
        parameters = inspect.signature(draft.build_manifests).parameters
        self.assertEqual(tuple(parameters), (
            'image', 'max_connections', 'cpu_request', 'memory_request',
            'cpu_limit', 'memory_limit',
        ))
        self.assertIs(parameters['image'].default, inspect.Parameter.empty)
        self.assertEqual(
            parameters['image'].kind, inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
        for name in parameters:
            self.assertNotIn('password', name.lower())
            self.assertNotIn('secret', name.lower())
            self.assertNotIn('token', name.lower())
        with self.assertRaises(TypeError):
            draft.build_manifests()

        for valid in (
            IMAGE,
            'ghcr.io/cloudnative-pg/postgresql:16.17-system-trixie@sha256:' + 'f' * 64,
        ):
            with self.subTest(image=valid):
                rendered = render(image=valid)
                for cluster in clusters(rendered):
                    self.assertEqual(cluster['spec']['imageName'], valid)

        for invalid in (
            None, '', False, 1, [], 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie',
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 63,
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'A' * 64,
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'g' * 64,
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 65,
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64 + '\n',
            'ghcr.io/cloudnative-pg/postgresql:15.16-system-trixie@sha256:' + 'a' * 64,
            'ghcr.io/cloudnative-pg/postgresql:17.0-system-trixie@sha256:' + 'a' * 64,
            'ghcr.io/cloudnative-pg/postgresql:16.16-bookworm@sha256:' + 'a' * 64,
            'docker.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64,
            'ghcr.io/cloudnative-pg/postgresql:latest@sha256:' + 'a' * 64,
            'user:pass@ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64,
        ):
            with self.subTest(image=invalid):
                with self.assertRaises(draft.CnpgProfileError):
                    render(image=invalid)

    def test_max_connections_accepts_only_20_or_100(self):
        for valid in (20, 100):
            with self.subTest(max_connections=valid):
                rendered = render(max_connections=valid)
                for cluster in clusters(rendered):
                    self.assertEqual(
                        cluster['spec']['postgresql']['parameters']['max_connections'],
                        str(valid),
                    )
                    self.assertEqual(
                        cluster['spec']['postgresql']['synchronous'],
                        {
                            'method': 'any',
                            'number': 1,
                            'dataDurability': 'required',
                            'failoverQuorum': True,
                        },
                    )
        for invalid in (None, True, False, '20', '100', 20.0, 0, -1, 19, 21, 200):
            with self.subTest(max_connections=invalid):
                with self.assertRaises(draft.CnpgProfileError):
                    render(max_connections=invalid)

    def test_resource_bounds_are_configurable_without_changing_consistency(self):
        rendered = render(
            cpu_request='50m',
            memory_request='100Mi',
            cpu_limit='500m',
            memory_limit='1Gi',
        )
        for cluster in clusters(rendered):
            self.assertEqual(cluster['spec']['instances'], 3)
            self.assertEqual(cluster['spec']['resources'], {
                'requests': {'cpu': '50m', 'memory': '100Mi'},
                'limits': {'cpu': '500m', 'memory': '1Gi'},
            })
            self.assertEqual(
                cluster['spec']['postgresql']['synchronous'],
                {
                    'method': 'any',
                    'number': 1,
                    'dataDurability': 'required',
                    'failoverQuorum': True,
                },
            )
            self.assertEqual(cluster['spec']['imageName'], IMAGE)

        boundary = render(
            cpu_request='10m',
            memory_request='32Mi',
            cpu_limit='2000m',
            memory_limit='4Gi',
        )
        for cluster in clusters(boundary):
            self.assertEqual(cluster['spec']['resources'], {
                'requests': {'cpu': '10m', 'memory': '32Mi'},
                'limits': {'cpu': '2000m', 'memory': '4Gi'},
            })

        for field in ('cpu_request', 'cpu_limit'):
            for invalid in (
                None, True, False, '', 0, '0m', '-40m', '040m', '40', '40Mi',
                '9m', '2001m', '999999999999999999m', '40m\n', [],
            ):
                with self.subTest(field=field, value=invalid):
                    with self.assertRaises(draft.CnpgProfileError):
                        render(**{field: invalid})
        for field in ('memory_request', 'memory_limit'):
            for invalid in (
                None, True, False, '', 0, '0Mi', '-80Mi', '080Mi', '16Mi',
                '31Mi', '4097Mi', '5Gi', '80M', '80', '0.5Gi', '80Mi\n', [],
            ):
                with self.subTest(field=field, value=invalid):
                    with self.assertRaises(draft.CnpgProfileError):
                        render(**{field: invalid})
        for invalid in (
            {'cpu_request': '500m', 'cpu_limit': '300m'},
            {'memory_request': '512Mi', 'memory_limit': '320Mi'},
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(draft.CnpgProfileError):
                    render(**invalid)

        with self.assertRaises(draft.CnpgProfileError):
            render(cpu_request='300m', cpu_limit='100m')
        with self.assertRaises(draft.CnpgProfileError):
            render(memory_request='320Mi', memory_limit='100Mi')

    def test_consistency_replica_and_storage_controls_cannot_be_overridden(self):
        for overrides in (
            {'instances': 1},
            {'replicas': 1},
            {'number': 0},
            {'method': 'first'},
            {'dataDurability': 'preferred'},
            {'failoverQuorum': False},
            {'enableSuperuserAccess': True},
            {'storage_size': '10Gi'},
            {'storage_class': 'default'},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(TypeError):
                    render(**overrides)


class DeterminismAndDocumentationTests(unittest.TestCase):
    def test_render_is_deterministic_serializable_and_has_no_io_side_effects(self):
        first = render()
        second = render()
        self.assertEqual(first, second)
        self.assertEqual(json.loads(json.dumps(first)), first)
        snapshot = copy.deepcopy(first)
        self.assertEqual(first, snapshot)
        first['items'][0]['metadata']['name'] = 'tampered'
        self.assertNotEqual(first, snapshot)
        self.assertEqual(render(), snapshot)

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
            'shutil', 'http', 'ssl', 'pathlib2',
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

    def test_official_docs_and_pending_acceptance_are_documented(self):
        self.assertEqual(draft.DOCS_URLS, (
            'https://cloudnative-pg.io/documentation/1.31/cloudnative-pg.v1/',
            'https://cloudnative-pg.io/documentation/1.31/replication/',
            'https://cloudnative-pg.io/documentation/1.31/networking/',
            'https://cloudnative-pg.io/documentation/1.31/declarative_role_management/',
        ))
        module_text = Path(draft.__file__).read_text(encoding='utf-8')
        for url in draft.DOCS_URLS:
            self.assertIn(url, module_text)
        self.assertEqual(
            draft.PENDING_ACCEPTANCE, ('grants', 'restore', 'monitoring', 'network'),
        )
        for phrase in (
            'isolated draft', 'not safe to deploy standalone', 'pending acceptance',
            'NetworkPolicy', 'TLS', 'roles/migrations', 'native metrics',
            'SIEM', 'backups', 'rollback',
        ):
            self.assertIn(phrase, module_text)


if __name__ == '__main__':
    unittest.main()
