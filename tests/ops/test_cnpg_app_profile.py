"""Focused source-only tests for the CNPG application/database TLS adapter."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.vps import cnpg_app_profile as adapter
from scripts.vps import cnpg_four_profile as profiles
from scripts.vps import cnpg_network_profile as network

QUERY = 'sslmode=verify-full&sslrootcert=/etc/vault-db-ca/ca.crt'


def fixture():
    apps = []
    jobs = []
    for profile in profiles.domain_profiles():
        domain = profile.domain
        db_secret = domain + '-db'
        app_container = {
            'name': domain,
            'env': [
                {
                    'name': 'RUNTIME_DB_PASSWORD',
                    'valueFrom': {'secretKeyRef': {'name': db_secret, 'key': 'runtime-password'}},
                },
                {
                    'name': domain.upper() + '_DATABASE_URL',
                    'value': (
                        f'postgres://{profile.runtime}:$(RUNTIME_DB_PASSWORD)@'
                        f'{domain}-postgres:5432/{profile.database}?sslmode=disable'
                    ),
                },
                {
                    'name': domain.upper() + '_REDIS_PASSWORD',
                    'valueFrom': {'secretKeyRef': {'name': 'redis', 'key': 'password'}},
                },
            ],
            'volumeMounts': [
                {'name': 'rpc', 'mountPath': '/run/secrets/rpc', 'readOnly': True},
            ],
        }
        app = {
            'apiVersion': 'apps/v1',
            'kind': 'Deployment',
            'metadata': {'name': domain, 'namespace': profiles.APP_NAMESPACE},
            'spec': {
                'template': {
                    'metadata': {'labels': {'app': domain}},
                    'spec': {
                        'automountServiceAccountToken': False,
                        'containers': [app_container],
                        'volumes': [
                            {'name': 'rpc', 'secret': {'secretName': 'rpc-' + domain}},
                        ],
                    },
                },
            },
        }
        apps.append(app)

        if domain == 'calls':
            command = '/usr/local/bin/calls-migrate'
            url_name = 'CALLS_DATABASE_URL'
            runtime_password = 'CALLS_RUNTIME_DB_PASSWORD'
        else:
            command = '/usr/local/bin/migrate'
            url_name = 'MIGRATION_DATABASE_URL'
            runtime_password = 'MIGRATION_RUNTIME_PASSWORD'
        job_env = [
            {
                'name': 'OWNER_PASSWORD',
                'valueFrom': {'secretKeyRef': {'name': db_secret, 'key': 'owner-password'}},
            },
            {
                'name': url_name,
                'value': (
                    f'postgres://{profile.owner}:$(OWNER_PASSWORD)@'
                    f'{domain}-postgres:5432/{profile.database}?sslmode=disable'
                ),
            },
            {
                'name': runtime_password,
                'valueFrom': {'secretKeyRef': {'name': db_secret, 'key': 'runtime-password'}},
            },
        ]
        if domain != 'calls':
            job_env.insert(0, {'name': 'MIGRATION_SERVICE', 'value': domain})
        job = {
            'apiVersion': 'batch/v1',
            'kind': 'Job',
            'metadata': {'name': domain + '-migrate', 'namespace': profiles.APP_NAMESPACE},
            'spec': {
                'template': {
                    'metadata': {'labels': {'app': domain + '-migrate'}},
                    'spec': {
                        'automountServiceAccountToken': False,
                        'containers': [{
                            'name': domain + '-migrate',
                            'command': [command],
                            'env': job_env,
                        }],
                    },
                },
            },
        }
        jobs.append(job)
    return apps, jobs


def deployment_patch(plan, index):
    return plan['deployments'][index]['strategic_merge_patch']['spec']['template']['spec']


class PositivePlanTests(unittest.TestCase):
    def test_all_four_domains_get_exact_verify_full_urls_ca_and_preprovisioned_jobs(self):
        apps, jobs = fixture()
        original = copy.deepcopy((apps, jobs))
        plan = adapter.build_cutover_plan(apps, jobs)
        self.assertEqual((apps, jobs), original)
        self.assertEqual(plan['activation'], False)
        self.assertEqual(plan['status'], adapter.DRAFT_STATUS)
        self.assertEqual(plan['pending_ca_lifecycle'], list(adapter.CA_LIFECYCLE))
        self.assertEqual(len(plan['deployments']), 4)
        self.assertEqual(len(plan['migration_jobs']), 4)
        self.assertEqual(len(plan['configmaps']), 4)
        self.assertEqual(plan['app_egress'], network.build_app_egress())

        for index, (profile, patch, job, configmap) in enumerate(zip(
                profiles.domain_profiles(), plan['deployments'],
                plan['migration_jobs'], plan['configmaps'])):
            domain = profile.domain
            self.assertEqual(patch['name'], domain)
            self.assertEqual(patch['namespace'], profiles.APP_NAMESPACE)
            pod = deployment_patch(plan, index)
            container, = pod['containers']
            self.assertEqual(container['name'], domain)
            self.assertEqual(container['env'], [{
                'name': domain.upper() + '_DATABASE_URL',
                'value': (
                    f'postgres://{profile.runtime}:$(RUNTIME_DB_PASSWORD)@'
                    f'{profile.primary_fqdn}:5432/{profile.database}?{QUERY}'
                ),
            }])
            self.assertEqual(container['volumeMounts'], [{
                'name': adapter.CA_VOLUME_NAME,
                'mountPath': '/etc/vault-db-ca',
                'readOnly': True,
            }])
            volume, = pod['volumes']
            self.assertEqual(volume['name'], adapter.CA_VOLUME_NAME)
            self.assertEqual(volume['configMap'], {
                'name': domain + '-cnpg-db-ca',
                'defaultMode': 0o444,
                'items': [{'key': 'ca.crt', 'path': 'ca.crt'}],
            })
            self.assertNotIn('secret', volume)

            job_metadata = job['metadata']
            self.assertEqual(job_metadata, {
                'name': domain + '-migrate',
                'namespace': profiles.APP_NAMESPACE,
            })
            job_spec = job['spec']['template']['spec']
            job_container, = job_spec['containers']
            env = job_container['env']
            self.assertIn({
                'name': 'OWNER_PASSWORD',
                'valueFrom': {'secretKeyRef': {'name': domain + '-db', 'key': 'owner-password'}},
            }, env)
            url_env, = [item for item in env if item['name'].endswith('_DATABASE_URL')]
            self.assertEqual(url_env['value'], (
                f'postgres://{profile.owner}:$(OWNER_PASSWORD)@'
                f'{profile.primary_fqdn}:5432/{profile.database}?{QUERY}'
            ))
            mode = 'CALLS_RUNTIME_ROLE_MODE' if domain == 'calls' else 'MIGRATION_RUNTIME_MODE'
            self.assertIn({'name': mode, 'value': 'preprovisioned'}, env)
            self.assertFalse(any(
                item.get('valueFrom', {}).get('secretKeyRef', {}).get('key') == 'runtime-password'
                for item in env
            ))
            if domain != 'calls':
                self.assertIn({'name': 'MIGRATION_SERVICE', 'value': domain}, env)
            self.assertEqual(job_spec['volumes'], [volume])
            self.assertEqual(job_container['volumeMounts'], container['volumeMounts'])
            self.assertNotIn('PRIVATE KEY', json.dumps(job))

            self.assertEqual(configmap['kind'], 'ConfigMap')
            self.assertEqual(configmap['apiVersion'], 'v1')
            self.assertEqual(configmap['metadata']['name'], domain + '-cnpg-db-ca')
            self.assertEqual(configmap['metadata']['namespace'], profiles.APP_NAMESPACE)
            self.assertNotIn('data', configmap)
            self.assertNotIn('binaryData', configmap)
            self.assertNotIn('secret', json.dumps(configmap).lower())

    def test_helpers_and_plan_are_deterministic_and_serializable(self):
        apps, jobs = fixture()
        first = adapter.build_cutover_plan(apps, jobs)
        second = adapter.build_cutover_plan(apps, jobs)
        self.assertEqual(first, second)
        self.assertEqual(json.loads(json.dumps(first)), first)
        self.assertIs(adapter.build_plan, adapter.build_cutover_plan)
        self.assertIs(adapter.build_app_plan, adapter.build_cutover_plan)
        self.assertEqual(adapter.CA_CERT_PATH, '/etc/vault-db-ca/ca.crt')
        self.assertEqual(adapter.TLS_QUERY, QUERY)
        self.assertIn('ca.crt', adapter.CA_KEY)


class FailClosedTests(unittest.TestCase):
    def assert_rejected(self, mutate, *, jobs=False):
        apps, job_objects = fixture()
        mutate(apps if not jobs else job_objects)
        with self.assertRaises(adapter.CnpgAppProfileError):
            adapter.build_cutover_plan(apps, job_objects)

    def test_bad_urls_roles_and_secret_refs_fail_closed(self):
        def app_container(objects):
            return objects[0]['spec']['template']['spec']['containers'][0]

        def job_container(objects):
            return objects[0]['spec']['template']['spec']['containers'][0]

        cases = []

        def url_mutant(value):
            def mutate(apps):
                app_container(apps)['env'][1]['value'] = value
            return mutate

        cases.extend([
            url_mutant('postgres://auth_app:$(RUNTIME_DB_PASSWORD)@auth-postgres:5432/auth_db?sslmode=require'),
            url_mutant('postgres://auth_app:$(RUNTIME_DB_PASSWORD)@auth-postgres:5432/auth_db?sslmode=verify-full'),
            url_mutant('postgres://auth:$(RUNTIME_DB_PASSWORD)@auth-postgres:5432/auth_db?sslmode=disable'),
            url_mutant('postgres://auth_app:$(RUNTIME_DB_PASSWORD)@auth-postgres-ha:5432/auth_db?sslmode=disable'),
            url_mutant('postgres://auth_app:$(RUNTIME_DB_PASSWORD)@auth-postgres:5432/chat_db?sslmode=disable'),
            lambda apps: app_container(apps)['env'].__setitem__(
                0, {'name': 'RUNTIME_DB_PASSWORD',
                    'valueFrom': {'secretKeyRef': {'name': 'auth-db', 'key': 'owner-password'}}}),
            lambda apps: app_container(apps)['env'].__setitem__(
                0, {'name': 'RUNTIME_DB_PASSWORD',
                    'valueFrom': {'secretKeyRef': {'name': 'auth-postgres-ha-runtime', 'key': 'password'}}}),
            lambda apps: app_container(apps)['env'].append(
                {'name': 'OWNER_PASSWORD', 'valueFrom': {'secretKeyRef': {'name': 'auth-db', 'key': 'owner-password'}}}),
            lambda apps: app_container(apps)['env'].append(
                {'name': 'UNEXPECTED', 'valueFrom': {'secretKeyRef': {'name': 'chat-db', 'key': 'password'}}}),
            lambda apps: app_container(apps)['env'].append({'name': 'EXTRA_DATABASE_URL', 'value': 'postgres://x'}),
        ])
        for mutate in cases:
            with self.subTest(mutate=mutate):
                self.assert_rejected(mutate)

        job_cases = [
            lambda jobs: job_container(jobs)['command'].__setitem__(0, '/bin/sh'),
            lambda jobs: job_container(jobs).__setitem__('args', ['--managed']),
            lambda jobs: job_container(jobs)['env'].append({'name': 'MIGRATION_RUNTIME_MODE', 'value': 'managed'}),
            lambda jobs: job_container(jobs).__setitem__(
                'env', [item for item in job_container(jobs)['env']
                        if item['name'] != 'MIGRATION_RUNTIME_PASSWORD']),
            lambda jobs: next(
                item for item in job_container(jobs)['env'] if item['name'] == 'OWNER_PASSWORD'
            ).__setitem__('valueFrom', {'secretKeyRef': {'name': 'auth-db', 'key': 'runtime-password'}}),
            lambda jobs: job_container(jobs)['env'].append(
                {'name': 'EXTRA', 'valueFrom': {'secretKeyRef': {'name': 'auth-postgres-ha-owner', 'key': 'password'}}}),
        ]
        for mutate in job_cases:
            with self.subTest(mutate=mutate):
                self.assert_rejected(mutate, jobs=True)

    def test_identity_shape_and_bounds_fail_closed(self):
        cases = []
        for mutation in (
            lambda apps: apps[0]['metadata'].__setitem__('namespace', 'other'),
            lambda apps: apps[0]['spec']['template']['metadata']['labels'].__setitem__('app', 'chat'),
            lambda apps: apps[0]['spec']['template']['spec'].__setitem__('automountServiceAccountToken', True),
            lambda apps: apps[0]['spec']['template']['spec'].__setitem__('initContainers', []),
            lambda apps: apps[0]['spec']['template']['spec'].__setitem__('initContainers', [{'name': 'x'}]),
            lambda apps: apps[0]['spec']['template']['spec']['containers'][0].__setitem__('envFrom', [{}]),
            lambda apps: apps[0]['spec']['template']['spec'].__setitem__('containers', []),
            lambda apps: apps[0]['spec']['template']['spec']['containers'][0]['env'].append(
                {'name': 'RUNTIME_DB_PASSWORD', 'value': 'duplicate'}),
            lambda apps: apps[0]['spec']['template']['spec']['containers'][0]['env'].append(
                {'value': 'missing-name'}),
            lambda apps: apps[0]['spec']['template']['spec']['containers'][0]['env'][1].__setitem__('value', 3),
            lambda apps: apps.append(copy.deepcopy(apps[0])),
            lambda apps: apps.__setitem__(0, 'not-a-dict'),
            lambda apps: apps.__setitem__(0, {'kind': 'Deployment', 'apiVersion': 'v1',
                                              'metadata': {'name': 'auth', 'namespace': profiles.APP_NAMESPACE}}),
        ):
            cases.append(mutation)
        for mutate in cases:
            with self.subTest(mutate=mutate):
                self.assert_rejected(mutate)

        apps, jobs = fixture()
        self.assert_rejected(lambda objects: objects.extend(copy.deepcopy(objects)), jobs=False)

        apps, jobs = fixture()
        with self.assertRaises(adapter.CnpgAppProfileError):
            adapter.build_cutover_plan('not-a-list', jobs)
        apps, jobs = fixture()
        with self.assertRaises(adapter.CnpgAppProfileError):
            adapter.build_cutover_plan(apps, jobs + [copy.deepcopy(jobs[0])])

    def test_conflicting_ca_volume_mount_env_and_extra_trust_fail_closed(self):
        def spec(apps):
            return apps[0]['spec']['template']['spec']

        def container(apps):
            return spec(apps)['containers'][0]

        def job_spec(jobs):
            return jobs[0]['spec']['template']['spec']

        def job_container(jobs):
            return job_spec(jobs)['containers'][0]

        app_cases = [
            lambda apps: spec(apps).setdefault('volumes', []).append(
                {'name': 'vault-db-ca', 'configMap': {'name': 'other'}}),
            lambda apps: spec(apps).setdefault('volumes', []).append(
                {'name': 'existing-ca', 'configMap': {'name': 'existing-ca'}}),
            lambda apps: spec(apps).setdefault('volumes', []).append(
                {'name': 'other', 'configMap': {'name': 'auth-cnpg-db-ca'}}),
            lambda apps: container(apps).setdefault('volumeMounts', []).append(
                {'name': 'other', 'mountPath': '/etc/vault-db-ca', 'readOnly': True}),
            lambda apps: container(apps).setdefault('volumeMounts', []).append(
                {'name': 'other', 'mountPath': '/etc/vault-db-ca/ca.crt', 'readOnly': True}),
            lambda apps: container(apps).setdefault('volumeMounts', []).append(
                {'name': 'vault-db-ca', 'mountPath': '/other', 'readOnly': True}),
            lambda apps: container(apps).setdefault('volumeMounts', []).append(
                {'name': 'other', 'mountPath': '/etc', 'readOnly': True}),
            lambda apps: container(apps)['env'].append({'name': 'PGSSLROOTCERT', 'value': '/etc/other/ca.crt'}),
            lambda apps: container(apps)['env'].append({'name': 'SSL_CERT_FILE', 'value': '/etc/other/ca.crt'}),
            lambda apps: container(apps)['env'].append({'name': 'EXTRA_CA_CERTS', 'value': '/etc/other/ca.crt'}),
            lambda apps: container(apps)['env'].append({'name': 'PGSSLMODE', 'value': 'require'}),
            lambda apps: container(apps)['env'].append({'name': 'TRUST', 'value': 'sslrootcert=/etc/other/ca.crt'}),
            lambda apps: container(apps)['env'].append(
                {'name': 'EXTRA', 'value': 'sslmode=verify-full'}),
            lambda apps: spec(apps).__setitem__('volumes', 'bad'),
            lambda apps: spec(apps).__setitem__('volumes', [{'name': 'ok'}, 'bad']),
            lambda apps: container(apps).__setitem__('volumeMounts', 'bad'),
        ]
        for mutate in app_cases:
            with self.subTest(kind='app', mutate=mutate):
                self.assert_rejected(mutate)

        job_cases = [
            lambda jobs: job_spec(jobs).__setitem__('volumes', [{'name': 'vault-db-ca'}]),
            lambda jobs: job_container(jobs).__setitem__('volumeMounts', [
                {'name': 'other', 'mountPath': '/etc/vault-db-ca', 'readOnly': True},
            ]),
            lambda jobs: job_container(jobs)['env'].append({'name': 'PGSSLROOTCERT', 'value': '/etc/other/ca.crt'}),
        ]
        for mutate in job_cases:
            with self.subTest(kind='job', mutate=mutate):
                self.assert_rejected(mutate, jobs=True)


class DocumentationAndIsolationTests(unittest.TestCase):
    def test_pending_ca_lifecycle_and_no_io_or_secret_data(self):
        source = Path(adapter.__file__).read_text(encoding='utf-8')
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
            'shutil', 'http', 'ssl', 'pathlib2', 'tempfile',
        }), imports)
        self.assertFalse(any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {'open', 'eval', 'exec', 'compile'}
            for node in ast.walk(tree)
        ))
        self.assertNotIn('if __name__', source)
        for phrase in (
            'public CA', 'ca.crt', 'ConfigMap', 'validation', 'lifecycle',
            'rotation', 'installation', 'not safe to deploy standalone',
            'pending', 'activation', 'verify-full',
            'sslrootcert=/etc/vault-db-ca/ca.crt', 'no private key',
            'Secret data', 'no downgrade', 'extra trust bundle',
        ):
            self.assertIn(phrase.lower(), source.lower())
        self.assertEqual(adapter.ACTIVATION_PERFORMED, False)
        self.assertTrue(any(item.startswith('CA public certificate copy') for item in adapter.PENDING_ACCEPTANCE))
        self.assertTrue(any('rotation' in item for item in adapter.CA_LIFECYCLE))
        self.assertTrue(any('installation' in item for item in adapter.CA_LIFECYCLE))

        apps, jobs = fixture()
        plan = adapter.build_cutover_plan(apps, jobs)
        serialized = json.dumps(plan)
        self.assertNotIn('PRIVATE KEY', serialized)
        self.assertNotIn('BEGIN CERTIFICATE', serialized)
        self.assertNotIn('stringData', serialized)
        self.assertNotIn('"kind": "Secret"', serialized)


if __name__ == '__main__':
    unittest.main()
