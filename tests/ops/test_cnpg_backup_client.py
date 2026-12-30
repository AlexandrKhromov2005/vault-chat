"""Synthetic source-only tests for the CNPG backup client profile."""
from __future__ import annotations

import ast
import dataclasses
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.vps import cnpg_backup_client as client
from scripts.vps import cnpg_backup_preflight as preflight
from scripts.vps import cnpg_four_profile as profiles

RUN = 'deadbeefdeadbeef'
RUN2 = '0123456789abcdef'
IMAGE = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
IMAGE_ALT = 'ghcr.io/cloudnative-pg/postgresql:16.17-system-trixie@sha256:' + 'f' * 64
OFFSETS = {'auth': 1, 'chat': 2, 'media': 3, 'calls': 4}


def plan_for(domain):
    profile = profiles.DOMAIN_PROFILES[domain]
    return preflight.BackupRestorePlan(
        domain=profile.domain,
        namespace=profile.namespace,
        service_name=profile.base + '-rw',
        service_address=profile.primary_fqdn,
        service_uid=f"service-{domain}-uid",
        service_cluster_ip="10.43.0.10",
        pod_name=profile.base + '-1',
        pod_uid=f'uid-{profile.domain}',
        pod_ip=f'10.42.{OFFSETS[domain]}.11',
        port=5432,
        database=profile.database,
        role=profile.owner,
    )


class BackupClientTests(unittest.TestCase):
    def test_all_domains_get_bounded_no_sa_client_with_tls_ca_and_only_secret_ref(self):
        for profile in profiles.domain_profiles():
            with self.subTest(domain=profile.domain):
                manifest = client.build_client(profile.domain, RUN, IMAGE)
                self.assertEqual(manifest['apiVersion'], 'v1')
                self.assertEqual(manifest['kind'], 'Pod')
                self.assertEqual(manifest['metadata']['name'], f'cnpg-backup-{profile.domain}-{RUN}')
                self.assertEqual(manifest['metadata']['namespace'], profiles.APP_NAMESPACE)
                self.assertEqual(manifest['metadata']['labels'], {
                    'app': profile.domain + '-migrate',
                    'vault-backup-run': RUN,
                })
                spec = manifest['spec']
                self.assertEqual(spec['restartPolicy'], 'Never')
                self.assertEqual(spec['activeDeadlineSeconds'], 900)
                self.assertEqual(spec['terminationGracePeriodSeconds'], 5)
                self.assertFalse(spec['automountServiceAccountToken'])
                self.assertNotIn('serviceAccountName', spec)
                self.assertNotIn('serviceAccount', spec)
                self.assertFalse(spec['enableServiceLinks'])
                pod_security = spec['securityContext']
                self.assertTrue(pod_security['runAsNonRoot'])
                self.assertEqual(pod_security['runAsUser'], client.CLIENT_UID)
                self.assertEqual(pod_security['runAsGroup'], client.CLIENT_UID)
                self.assertGreater(pod_security['runAsUser'], 0)
                self.assertEqual(pod_security['seccompProfile'], {'type': 'RuntimeDefault'})

                self.assertEqual(len(spec['containers']), 1)
                container, = spec['containers']
                self.assertEqual(container['name'], 'postgres-client')
                self.assertEqual(container['image'], IMAGE)
                self.assertEqual(container['imagePullPolicy'], 'IfNotPresent')
                self.assertEqual(container['command'], ['sleep', '900'])
                self.assertNotIn('args', container)
                self.assertNotIn('ports', container)
                self.assertEqual(container['readinessProbe'], {
                    'exec': {'command': ['false']},
                    'periodSeconds': 5,
                })
                security = container['securityContext']
                self.assertFalse(security['allowPrivilegeEscalation'])
                self.assertTrue(security['readOnlyRootFilesystem'])
                self.assertEqual(security['capabilities'], {'drop': ['ALL']})
                self.assertFalse(security.get('privileged', False))
                self.assertEqual(container['resources'], {
                    'requests': {'cpu': '10m', 'memory': '16Mi'},
                    'limits': {'cpu': '250m', 'memory': '128Mi'},
                })

                env = container['env']
                names = [item['name'] for item in env]
                self.assertEqual(len(names), len(set(names)))
                by_name = {item['name']: item for item in env}
                self.assertEqual(by_name['PGPASSWORD'], {
                    'name': 'PGPASSWORD',
                    'valueFrom': {
                        'secretKeyRef': {
                            'name': profile.domain + '-db',
                            'key': 'owner-password',
                        },
                    },
                })
                self.assertNotIn('value', by_name['PGPASSWORD'])
                self.assertEqual(by_name['PGCONNECT_TIMEOUT'], {
                    'name': 'PGCONNECT_TIMEOUT', 'value': '5',
                })
                self.assertEqual(by_name['PGSSLMODE'], {
                    'name': 'PGSSLMODE', 'value': 'verify-full',
                })
                self.assertEqual(by_name['PGSSLROOTCERT'], {
                    'name': 'PGSSLROOTCERT', 'value': '/etc/vault-db-ca/ca.crt',
                })
                self.assertEqual(
                    [item['name'] for item in env if 'valueFrom' in item],
                    ['PGPASSWORD'],
                )
                for item in env:
                    if item['name'] != 'PGPASSWORD':
                        self.assertIn('value', item)
                        self.assertNotIn('valueFrom', item)
                        self.assertNotIn('secretKeyRef', item)

                self.assertEqual(container['volumeMounts'], [{
                    'name': client.CA_VOLUME_NAME,
                    'mountPath': client.CA_MOUNT_PATH,
                    'readOnly': True,
                }])
                self.assertEqual(spec['volumes'], [{
                    'name': client.CA_VOLUME_NAME,
                    'configMap': {
                        'name': profile.domain + '-cnpg-db-ca',
                        'defaultMode': 0o444,
                        'items': [{'key': 'ca.crt', 'path': 'ca.crt'}],
                    },
                }])
                volume, = spec['volumes']
                self.assertNotIn('secret', volume)
                self.assertNotIn('data', volume['configMap'])
                self.assertNotIn('binaryData', volume['configMap'])

                serialized = json.dumps(manifest)
                self.assertEqual(json.loads(serialized), manifest)
                for forbidden in (
                    'PRIVATE KEY',
                    'BEGIN CERTIFICATE',
                    'stringData',
                    '"kind": "Secret"',
                    'runtime-password',
                ):
                    self.assertNotIn(forbidden, serialized)
                self.assertNotIn('"kind": "Service"', serialized)

    def test_constants_and_helpers_match_reviewed_cnpg_profiles(self):
        self.assertEqual(client.CA_CONFIGMAP_SUFFIX, '-cnpg-db-ca')
        self.assertEqual(client.CA_KEY, 'ca.crt')
        self.assertEqual(client.CA_MOUNT_PATH, '/etc/vault-db-ca')
        self.assertEqual(client.CA_CERT_PATH, '/etc/vault-db-ca/ca.crt')
        self.assertEqual(client.CA_VOLUME_NAME, 'vault-db-ca')
        self.assertEqual(client.MAX_CLIENT_LIFETIME, 1800)
        self.assertEqual(client.POSTGRES_IMAGE_TAG, '16.16-system-trixie')
        self.assertEqual(client.POSTGRES_IMAGE_REPOSITORY, 'ghcr.io/cloudnative-pg/postgresql')
        self.assertEqual(client.OWNER_SECRET_KEY, 'owner-password')
        self.assertFalse(client.ACTIVATION_PERFORMED)
        self.assertEqual(client.validate_image(IMAGE), IMAGE)
        self.assertEqual(client.validate_image(IMAGE_ALT), IMAGE_ALT)
        requirements = ' '.join(client.CALLER_REQUIREMENTS).lower()
        for phrase in (
            'quiesce', 'encrypted', 'fingerprint', 'pvc', 'reverse transfer',
            'destructive ddl', 'drop', 'clean', 'partial restore',
        ):
            self.assertIn(phrase, requirements)

    def test_run_id_is_fresh_bounded_and_unique_in_name_and_label(self):
        first = client.build_client('chat', RUN, IMAGE)
        second = client.build_client('chat', RUN2, IMAGE)
        self.assertNotEqual(first['metadata']['name'], second['metadata']['name'])
        self.assertNotEqual(
            first['metadata']['labels']['vault-backup-run'],
            second['metadata']['labels']['vault-backup-run'],
        )
        for run in ('../etc', 'A' * 16, '123', '', None, 123, 'deadbeefdeadbee', 'deadbeefdeadbeef0'):
            with self.subTest(run=run):
                with self.assertRaises(ValueError):
                    client.build_client('auth', run, IMAGE)

    def test_invalid_domains_lifetimes_and_images_fail_closed(self):
        for domain in ('', 'Chat', '../auth', 'gateway', None, ['auth']):
            with self.subTest(domain=domain):
                with self.assertRaises(ValueError):
                    client.build_client(domain, RUN, IMAGE)
        for lifetime in (30, 900, client.MAX_CLIENT_LIFETIME):
            with self.subTest(valid_lifetime=lifetime):
                self.assertEqual(
                    client.build_client('auth', RUN, IMAGE, lifetime)['spec']['activeDeadlineSeconds'],
                    lifetime,
                )
        for lifetime in (True, False, 0, 29, 1801, 900.0, '900', None):
            with self.subTest(invalid_lifetime=lifetime):
                with self.assertRaises(ValueError):
                    client.build_client('auth', RUN, IMAGE, lifetime)
        for image in (
            None, '', False, 1, [],
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie',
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
            with self.subTest(image=image):
                with self.assertRaises(ValueError) as raised:
                    client.build_client('auth', RUN, image)
                self.assertNotIn('user:pass', str(raised.exception))
                with self.assertRaises(ValueError):
                    client.validate_image(image)

    def test_observe_argv_and_sql_observation_are_argv_only_and_secret_free(self):
        for domain in profiles.DOMAINS:
            profile = profiles.DOMAIN_PROFILES[domain]
            with self.subTest(domain=domain):
                argv = client.observe_argv(domain, RUN)
                self.assertEqual(argv, [
                    '-n', 'vault-chat',
                    'exec', f'cnpg-backup-{domain}-{RUN}',
                    '-c', 'postgres-client',
                    '--',
                    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
                    '-h', profile.primary_fqdn,
                    '-p', '5432',
                    '-U', profile.owner,
                    '-d', profile.database,
                    '-c', client.SQL_OBSERVATION,
                ])
                self.assertIn('-rw.', profile.primary_fqdn)
                joined = ' '.join(argv)
                self.assertNotIn('PGPASSWORD', joined)
                self.assertNotIn('owner-password', joined)
                self.assertNotIn('password', joined.lower())
                self.assertFalse(set(argv) & {'sh', '/bin/sh', 'bash', '/bin/bash'})
                for token in (
                    'current_database()', "'database'", 'session_user',
                    'pg_is_in_recovery()', "'pg_is_in_recovery'",
                    'inet_server_addr()', 'inet_server_port()',
                    'pg_stat_ssl', "'ssl'", 'current_user=session_user',
                ):
                    self.assertIn(token, client.SQL_OBSERVATION)
                self.assertNotIn('password', client.SQL_OBSERVATION.lower())
        with self.assertRaises(ValueError):
            client.observe_argv('bad', RUN)
        with self.assertRaises(ValueError):
            client.observe_argv('chat', '../etc')

    def test_transfer_argv_is_verified_target_only_without_destructive_ddl(self):
        for domain in profiles.DOMAINS:
            profile = profiles.DOMAIN_PROFILES[domain]
            plan = plan_for(domain)
            name = f'cnpg-backup-{domain}-{RUN}'
            connection = [
                '-h', profile.primary_fqdn,
                '-p', '5432',
                '-U', profile.owner,
                '-d', profile.database,
            ]
            with self.subTest(domain=domain):
                dump = client.transfer_argv(plan, RUN)
                self.assertEqual(dump, [
                    '-n', 'vault-chat', 'exec', name,
                    '-c', 'postgres-client', '--',
                    'pg_dump', '--format=custom', *connection,
                ])
                self.assertEqual(client.transfer_argv(plan, RUN, restore=False), dump)
                restore = client.transfer_argv(plan, RUN, restore=True)
                self.assertEqual(restore, [
                    '-n', 'vault-chat', 'exec', '-i', name,
                    '-c', 'postgres-client', '--',
                    'pg_restore', '--no-owner', '--no-acl', '--exit-on-error', '--single-transaction',
                    *connection,
                ])
                self.assertIn('-i', restore)
                self.assertNotIn('-i', dump)
                for argv in (dump, restore):
                    joined = ' '.join(argv)
                    self.assertNotIn('PGPASSWORD', joined)
                    self.assertNotIn('owner-password', joined)
                    self.assertNotIn('password', joined.lower())
                    self.assertFalse(set(argv) & {'sh', '/bin/sh', 'bash', '/bin/bash'})
                for forbidden in (
                    '--clean', '-c', '--create', '-C', '--drop', '--if-exists',
                                    ):
                    self.assertNotIn(forbidden, restore[restore.index('--')+1:])
                self.assertIn('--single-transaction', restore[restore.index('--')+1:])

    def test_transfer_argv_refuses_tampered_mismatched_or_unknown_inputs(self):
        plan = plan_for('chat')
        mutations = [
            dataclasses.replace(plan, domain='auth'),
            dataclasses.replace(plan, namespace=profiles.DOMAIN_PROFILES['auth'].namespace),
            dataclasses.replace(plan, service_name=profiles.DOMAIN_PROFILES['chat'].base),
            dataclasses.replace(plan, service_name=profiles.DOMAIN_PROFILES['auth'].base + '-rw'),
            dataclasses.replace(
                plan,
                service_address=profiles.DOMAIN_PROFILES['chat'].base
                + '.vault-cnpg-chat.svc.cluster.local',
            ),
            dataclasses.replace(plan, service_address='other.invalid'),
            dataclasses.replace(plan, database='auth_db'),
            dataclasses.replace(plan, role='chat_app'),
            dataclasses.replace(plan, port=5433),
            dataclasses.replace(plan, port=True),
            dataclasses.replace(plan, source_only=False),
            dataclasses.replace(plan, recheck_before_and_after=False),
        ]
        for mutated in mutations:
            for restore in (False, True):
                with self.subTest(mutated=mutated, restore=restore):
                    with self.assertRaises(ValueError):
                        client.transfer_argv(mutated, RUN, restore=restore)
        for bad_plan in (None, {}, 'plan', object()):
            with self.subTest(bad_plan=bad_plan):
                with self.assertRaises(ValueError):
                    client.transfer_argv(bad_plan, RUN)
        for bad_restore in (1, 0, 'yes', None, []):
            with self.subTest(bad_restore=bad_restore):
                with self.assertRaises(ValueError):
                    client.transfer_argv(plan, RUN, restore=bad_restore)
        for bad_run in ('../etc', 'A' * 16, '123', None):
            with self.subTest(bad_run=bad_run):
                with self.assertRaises(ValueError):
                    client.transfer_argv(plan, bad_run)

    def test_module_is_pure_source_only_and_documents_pending_limits(self):
        source = Path(client.__file__).read_text(encoding='utf-8')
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
            'unactivated', 'quiesce', 'encrypted', 'fingerprint', 'pvc',
            'reverse transfer', 'destructive ddl', 'drop', 'clean', 'partial',
            'separately verified fresh empty target', 'verify-full',
            '/etc/vault-db-ca/ca.crt', 'configmap', 'ca private key',
            'no tls downgrade', 'secret value', 'patroni fallback',
            'nats remains standalone', 'siem is not activated', 'cutover',
            'activation', 'production claim',
        ):
            self.assertIn(phrase, lowered)


if __name__ == '__main__':
    unittest.main()
