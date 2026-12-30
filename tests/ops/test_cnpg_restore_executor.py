"""Mocked-I/O tests for the fresh-target CNPG logical restore executor.

No command, cluster, network, secret or marker write is executed.
"""
from __future__ import annotations

import copy
import dataclasses
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import cnpg_active_profile as active  # noqa: E402
from scripts.vps import cnpg_backup_client as backup_client  # noqa: E402
from scripts.vps import cnpg_backup_executor as backup_executor  # noqa: E402
from scripts.vps import cnpg_backup_preflight as preflight  # noqa: E402
from scripts.vps import cnpg_restore_executor as restore_executor  # noqa: E402

DOMAIN = 'chat'
RUN = 'deadbeefdeadbeef'
POSTGRES = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
OPERATOR = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'b' * 64
CLIENT_UID = '11111111-1111-4111-8111-111111111111'
FOREIGN_UID = '22222222-2222-4222-8222-222222222222'
ARCHIVE_BYTES = b'PGDMP-synthetic-binary-restore\x00\x01\r\n' + bytes(range(32))
SECRET_VALUE = 'synthetic-owner-password-value-do-not-echo'
SECRET_URL = 'postgres://chat:' + SECRET_VALUE + '@db.invalid:5432/chat_db'

PROFILE = active.parse_stage_only_profile(
    postgres_image=POSTGRES,
    operator_image=OPERATOR,
)
_UNSET = object()
ACTIVE_PROFILE = active.parse_active_profile(json.dumps({
    'version': 1,
    'postgres_image': POSTGRES,
    'operator_image': OPERATOR,
    'storage_profile': 'four-independent-strict-sync-3',
    'nats_profile': 'standalone',
}))


def observation_fixture(primary_ordinal=1):
    base = 'chat-postgres-ha'
    namespace = 'vault-cnpg-chat'
    service_name = base + '-rw'
    service_uid = 'service-chat-uid'
    cluster_ip = '10.43.2.10'
    pods = []
    for ordinal in (1, 2, 3):
        role = 'primary' if ordinal == primary_ordinal else 'replica'
        ip = f'10.42.2.{10 + ordinal}'
        uid = f'00000000-0000-4000-8000-020{ordinal}{primary_ordinal}00000001'
        pods.append({
            'apiVersion': 'v1',
            'kind': 'Pod',
            'metadata': {
                'name': f'{base}-{ordinal}',
                'namespace': namespace,
                'uid': uid,
                'labels': {
                    'cnpg.io/cluster': base,
                    'cnpg.io/instanceRole': role,
                    'cnpg.io/instanceName': f'{base}-{ordinal}',
                },
            },
            'status': {
                'phase': 'Running',
                'podIP': ip,
                'podIPs': [{'ip': ip}],
                'conditions': [
                    {'type': 'Ready', 'status': 'True'},
                    {'type': 'ContainersReady', 'status': 'True'},
                ],
            },
        })
    primary = pods[primary_ordinal - 1]
    service = {
        'apiVersion': 'v1',
        'kind': 'Service',
        'metadata': {
            'name': service_name,
            'namespace': namespace,
            'uid': service_uid,
        },
        'spec': {
            'type': 'ClusterIP',
            'clusterIP': cluster_ip,
            'clusterIPs': [cluster_ip],
            'ipFamilies': ['IPv4'],
            'selector': {
                'cnpg.io/cluster': base,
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
    endpoint_slice = {
        'apiVersion': 'discovery.k8s.io/v1',
        'kind': 'EndpointSlice',
        'metadata': {
            'name': service_name + '-synthetic',
            'namespace': namespace,
            'labels': {
                'kubernetes.io/service-name': service_name,
                'endpointslice.kubernetes.io/managed-by': 'endpointslice-controller.k8s.io',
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
        'ports': [{'name': 'postgres', 'port': 5432, 'protocol': 'TCP'}],
        'endpoints': [{
            'addresses': [primary['status']['podIP']],
            'conditions': {'ready': True, 'serving': True, 'terminating': False},
            'targetRef': {
                'kind': 'Pod',
                'namespace': namespace,
                'name': primary['metadata']['name'],
                'uid': primary['metadata']['uid'],
            },
        }],
    }
    sql_observation = {
        'database': 'chat_db',
        'authenticated_role': 'chat',
        'pg_is_in_recovery': False,
        'server_ip': primary['status']['podIP'],
        'server_port': 5432,
        'ssl': True,
    }
    return {
        'service': service,
        'endpoint_slices': {
            'apiVersion': 'discovery.k8s.io/v1',
            'kind': 'EndpointSliceList',
            'items': [endpoint_slice],
        },
        'pods': {
            'apiVersion': 'v1',
            'kind': 'PodList',
            'metadata': {'resourceVersion': '1'},
            'items': pods,
        },
        'sql_observation': sql_observation,
    }


def make_plan(primary_ordinal=1):
    observations = observation_fixture(primary_ordinal)
    return preflight.build_restore_plan(
        DOMAIN,
        service=observations['service'],
        pods=observations['pods'],
        sql_observation=observations['sql_observation'],
        endpoint_slices=observations['endpoint_slices'],
    )


def fresh_observation(primary_ordinal=1, **overrides):
    sql = observation_fixture(primary_ordinal)['sql_observation']
    values = {
        'database': sql['database'],
        'authenticated_role': sql['authenticated_role'],
        'pg_is_in_recovery': sql['pg_is_in_recovery'],
        'server_ip': sql['server_ip'],
        'server_port': sql['server_port'],
        'ssl': sql['ssl'],
        'client_backends': 0,
        'non_public_schemas': 0,
        'public_schemas': 1,
        'user_relations': 0,
        'user_sequences': 0,
        'user_functions': 0,
        'user_types': 0,
    }
    values.update(overrides)
    return values


def post_observation(primary_ordinal=1, *, user_tables=1):
    sql = observation_fixture(primary_ordinal)['sql_observation']
    return {
        'database': sql['database'],
        'authenticated_role': sql['authenticated_role'],
        'pg_is_in_recovery': sql['pg_is_in_recovery'],
        'server_ip': sql['server_ip'],
        'server_port': sql['server_port'],
        'ssl': sql['ssl'],
        'user_tables': user_tables,
    }


class FakeResult:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def client_pod_fixture(manifest, uid=CLIENT_UID, *, phase='Running', ready=False):
    state = {'running': {'startedAt': '2026-12-25T00:00:00Z'}}
    if phase != 'Running':
        state = {'waiting': {'reason': 'ContainerCreating'}}
    return {
        'apiVersion': 'v1',
        'kind': 'Pod',
        'metadata': {
            'name': manifest['metadata']['name'],
            'namespace': manifest['metadata']['namespace'],
            'labels': copy.deepcopy(manifest['metadata']['labels']),
            'uid': uid,
        },
        'status': {
            'phase': phase,
            'conditions': [{'type': 'Ready', 'status': 'True' if ready else 'False'}],
            'containerStatuses': [{
                'name': 'postgres-client',
                'ready': ready,
                'state': state,
            }],
        },
    }


class FakeBackend:
    def __init__(self):
        self.pod_name = f'cnpg-backup-{DOMAIN}-{RUN}'
        self.calls = []
        self.inputs = []
        self.timeouts = []
        self.created = False
        self.client_pod = None
        self.manifest = None
        self.pod_get_modes = []
        self.after_restore = False
        self.mutate_after_restore = False
        self.observation_ordinal = 1
        self.fresh_override = {}
        self.post_tables = 1
        self.identity_sql_failures = 0
        self.fresh_sql_failures = 0
        self.post_sql_failures = 0
        self.service_failure = False
        self.absence_rc = 0
        self.absence_stdout = ''
        self.create_rc = 0
        self.delete_rc = 0
        self.delete_raises = None
        self.delete_calls = 0
        self.delete_inputs = []
        self.sql_queries = []
        self.foreign_on_cleanup = False
        self.post_sql_done = False
        self.secret_stderr = SECRET_URL + ' ' + SECRET_VALUE

    def observation(self):
        ordinal = self.observation_ordinal
        if self.after_restore and self.mutate_after_restore:
            ordinal = 2
        return observation_fixture(ordinal)

    def _result(self, returncode=0, stdout='', stderr=''):
        return FakeResult(returncode, stdout, stderr)

    def __call__(self, command, *, input_text=None, timeout=None):
        command = list(command)
        self.calls.append(command)
        self.timeouts.append(timeout)
        if input_text is not None:
            self.inputs.append((command, input_text))
        if command[:2] != ['k3s', 'kubectl']:
            raise AssertionError(f'unexpected executable: {command}')
        if command[2:5] == ['-n', backup_executor.APP_NAMESPACE, 'get'] \
                and command[5:7] == ['pod', self.pod_name]:
            if not self.created:
                return self._result(
                    self.absence_rc, self.absence_stdout, self.secret_stderr,
                )
            if self.client_pod is None:
                return self._result(0, '')
            if self.foreign_on_cleanup and self.post_sql_done:
                self.foreign_on_cleanup = False
                foreign = copy.deepcopy(self.client_pod)
                foreign['metadata']['uid'] = FOREIGN_UID
                self.client_pod = foreign
                return self._result(0, json.dumps(foreign))
            mode = self.pod_get_modes.pop(0) if self.pod_get_modes else 'ok'
            if mode == 'error':
                return self._result(1, '', self.secret_stderr)
            if mode == 'absent':
                return self._result(0, '')
            if mode == 'foreign':
                foreign = copy.deepcopy(self.client_pod)
                foreign['metadata']['uid'] = FOREIGN_UID
                return self._result(0, json.dumps(foreign))
            if mode == 'pending':
                pending = copy.deepcopy(self.client_pod)
                pending['status']['phase'] = 'Pending'
                pending['status']['containerStatuses'][0]['state'] = {
                    'waiting': {'reason': 'ContainerCreating'},
                }
                return self._result(0, json.dumps(pending))
            return self._result(0, json.dumps(self.client_pod))

        if command[2:5] == ['-n', backup_executor.APP_NAMESPACE, 'create'] \
                and command[5:7] == ['-f', '-']:
            if self.create_rc:
                return self._result(self.create_rc, '', self.secret_stderr)
            manifest = json.loads(input_text)
            self.manifest = manifest
            self.created = True
            self.client_pod = client_pod_fixture(manifest)
            return self._result(0, json.dumps(self.client_pod))

        if command[2:5] == ['-n', backup_executor.APP_NAMESPACE, 'delete'] \
                and command[5] == '--raw':
            self.delete_calls += 1
            delete_manifest = json.loads(input_text)
            self.delete_inputs.append(delete_manifest)
            if self.delete_raises is not None:
                raise self.delete_raises
            if self.delete_rc:
                return self._result(self.delete_rc, '', self.secret_stderr)
            if self.client_pod is None:
                return self._result(0, '')
            if self.client_pod['metadata']['uid'] != delete_manifest['preconditions']['uid']:
                return self._result(1, '', 'precondition conflict')
            self.client_pod = None
            return self._result(0, '')

        if command[2:4] == ['-n', 'vault-cnpg-chat'] and command[4:5] == ['get']:
            resource = command[5]
            observations = self.observation()
            if resource == 'service':
                if self.service_failure:
                    return self._result(1, '', self.secret_stderr)
                return self._result(0, json.dumps(observations['service']))
            if resource == 'endpointslices':
                return self._result(0, json.dumps(observations['endpoint_slices']))
            if resource == 'pods':
                return self._result(0, json.dumps(observations['pods']))

        if command[2:5] == ['-n', backup_executor.APP_NAMESPACE, 'exec'] \
                and 'psql' in command:
            if not self.created or self.client_pod is None:
                raise AssertionError('SQL observation ran without owned client Pod')
            query = command[-1]
            self.sql_queries.append(query)
            if query == backup_client.SQL_OBSERVATION:
                if self.identity_sql_failures:
                    self.identity_sql_failures -= 1
                    return self._result(1, '', self.secret_stderr)
                return self._result(
                    0, json.dumps(self.observation()['sql_observation']),
                )
            if query == restore_executor.FRESH_TARGET_SQL:
                if self.fresh_sql_failures:
                    self.fresh_sql_failures -= 1
                    return self._result(1, '', self.secret_stderr)
                values = fresh_observation(**self.fresh_override)
                return self._result(0, json.dumps(values))
            if query == restore_executor.POST_RESTORE_SQL:
                if self.post_sql_failures:
                    self.post_sql_failures -= 1
                    return self._result(1, '', self.secret_stderr)
                self.post_sql_done = True
                return self._result(
                    0, json.dumps(post_observation(user_tables=self.post_tables)),
                )
            raise AssertionError(f'unexpected SQL query: {query}')

        raise AssertionError(f'unexpected command: {command}')


class FakeProcess:
    def __init__(
        self,
        backend,
        stdin,
        *,
        returncode=0,
        timeout_once=False,
        read_limit=None,
    ):
        self.backend = backend
        self.stdin = stdin
        self.returncode = returncode
        self.timeout_once = timeout_once
        self.read_limit = read_limit
        self.read_data = None
        self.waits = []
        self.terminated = 0
        self.killed = 0

    def _read(self):
        if self.read_data is not None or self.stdin is None:
            return
        read = getattr(self.stdin, 'read', None)
        if not callable(read):
            return
        if self.read_limit is None:
            self.read_data = read()
        else:
            self.read_data = read(self.read_limit)

    def wait(self, timeout=None):
        self.waits.append(timeout)
        if self.timeout_once:
            self.timeout_once = False
            self._read()
            raise subprocess.TimeoutExpired('k3s', timeout)
        self._read()
        if self.returncode == 0 and self.terminated == 0:
            self.backend.after_restore = True
        return self.returncode

    def terminate(self):
        self.terminated += 1

    def kill(self):
        self.killed += 1


class FakePopen:
    def __init__(self, backend, *, returncode=0, timeout_once=False):
        self.backend = backend
        self.returncode = returncode
        self.timeout_once = timeout_once
        self.calls = []
        self.stdin_inputs = []
        self.processes = []

    def __call__(self, command, *, stdin):
        command = list(command)
        self.calls.append(command)
        self.stdin_inputs.append(stdin)
        process = FakeProcess(
            self.backend,
            stdin,
            returncode=self.returncode,
            timeout_once=self.timeout_once,
            read_limit=8 if self.timeout_once else None,
        )
        self.processes.append(process)
        return process


def invoke(
    backend,
    popen,
    *,
    profile=PROFILE,
    plan=_UNSET,
    input_stream=_UNSET,
    domain=DOMAIN,
    **kwargs,
):
    if plan is _UNSET:
        plan = make_plan()
    if input_stream is _UNSET:
        input_stream = io.BytesIO(ARCHIVE_BYTES)
    options = {
        'run_id': RUN,
        'run': backend,
        'popen': popen,
        'sleep': lambda _: None,
        'ready_attempts': 2,
        'sql_attempts': 2,
    }
    options.update(kwargs)
    return restore_executor.execute_restore(
        domain, profile, plan, input_stream, **options,
    )


class RestoreExecutorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_valid_restore_streams_binary_rechecks_and_cleans_exact_uid(self):
        backend = FakeBackend()
        popen = FakePopen(backend)
        plan = make_plan()
        stream = io.BytesIO(ARCHIVE_BYTES)
        report = invoke(
            backend, popen, plan=plan, input_stream=stream,
        )

        self.assertEqual(report.domain, DOMAIN)
        self.assertEqual(report.run_id, RUN)
        self.assertEqual(report.pod_name, f'cnpg-backup-{DOMAIN}-{RUN}')
        self.assertEqual(report.pod_uid, CLIENT_UID)
        self.assertFalse(report.profile_active_marker)
        self.assertEqual(report.profile_source, 'stage-only')
        self.assertTrue(report.stage_only)
        self.assertFalse(report.activation_performed)
        self.assertFalse(report.marker_written)
        self.assertTrue(report.restore_performed)
        self.assertEqual(report.before_plan, plan)
        self.assertEqual(report.after_plan, plan)
        self.assertEqual(json.loads(json.dumps(report.as_dict())), report.as_dict())
        self.assertEqual(report.as_dict()['before_plan'], plan.as_dict())
        self.assertEqual(report.as_dict()['after_plan'], plan.as_dict())

        self.assertEqual(len(popen.calls), 1)
        restore_command = popen.calls[0]
        expected = [
            'k3s', 'kubectl',
            *backup_client.transfer_argv(plan, RUN, restore=True),
        ]
        self.assertEqual(restore_command, expected)
        after = restore_command[restore_command.index('--') + 1:]
        self.assertEqual(after[0], 'pg_restore')
        for required in (
            '--no-owner', '--no-acl', '--exit-on-error', '--single-transaction',
        ):
            self.assertIn(required, after)
        for forbidden in (
            '--clean', '-c', '-C', '--create', '--drop', '--if-exists',
            '--truncate', 'DROP', 'TRUNCATE', 'sh', 'bash',
        ):
            self.assertNotIn(forbidden, after)
        self.assertIn('-i', restore_command)
        self.assertIn(
            'chat-postgres-ha-rw.vault-cnpg-chat.svc.cluster.local',
            restore_command,
        )
        self.assertNotIn('postgres://', ' '.join(restore_command))
        self.assertNotIn(SECRET_VALUE, ' '.join(restore_command))
        self.assertIs(popen.stdin_inputs[0], stream)
        process = popen.processes[0]
        self.assertEqual(process.read_data, ARCHIVE_BYTES)
        self.assertGreater(process.waits[0], 0)
        self.assertLessEqual(
            process.waits[0], restore_executor.DEFAULT_CLIENT_LIFETIME + 30,
        )

        self.assertEqual(
            backend.sql_queries.count(backup_client.SQL_OBSERVATION), 2,
        )
        self.assertEqual(
            backend.sql_queries.count(restore_executor.FRESH_TARGET_SQL), 1,
        )
        self.assertEqual(
            backend.sql_queries.count(restore_executor.POST_RESTORE_SQL), 1,
        )
        self.assertIn(
            'pg_stat_activity', restore_executor.FRESH_TARGET_SQL,
        )
        self.assertIn('pg_depend', restore_executor.FRESH_TARGET_SQL)
        self.assertIn('pg_class', restore_executor.FRESH_TARGET_SQL)
        self.assertIn('pg_proc', restore_executor.FRESH_TARGET_SQL)
        self.assertIn('pg_type', restore_executor.FRESH_TARGET_SQL)
        self.assertIn('pg_namespace', restore_executor.FRESH_TARGET_SQL)
        self.assertIn('pg_class', restore_executor.POST_RESTORE_SQL)

        service_calls = [
            call for call in backend.calls
            if call[2:5] == ['-n', 'vault-cnpg-chat', 'get']
            and call[5] == 'service'
        ]
        self.assertEqual(len(service_calls), 2)
        self.assertEqual(
            len([
                call for call in backend.calls
                if call[2:5] == ['-n', 'vault-cnpg-chat', 'get']
                and call[5] == 'endpointslices'
            ]),
            2,
        )
        self.assertEqual(
            len([
                call for call in backend.calls
                if call[2:5] == ['-n', 'vault-cnpg-chat', 'get']
                and call[5] == 'pods'
            ]),
            2,
        )

        self.assertEqual(backend.delete_calls, 1)
        self.assertEqual(backend.delete_inputs[0], {
            'apiVersion': 'v1',
            'kind': 'DeleteOptions',
            'preconditions': {'uid': CLIENT_UID},
        })
        delete_calls = [
            call for call in backend.calls
            if call[2:5] == ['-n', backup_executor.APP_NAMESPACE, 'delete']
        ]
        self.assertEqual(len(delete_calls), 1)
        self.assertEqual(delete_calls[0][5:9], [
            '--raw',
            f'/api/v1/namespaces/{backup_executor.APP_NAMESPACE}/pods/'
            f'cnpg-backup-{DOMAIN}-{RUN}',
            '-f',
            '-',
        ])
        self.assertIsNone(backend.client_pod)
        self.assertFalse((self.root / active.MARKER_NAME).exists())
        self.assertFalse(restore_executor.ACTIVATION_PERFORMED)
        self.assertFalse(restore_executor.MARKER_WRITTEN)
        self.assertFalse(restore_executor.WIRING_IMPLEMENTED)
        self.assertFalse(active.ACTIVATION_PERFORMED)
        self.assertFalse(active.MARKER_WRITTEN)

    def test_active_marker_profile_is_reported_separately_from_stage_only(self):
        backend = FakeBackend()
        popen = FakePopen(backend)
        report = invoke(backend, popen, profile=ACTIVE_PROFILE)
        self.assertTrue(report.profile_active_marker)
        self.assertEqual(report.profile_source, 'active-marker')
        self.assertFalse(report.stage_only)
        self.assertFalse(report.activation_performed)
        self.assertFalse(report.marker_written)
        self.assertEqual(report.before_plan, report.after_plan)
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNone(backend.client_pod)

    def test_non_empty_target_is_rejected_before_restore_for_each_catalog_class(self):
        cases = [
            ({'user_relations': 1}, 'not fresh'),
            ({'user_sequences': 1}, 'not fresh'),
            ({'user_functions': 1}, 'not fresh'),
            ({'user_types': 1}, 'not fresh'),
            ({'non_public_schemas': 1}, 'not fresh'),
            ({'client_backends': 1}, 'runtime clients'),
            ({'public_schemas': 0}, 'public schema'),
            ({'public_schemas': 2}, 'public schema'),
        ]
        for overrides, message in cases:
            with self.subTest(overrides=overrides):
                backend = FakeBackend()
                backend.fresh_override = overrides
                popen = FakePopen(backend)
                with self.assertRaisesRegex(
                    restore_executor.CnpgRestoreExecutorError, message,
                ):
                    invoke(backend, popen)
                self.assertEqual(popen.calls, [])
                self.assertEqual(backend.delete_calls, 1)
                self.assertEqual(
                    backend.delete_inputs[0]['preconditions']['uid'], CLIENT_UID,
                )
                self.assertIsNone(backend.client_pod)

    def test_changed_primary_before_or_after_restore_fails_closed(self):
        backend = FakeBackend()
        backend.observation_ordinal = 2
        popen = FakePopen(backend)
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'does not match',
        ):
            invoke(backend, popen, plan=make_plan(1))
        self.assertEqual(popen.calls, [])
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNone(backend.client_pod)

        backend = FakeBackend()
        backend.mutate_after_restore = True
        popen = FakePopen(backend)
        with self.assertRaises(restore_executor.CnpgRestoreExecutorError) as raised:
            invoke(backend, popen)
        message = str(raised.exception)
        self.assertIn('changed', message)
        self.assertIn('ambiguous', message)
        self.assertIn('discarded', message)
        self.assertEqual(len(popen.calls), 1)
        self.assertEqual(backend.delete_calls, 1)
        self.assertEqual(
            backend.delete_inputs[0]['preconditions']['uid'], CLIENT_UID,
        )
        self.assertIsNone(backend.client_pod)

    def test_failed_restore_requires_discard_or_verified_recovery_and_never_retries(self):
        backend = FakeBackend()
        popen = FakePopen(backend, returncode=42)
        stream = io.BytesIO(ARCHIVE_BYTES)
        with self.assertRaises(restore_executor.CnpgRestoreExecutorError) as raised:
            invoke(backend, popen, input_stream=stream)
        message = str(raised.exception)
        self.assertIn('status 42', message)
        self.assertIn('discarded', message)
        self.assertIn('never be retried', message)
        self.assertEqual(popen.processes[0].read_data, ARCHIVE_BYTES)
        self.assertEqual(len(popen.calls), 1)
        self.assertEqual(backend.delete_calls, 1)
        self.assertEqual(
            backend.delete_inputs[0]['preconditions']['uid'], CLIENT_UID,
        )
        self.assertIsNone(backend.client_pod)

        backend.fresh_override = {'user_relations': 1}
        second_popen = FakePopen(backend)
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'not fresh',
        ):
            invoke(backend, second_popen)
        self.assertEqual(second_popen.calls, [])
        self.assertEqual(backend.delete_calls, 2)

    def test_empty_input_stream_is_forwarded_binary_and_failure_cleans_up(self):
        backend = FakeBackend()
        popen = FakePopen(backend, returncode=1)
        engine = io.BytesIO(b'')
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'status 1',
        ):
            invoke(backend, popen, input_stream=engine)
        self.assertIs(popen.stdin_inputs[0], engine)
        self.assertEqual(popen.processes[0].read_data, b'')
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNone(backend.client_pod)

    def test_timeout_terminates_process_and_cleans_exact_uid(self):
        backend = FakeBackend()
        popen = FakePopen(backend, timeout_once=True)
        stream = io.BytesIO(ARCHIVE_BYTES)
        with self.assertRaises(restore_executor.CnpgRestoreExecutorError) as raised:
            invoke(backend, popen, input_stream=stream)
        message = str(raised.exception)
        self.assertIn('timed out', message)
        self.assertIn('ambiguous', message)
        self.assertIn('discard', message)
        process = popen.processes[0]
        self.assertEqual(process.terminated, 1)
        self.assertEqual(process.killed, 0)
        self.assertEqual(process.read_data, ARCHIVE_BYTES[:8])
        self.assertEqual(backend.delete_calls, 1)
        self.assertEqual(
            backend.delete_inputs[0]['preconditions']['uid'], CLIENT_UID,
        )
        self.assertIsNone(backend.client_pod)

    def test_zero_tables_after_successful_process_is_ambiguous_and_cleans_up(self):
        backend = FakeBackend()
        backend.post_tables = 0
        popen = FakePopen(backend)
        with self.assertRaises(restore_executor.CnpgRestoreExecutorError) as raised:
            invoke(backend, popen)
        message = str(raised.exception)
        self.assertIn('no user tables', message)
        self.assertIn('ambiguous', message)
        self.assertIn('discarded', message)
        self.assertEqual(len(popen.calls), 1)
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNone(backend.client_pod)

    def test_cleanup_uid_mismatch_never_deletes_foreign_replacement(self):
        backend = FakeBackend()
        backend.foreign_on_cleanup = True
        popen = FakePopen(backend)
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'replacement',
        ):
            invoke(backend, popen)
        self.assertEqual(backend.delete_calls, 0)
        self.assertIsNotNone(backend.client_pod)
        self.assertEqual(backend.client_pod['metadata']['uid'], FOREIGN_UID)

    def test_cleanup_delete_failure_and_timeout_are_reported(self):
        backend = FakeBackend()
        backend.delete_rc = 1
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'cleanup',
        ):
            invoke(backend, FakePopen(backend))
        self.assertEqual(backend.delete_calls, 1)
        self.assertEqual(
            backend.delete_inputs[0]['preconditions']['uid'], CLIENT_UID,
        )
        self.assertIsNotNone(backend.client_pod)

        backend = FakeBackend()
        backend.delete_raises = subprocess.TimeoutExpired(['k3s'], 75)
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'cleanup',
        ):
            invoke(backend, FakePopen(backend))
        self.assertEqual(backend.delete_calls, 1)
        self.assertEqual(
            backend.delete_inputs[0]['preconditions']['uid'], CLIENT_UID,
        )

    def test_unauthorized_domains_profiles_plans_and_streams_fail_before_commands(self):
        backend = FakeBackend()
        popen = FakePopen(backend)
        for domain in ('', 'auth2', None, ['chat']):
            with self.subTest(domain=domain):
                with self.assertRaises(restore_executor.CnpgRestoreExecutorError):
                    invoke(backend, popen, domain=domain)
        for profile in (None, {}, object()):
            with self.subTest(profile=profile):
                with self.assertRaises(restore_executor.CnpgRestoreExecutorError):
                    invoke(backend, popen, profile=profile)
        for stream in (None, b'archive', 'archive', 123, io.StringIO('text')):
            with self.subTest(stream=stream):
                with self.assertRaises(restore_executor.CnpgRestoreExecutorError):
                    invoke(backend, popen, input_stream=stream)
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'different CNPG domain',
        ):
            invoke(backend, popen, domain='auth', plan=make_plan())
        bad_plan = dataclasses.replace(make_plan(), source_only=False)
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'validation failed',
        ):
            invoke(backend, popen, plan=bad_plan)
        self.assertEqual(backend.calls, [])
        self.assertEqual(popen.calls, [])

    def test_tampered_plan_mismatching_live_primary_fails_before_restore_and_cleans_up(self):
        backend = FakeBackend()
        popen = FakePopen(backend)
        plan = dataclasses.replace(make_plan(), service_uid='tampered-service-uid')
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'does not match',
        ):
            invoke(backend, popen, plan=plan)
        self.assertEqual(popen.calls, [])
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNone(backend.client_pod)

    def test_permanent_sql_failure_is_bounded_and_cleans_up(self):
        backend = FakeBackend()
        backend.fresh_sql_failures = 10
        popen = FakePopen(backend)
        with self.assertRaisesRegex(
            restore_executor.CnpgRestoreExecutorError, 'fresh-target SQL check',
        ):
            invoke(backend, popen)
        self.assertEqual(popen.calls, [])
        self.assertEqual(
            backend.sql_queries.count(restore_executor.FRESH_TARGET_SQL), 2,
        )
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNone(backend.client_pod)

    def test_no_secret_value_url_or_raw_secret_is_echoed(self):
        backend = FakeBackend()
        backend.service_failure = True
        with self.assertRaises(restore_executor.CnpgRestoreExecutorError) as raised:
            invoke(backend, FakePopen(backend))
        message = str(raised.exception)
        for forbidden in (SECRET_VALUE, SECRET_URL, SECRET_VALUE + '@',
                          'owner-password', 'password'):
            self.assertNotIn(forbidden, message)
        self.assertEqual(backend.delete_calls, 1)
        for command in backend.calls:
            joined = ' '.join(command)
            self.assertNotIn(SECRET_VALUE, joined)
            self.assertNotIn(SECRET_URL, joined)
        for _, input_text in backend.inputs:
            self.assertNotIn(SECRET_VALUE, input_text)
            self.assertNotIn(SECRET_URL, input_text)
        create_input = next(
            text for command, text in backend.inputs
            if command[2:5] == ['-n', backup_executor.APP_NAMESPACE, 'create']
        )
        manifest = json.loads(create_input)
        self.assertEqual(
            manifest['spec']['containers'][0]['env'][0],
            {
                'name': 'PGPASSWORD',
                'valueFrom': {
                    'secretKeyRef': {
                        'name': 'chat-db',
                        'key': 'owner-password',
                    },
                },
            },
        )

        backend = FakeBackend()
        backend.identity_sql_failures = 10
        with self.assertRaises(restore_executor.CnpgRestoreExecutorError) as raised:
            invoke(backend, FakePopen(backend))
        self.assertNotIn(SECRET_VALUE, str(raised.exception))
        self.assertNotIn(SECRET_URL, str(raised.exception))
        self.assertEqual(backend.delete_calls, 1)

    def test_ready_pending_and_transient_sql_failures_are_retried(self):
        backend = FakeBackend()
        backend.pod_get_modes = ['pending', 'ok']
        backend.fresh_sql_failures = 1
        popen = FakePopen(backend)
        report = invoke(backend, popen)
        self.assertEqual(report.pod_uid, CLIENT_UID)
        self.assertGreaterEqual(
            backend.sql_queries.count(restore_executor.FRESH_TARGET_SQL), 2,
        )
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNone(backend.client_pod)

    def test_secret_stderr_and_errors_are_not_in_restore_command(self):
        backend = FakeBackend()
        popen = FakePopen(backend)
        invoke(backend, popen)
        command = popen.calls[0]
        joined = ' '.join(command)
        self.assertNotIn(SECRET_VALUE, joined)
        self.assertNotIn(SECRET_URL, joined)
        self.assertNotIn('password', joined.lower())
        self.assertNotIn('PGPASSWORD', joined)

    def test_cli_like_main_is_not_provided_and_module_is_source_only(self):
        source = Path(restore_executor.__file__).read_text(encoding='utf-8').lower()
        for phrase in (
            'source-only',
            'unactivated',
            'fresh-target',
            'caller-owned',
            'operation lock',
            'quiesce',
            'binary',
            'public',
            'pg_stat_activity',
            'pg_depend',
            'pg_class',
            'pg_proc',
            'pg_type',
            'pg_namespace',
            'pg_restore',
            '--single-transaction',
            '--no-owner',
            '--no-acl',
            '--exit-on-error',
            'deleteoptions',
            'discard',
            'never retries',
            'nats',
            'siem',
            'marker',
            'no automatic',
            'no live',
        ):
            self.assertIn(phrase, source)
        for forbidden in ('shell=true', 'sh -c', '/bin/sh', 'bash'):
            self.assertNotIn(forbidden, source)
        self.assertFalse(hasattr(restore_executor, 'main'))
        self.assertFalse(restore_executor.ACTIVATION_PERFORMED)
        self.assertFalse(restore_executor.MARKER_WRITTEN)
        self.assertFalse(restore_executor.WIRING_IMPLEMENTED)
        self.assertFalse(hasattr(restore_executor, 'resolve_profile'))


if __name__ == '__main__':
    unittest.main()
