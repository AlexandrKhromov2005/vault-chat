"""Mocked-I/O tests for the primary-aware CNPG logical dump executor.

No command, cluster, network, secret or marker write is executed.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import cnpg_active_profile as active  # noqa: E402
from scripts.vps import cnpg_backup_executor as executor  # noqa: E402
from scripts.vps import cnpg_four_profile as profiles  # noqa: E402

RUN = 'deadbeefdeadbeef'
POSTGRES = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
OPERATOR = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'b' * 64
CLIENT_UID = '11111111-1111-4111-8111-111111111111'
FOREIGN_UID = '22222222-2222-4222-8222-222222222222'
DUMP_BYTES = b'PGDMP-synthetic-binary-dump\x00\x01\r\n' + bytes(range(32))
DUMP_PARTIAL = b'PGDMP-partial'
SECRET_VALUE = 'synthetic-owner-password-value-do-not-echo'
SECRET_URL = 'postgres://chat:' + SECRET_VALUE + '@db.invalid:5432/chat_db'

DOMAIN = 'chat'
PROFILE = active.parse_stage_only_profile(
    postgres_image=POSTGRES,
    operator_image=OPERATOR,
)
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
    def __init__(self, *, domain=DOMAIN, run_id=RUN):
        self.domain = domain
        self.run_id = run_id
        self.pod_name = f'cnpg-backup-{domain}-{run_id}'
        self.calls = []
        self.inputs = []
        self.timeouts = []
        self.created = False
        self.client_pod = None
        self.manifest = None
        self.pod_get_modes = []
        self.after_dump = False
        self.mutate_after_dump = False
        self.sql_failures = 0
        self.sql_calls = 0
        self.service_failure = False
        self.absence_rc = 0
        self.absence_stdout = ''
        self.create_rc = 0
        self.delete_rc = 0
        self.delete_raises = None
        self.delete_calls = 0
        self.delete_inputs = []
        self.secret_stderr = SECRET_URL + ' ' + SECRET_VALUE

    def observation(self):
        ordinal = 2 if self.after_dump and self.mutate_after_dump else 1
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
        if command[2:5] == ['-n', executor.APP_NAMESPACE, 'get'] \
                and command[5:7] == ['pod', self.pod_name]:
            if not self.created:
                return self._result(
                    self.absence_rc, self.absence_stdout, self.secret_stderr,
                )
            if self.client_pod is None:
                return self._result(0, '')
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

        if command[2:5] == ['-n', executor.APP_NAMESPACE, 'create'] \
                and command[5:7] == ['-f', '-']:
            if self.create_rc:
                return self._result(self.create_rc, '', self.secret_stderr)
            manifest = json.loads(input_text)
            self.manifest = manifest
            self.created = True
            self.client_pod = client_pod_fixture(manifest)
            return self._result(0, json.dumps(self.client_pod))

        if command[2:5] == ['-n', executor.APP_NAMESPACE, 'delete'] \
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

        if command[2:5] == ['-n', executor.APP_NAMESPACE, 'exec'] and 'psql' in command:
            self.sql_calls += 1
            if self.sql_failures > 0:
                self.sql_failures -= 1
                return self._result(1, '', self.secret_stderr)
            return self._result(0, json.dumps(self.observation()['sql_observation']))

        raise AssertionError(f'unexpected command: {command}')


class FakeProcess:
    def __init__(
        self,
        backend,
        stdout,
        *,
        returncode=0,
        timeout_once=False,
        write=DUMP_BYTES,
    ):
        self.backend = backend
        self.stdout = stdout
        self.returncode = returncode
        self.timeout_once = timeout_once
        self.write = write
        self.wrote = False
        self.waits = []
        self.terminated = 0
        self.killed = 0

    def wait(self, timeout=None):
        self.waits.append(timeout)
        if self.timeout_once:
            self.timeout_once = False
            if self.write and not self.wrote:
                self.stdout.write(self.write[:10])
                self.wrote = True
            raise subprocess.TimeoutExpired('k3s', timeout)
        if self.write and not self.wrote:
            self.stdout.write(self.write)
            self.wrote = True
        if self.returncode == 0 and self.terminated == 0:
            self.backend.after_dump = True
        return self.returncode

    def terminate(self):
        self.terminated += 1

    def kill(self):
        self.killed += 1


class FakePopen:
    def __init__(
        self,
        backend,
        *,
        returncode=0,
        timeout_once=False,
        write=DUMP_BYTES,
    ):
        self.backend = backend
        self.returncode = returncode
        self.timeout_once = timeout_once
        self.write = write
        self.calls = []
        self.outputs = []
        self.processes = []

    def __call__(self, command, *, stdout):
        command = list(command)
        self.calls.append(command)
        self.outputs.append(stdout)
        process = FakeProcess(
            self.backend, stdout,
            returncode=self.returncode,
            timeout_once=self.timeout_once,
            write=self.write,
        )
        self.processes.append(process)
        return process


def invoke(backend, popen, *, profile=PROFILE, output=None, **kwargs):
    if output is None:
        output = io.BytesIO()
    options = {
        'run_id': RUN,
        'output': output,
        'run': backend,
        'popen': popen,
        'sleep': lambda _: None,
        'ready_attempts': 2,
        'sql_attempts': 2,
    }
    options.update(kwargs)
    report = executor.execute_dump(DOMAIN, profile, **options)
    return report, output


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_valid_execution_streams_dump_rechecks_and_cleans_up_exact_uid(self):
        backend = FakeBackend()
        popen = FakePopen(backend)
        output = io.BytesIO()
        report, stream = invoke(backend, popen, output=output)

        self.assertEqual(stream.getvalue(), DUMP_BYTES)
        self.assertEqual(report.domain, 'chat')
        self.assertEqual(report.run_id, RUN)
        self.assertEqual(report.pod_name, f'cnpg-backup-chat-{RUN}')
        self.assertEqual(report.pod_uid, CLIENT_UID)
        self.assertFalse(report.profile_active_marker)
        self.assertEqual(report.profile_source, 'stage-only')
        self.assertTrue(report.stage_only)
        self.assertFalse(report.activation_performed)
        self.assertFalse(report.marker_written)
        self.assertFalse(report.restore_performed)
        self.assertEqual(json.loads(json.dumps(report.as_dict())), report.as_dict())

        first = backend.calls[0]
        self.assertEqual(first, [
            'k3s', 'kubectl', '-n', 'vault-chat',
            'get', 'pod', f'cnpg-backup-chat-{RUN}',
            '--ignore-not-found', '-o', 'json',
        ])
        create_call = [
            call for call in backend.calls
            if call[2:5] == ['-n', 'vault-chat', 'create']
        ]
        self.assertEqual(len(create_call), 1)
        self.assertEqual(create_call[0][5:], ['-f', '-', '-o', 'json'])
        create_input = next(
            text for command, text in backend.inputs
            if command[2:5] == ['-n', 'vault-chat', 'create']
        )
        manifest = json.loads(create_input)
        self.assertEqual(manifest['kind'], 'Pod')
        self.assertEqual(manifest['metadata']['name'], f'cnpg-backup-chat-{RUN}')
        self.assertNotIn(SECRET_VALUE, create_input)
        self.assertNotIn(SECRET_URL, create_input)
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

        service_calls = [
            call for call in backend.calls
            if call[2:5] == ['-n', 'vault-cnpg-chat', 'get']
            and call[5] == 'service'
        ]
        self.assertEqual(len(service_calls), 2)
        for call in service_calls:
            self.assertEqual(call[6:], ['chat-postgres-ha-rw', '-o', 'json'])
        slice_calls = [
            call for call in backend.calls
            if call[2:5] == ['-n', 'vault-cnpg-chat', 'get']
            and call[5] == 'endpointslices'
        ]
        self.assertEqual(len(slice_calls), 2)
        for call in slice_calls:
            self.assertIn('kubernetes.io/service-name=chat-postgres-ha-rw', call)
            self.assertEqual(call[-2:], ['-o', 'json'])
        pod_calls = [
            call for call in backend.calls
            if call[2:5] == ['-n', 'vault-cnpg-chat', 'get']
            and call[5] == 'pods'
        ]
        self.assertEqual(len(pod_calls), 2)
        for call in pod_calls:
            self.assertIn('cnpg.io/cluster=chat-postgres-ha', call)
            self.assertEqual(call[-2:], ['-o', 'json'])

        psql_calls = [
            call for call in backend.calls
            if call[2:5] == ['-n', 'vault-chat', 'exec'] and 'psql' in call
        ]
        self.assertEqual(len(psql_calls), 2)
        self.assertEqual(
            psql_calls[0],
            ['k3s', 'kubectl', *executor.backup_client.observe_argv(DOMAIN, RUN)],
        )
        self.assertEqual(psql_calls[0], psql_calls[1])

        self.assertEqual(len(popen.calls), 1)
        dump_command = popen.calls[0]
        self.assertEqual(dump_command[:5], ['k3s', 'kubectl', '-n', 'vault-chat', 'exec'])
        self.assertIn('pg_dump', dump_command)
        self.assertIn('--format=custom', dump_command)
        self.assertNotIn('pg_restore', dump_command)
        for forbidden in ('--clean', '--create', '--drop', '--if-exists', 'sh', 'bash'):
            self.assertNotIn(forbidden, dump_command)
        self.assertIn(
            'chat-postgres-ha-rw.vault-cnpg-chat.svc.cluster.local', dump_command,
        )
        self.assertNotIn('postgres://', ' '.join(dump_command))
        self.assertNotIn(SECRET_VALUE, ' '.join(dump_command))
        self.assertIs(popen.outputs[0], stream)
        self.assertGreater(popen.processes[0].waits[0], 0)
        self.assertLessEqual(
            popen.processes[0].waits[0], executor.MAX_CLIENT_LIFETIME + 30,
        )

        self.assertEqual(backend.delete_calls, 1)
        delete_manifest = backend.delete_inputs[0]
        self.assertEqual(delete_manifest, {
            'apiVersion': 'v1',
            'kind': 'DeleteOptions',
            'preconditions': {'uid': CLIENT_UID},
        })
        delete_calls = [
            call for call in backend.calls
            if call[2:5] == ['-n', 'vault-chat', 'delete']
        ]
        self.assertEqual(len(delete_calls), 1)
        self.assertEqual(delete_calls[0][5:9], [
            '--raw', f'/api/v1/namespaces/vault-chat/pods/cnpg-backup-chat-{RUN}',
            '-f', '-',
        ])
        self.assertTrue(any(arg.startswith('--request-timeout=') for arg in delete_calls[0]))
        self.assertIsNone(backend.client_pod)
        self.assertFalse((self.root / active.MARKER_NAME).exists())

    def test_active_marker_profile_is_reported_separately_from_stage_only(self):
        backend = FakeBackend()
        popen = FakePopen(backend)
        report, output = invoke(backend, popen, profile=ACTIVE_PROFILE)
        self.assertEqual(output.getvalue(), DUMP_BYTES)
        self.assertTrue(report.profile_active_marker)
        self.assertEqual(report.profile_source, 'active-marker')
        self.assertFalse(report.stage_only)
        self.assertFalse(report.activation_performed)

    def test_not_found_is_distinguished_from_api_failure_and_existing_pod(self):
        backend = FakeBackend()
        backend.absence_rc = 1
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'absence'):
            invoke(backend, FakePopen(backend))
        self.assertEqual(backend.delete_calls, 0)
        self.assertFalse(any('create' in call for call in backend.calls))

        backend = FakeBackend()
        backend.absence_stdout = json.dumps({'kind': 'Pod'})
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'already exists'):
            invoke(backend, FakePopen(backend))
        self.assertEqual(backend.delete_calls, 0)
        self.assertFalse(any('create' in call for call in backend.calls))

        backend = FakeBackend()
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'create'):
            backend.create_rc = 1
            invoke(backend, FakePopen(backend))

    def test_client_uid_change_before_or_after_dump_fails_closed(self):
        backend = FakeBackend()
        backend.pod_get_modes = ['ok', 'foreign']
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'UID'):
            invoke(backend, FakePopen(backend))
        self.assertEqual(backend.delete_calls, 1)
        self.assertEqual(backend.delete_inputs[0]['preconditions']['uid'], CLIENT_UID)

        backend = FakeBackend()
        backend.pod_get_modes = ['ok', 'ok', 'foreign']
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'UID'):
            invoke(backend, FakePopen(backend))
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNone(backend.client_pod)

    def test_cleanup_uid_mismatch_never_deletes_foreign_replacement(self):
        backend = FakeBackend()
        backend.pod_get_modes = ['ok', 'ok', 'ok', 'foreign']
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'replacement'):
            invoke(backend, FakePopen(backend))
        self.assertEqual(backend.delete_calls, 0)
        self.assertIsNotNone(backend.client_pod)

    def test_terminating_owned_pod_is_allowed_only_during_cleanup_confirmation(self):
        backend = FakeBackend()
        original = backend.__call__
        terminating = None
        def delayed_delete(command, **kwargs):
            nonlocal terminating
            if command[2:6] == ['-n', 'vault-chat', 'delete', '--raw']:
                terminating = copy.deepcopy(backend.client_pod)
                terminating['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'
            if terminating is not None and command[2:5] == ['-n', 'vault-chat', 'get'] and command[5] == 'pod':
                result = backend._result(0, json.dumps(terminating))
                terminating = None
                return result
            return original(command, **kwargs)
        with mock.patch.object(executor.time, 'sleep'):
            result = executor.execute_dump(DOMAIN, PROFILE, run_id=RUN, output=io.BytesIO(),
                                           run=delayed_delete, popen=FakePopen(backend),
                                           sleep=lambda _: None)
        self.assertEqual(result.pod_uid, CLIENT_UID)
        manifest = client_pod_fixture(backend.manifest)
        manifest['metadata']['deletionTimestamp'] = '2026-12-25T00:00:00Z'
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'being deleted'):
            executor._parse_client_pod(json.dumps(manifest), result.pod_name, DOMAIN, RUN)
    
    def test_cleanup_api_precondition_rejects_replacement_after_lookup(self):
        backend = FakeBackend()
        original = backend.__call__
        def racing_backend(command, **kwargs):
            if command[2:6] == ['-n', 'vault-chat', 'delete', '--raw']:
                backend.client_pod['metadata']['uid'] = FOREIGN_UID
            return original(command, **kwargs)
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'cleanup'):
            executor.execute_dump(DOMAIN, PROFILE, run_id=RUN, output=io.BytesIO(),
                                  run=racing_backend, popen=FakePopen(backend),
                                  sleep=lambda _: None)
        self.assertEqual(backend.client_pod['metadata']['uid'], FOREIGN_UID)
        self.assertEqual(backend.delete_calls, 1)

    def test_cleanup_delete_failure_and_timeout_are_reported_nonzero(self):
        backend = FakeBackend()
        backend.delete_rc = 1
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'cleanup'):
            invoke(backend, FakePopen(backend))
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNotNone(backend.client_pod)

        backend = FakeBackend()
        backend.delete_raises = subprocess.TimeoutExpired(['k3s'], 75)
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'cleanup'):
            invoke(backend, FakePopen(backend))
        self.assertEqual(backend.delete_calls, 1)

    def test_producer_timeout_and_failed_status_terminate_clean_up_and_fail(self):
        backend = FakeBackend()
        popen = FakePopen(backend, timeout_once=True)
        output = io.BytesIO()
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'timed out'):
            invoke(backend, popen, output=output)
        process = popen.processes[0]
        self.assertEqual(process.terminated, 1)
        self.assertEqual(process.killed, 0)
        self.assertEqual(output.getvalue(), DUMP_BYTES[:10])
        self.assertEqual(backend.delete_calls, 1)

        backend = FakeBackend()
        popen = FakePopen(backend, returncode=42, write=DUMP_PARTIAL)
        output = io.BytesIO()
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'status 42'):
            invoke(backend, popen, output=output)
        self.assertEqual(output.getvalue(), DUMP_PARTIAL)
        self.assertEqual(backend.delete_calls, 1)
        self.assertIsNone(backend.client_pod)

    def test_pre_and_post_primary_recheck_rejects_change_after_dump(self):
        backend = FakeBackend()
        backend.mutate_after_dump = True
        popen = FakePopen(backend)
        output = io.BytesIO()
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'changed'):
            invoke(backend, popen, output=output)
        self.assertEqual(output.getvalue(), DUMP_BYTES)
        self.assertEqual(backend.delete_calls, 1)

        # A bad pre-dump Service observation fails before any dump starts.
        backend = FakeBackend()
        backend.service_failure = True
        popen = FakePopen(backend)
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'Service'):
            invoke(backend, popen)
        self.assertEqual(popen.calls, [])
        self.assertEqual(backend.delete_calls, 1)

    def test_pending_pod_and_transient_sql_failures_are_bounded_and_retry(self):
        backend = FakeBackend()
        backend.pod_get_modes = ['pending', 'ok']
        backend.sql_failures = 1
        popen = FakePopen(backend)
        report, output = invoke(backend, popen, ready_attempts=2, sql_attempts=2)
        self.assertEqual(output.getvalue(), DUMP_BYTES)
        self.assertEqual(report.pod_uid, CLIENT_UID)
        self.assertGreaterEqual(backend.sql_calls, 3)
        self.assertEqual(backend.delete_calls, 1)

        backend = FakeBackend()
        backend.pod_get_modes = ['pending']
        with self.assertRaisesRegex(executor.CnpgBackupExecutorError, 'running'):
            invoke(backend, FakePopen(backend), ready_attempts=1)
        self.assertEqual(backend.delete_calls, 1)

    def test_no_secret_value_url_or_raw_secret_is_echoed(self):
        backend = FakeBackend()
        backend.service_failure = True
        with self.assertRaises(executor.CnpgBackupExecutorError) as raised:
            invoke(backend, FakePopen(backend))
        message = str(raised.exception)
        for forbidden in (SECRET_VALUE, SECRET_URL, 'password', 'owner-password'):
            self.assertNotIn(forbidden, message)
        for command in backend.calls:
            joined = ' '.join(command)
            self.assertNotIn(SECRET_VALUE, joined)
            self.assertNotIn(SECRET_URL, joined)
        for _, input_text in backend.inputs:
            self.assertNotIn(SECRET_VALUE, input_text)
            self.assertNotIn(SECRET_URL, input_text)

        backend = FakeBackend()
        backend.sql_failures = 10
        with self.assertRaises(executor.CnpgBackupExecutorError) as raised:
            invoke(backend, FakePopen(backend), sql_attempts=2)
        self.assertNotIn(SECRET_VALUE, str(raised.exception))
        self.assertNotIn(SECRET_URL, str(raised.exception))
        self.assertEqual(backend.delete_calls, 1)

    def test_no_marker_is_written_or_activated_and_stage_only_needs_no_marker(self):
        marker_path = self.root / active.MARKER_NAME
        backend = FakeBackend()
        popen = FakePopen(backend)
        stream = io.BytesIO()
        report = executor.run_backup_dump(
            DOMAIN,
            root=self.root,
            stage_only=True,
            stage_only_postgres_image=POSTGRES,
            stage_only_operator_image=OPERATOR,
            run_id=RUN,
            output=stream,
            run=backend,
            popen=popen,
            sleep=lambda _: None,
        )
        self.assertEqual(stream.getvalue(), DUMP_BYTES)
        self.assertEqual(report.profile_source, 'stage-only')
        self.assertFalse(report.activation_performed)
        self.assertFalse(report.marker_written)
        self.assertFalse(report.restore_performed)
        self.assertFalse(marker_path.exists())
        self.assertFalse(active.ACTIVATION_PERFORMED)
        self.assertFalse(active.MARKER_WRITTEN)
        self.assertFalse(executor.ACTIVATION_PERFORMED)

    def test_executor_uses_explicit_stage_only_profile_without_marker(self):
        marker_path = self.root / active.MARKER_NAME
        backend = FakeBackend()
        popen = FakePopen(backend)
        report, output = invoke(backend, popen)
        self.assertEqual(output.getvalue(), DUMP_BYTES)
        self.assertEqual(report.profile_source, 'stage-only')
        self.assertFalse(marker_path.exists())

    def test_invalid_inputs_fail_before_commands(self):
        backend = FakeBackend()
        for domain in ('', 'auth2', None, ['chat']):
            with self.subTest(domain=domain):
                with self.assertRaises(executor.CnpgBackupExecutorError):
                    executor.execute_dump(
                        domain, PROFILE, run_id=RUN, output=io.BytesIO(),
                        run=backend, popen=FakePopen(backend),
                    )
        for lifetime in (29, 1801, True, '900', None):
            with self.subTest(lifetime=lifetime):
                with self.assertRaises(executor.CnpgBackupExecutorError):
                    executor.execute_dump(
                        DOMAIN, PROFILE, run_id=RUN, lifetime=lifetime,
                        output=io.BytesIO(), run=backend, popen=FakePopen(backend),
                    )
        with self.assertRaises(executor.CnpgBackupExecutorError):
            invalid_profile = {'version': 1}
            executor.execute_dump(DOMAIN, invalid_profile, run_id=RUN)
        self.assertEqual(backend.calls, [])

    def test_cli_nonzero_on_failure_and_zero_without_stdout_pollution(self):
        stderr = io.StringIO()
        stdout = io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
            result = executor.main(['chat', '--root', str(self.root)])
        self.assertEqual(result, 1)
        self.assertEqual(stdout.getvalue(), '')
        self.assertIn('CNPG backup executor failed', stderr.getvalue())
        self.assertNotIn(SECRET_VALUE, stderr.getvalue())

        profile = active.parse_stage_only_profile(
            postgres_image=POSTGRES, operator_image=OPERATOR,
        )
        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch.object(active, 'resolve_profile', return_value=profile), \
                mock.patch.object(executor, 'execute_dump', return_value=None):
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
                result = executor.main(['chat'])
        self.assertEqual(result, 0)
        self.assertEqual(stdout.getvalue(), '')
        self.assertEqual(stderr.getvalue(), '')

        stderr = io.StringIO()
        with mock.patch.object(active, 'resolve_profile', return_value=profile), \
                mock.patch.object(
                    executor, 'execute_dump',
                    side_effect=executor.CnpgBackupExecutorError('safe failure'),
                ):
            with contextlib.redirect_stderr(stderr):
                result = executor.main(['chat'])
        self.assertEqual(result, 1)
        self.assertIn('safe failure', stderr.getvalue())

    def test_module_documents_unactivated_pending_wiring_and_no_restore(self):
        source = Path(executor.__file__).read_text(encoding='utf-8').lower()
        for phrase in (
            'encrypted_backup.py', 'stage-only', 'marker', 'uid',
            'precondition', 'no automatic restore', 'cutover', 'activation',
            'nats', 'siem', '.env.cnpg', 'backup.sh', 'cluster.py',
        ):
            self.assertIn(phrase, source)
        for forbidden in ('shell=true', 'sh -c', '/bin/sh', 'bash'):
            self.assertNotIn(forbidden, source)
        self.assertFalse(executor.RESTORE_IMPLEMENTED)
        self.assertFalse(executor.ACTIVATION_PERFORMED)


if __name__ == '__main__':
    unittest.main()
