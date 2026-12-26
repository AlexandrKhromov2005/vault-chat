"""Pure synthetic tests for the source-only NATS stop/resume proof helpers."""
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_inventory as inv
from scripts.vps import nats_quiesce_read as read
from scripts.vps import nats_quiesce_stop as stop


def make_target(name='gateway', **overrides):
    count = inv.EXPECTED_REPLICAS.get(name, 1)
    values = {
        'namespace': q.NAMESPACE,
        'name': name,
        'uid': f'uid-deployment-{name}',
        'replicas': count,
        'original_pods': tuple(
            q.PodIdentity(f'{name}-pod-{index}', f'uid-pod-{name}-{index}')
            for index in range(1, count + 1)
        ),
    }
    values.update(overrides)
    return q.DeploymentTarget(**values)


def make_version(target, **overrides):
    values = {
        'name': target.name,
        'uid': target.uid,
        'resource_version': '17',
        'replicas': target.replicas,
    }
    values.update(overrides)
    return read.DeploymentVersion(**values)


def make_identity(**overrides):
    values = {
        'namespace': q.NAMESPACE,
        'deployment_name': 'gateway',
        'deployment_uid': 'uid-deployment-gateway',
        'pod_name': 'gateway-pod-1',
        'pod_uid': 'uid-pod-gateway-1',
        'container_name': 'gateway',
        'container_id': 'containerd://' + 'a' * 64,
        'image_id': 'sha256:' + 'b' * 64,
        'restart_count': 0,
        'started_at': '2026-12-26T00:00:00Z',
    }
    values.update(overrides)
    return inv.ContainerIdentity(**values)


STOP_AT = datetime(2026, 12, 26, 0, 0, 5, tzinfo=timezone.utc)
NOW = datetime(2026, 12, 26, 0, 0, 30, tzinfo=timezone.utc)


def make_cri_document(identity=None, **status_overrides):
    identity = identity or make_identity()
    status = {
        'id': identity.container_id.removeprefix('containerd://'),
        'metadata': {'name': identity.container_name, 'attempt': identity.restart_count},
        'state': 'CONTAINER_EXITED',
        'createdAt': '2026-12-26T00:00:00Z',
        'startedAt': identity.started_at,
        'finishedAt': '2026-12-26T00:00:10Z',
        'exitCode': 0,
        'reason': 'Completed',
        'message': '',
        'labels': {
            'io.kubernetes.pod.uid': identity.pod_uid,
            'io.kubernetes.pod.name': identity.pod_name,
            'io.kubernetes.pod.namespace': identity.namespace,
            'io.kubernetes.container.name': identity.container_name,
            'io.kubernetes.extra': 'allowed',
        },
    }
    status.update(status_overrides)
    return {'status': status, 'info': {}}


def raw_cri(document=None, **kwargs):
    return json.dumps(document if document is not None else make_cri_document(**kwargs))


class ScalePatchTests(unittest.TestCase):
    def assert_refused(self, target, version, codes=None):
        with self.assertRaises(q.QuiesceError) as caught:
            stop.build_scale_patch(target, version, action="stop")
        if codes is not None:
            self.assertIn(caught.exception.code, codes)
        return caught.exception

    def test_builds_exact_stop_and_resume_patches_for_reviewed_producers_only(self):
        for name in q.STOP_ORDER:
            target = make_target(name)
            with self.subTest(name=name, mode='stop'):
                patch = stop.build_scale_patch(target, make_version(target), action="stop")
                self.assertEqual(patch, [
                    {'op': 'test', 'path': '/metadata/uid', 'value': target.uid},
                    {'op': 'test', 'path': '/metadata/resourceVersion', 'value': '17'},
                    {'op': 'test', 'path': '/spec/replicas', 'value': target.replicas},
                    {'op': 'replace', 'path': '/spec/replicas', 'value': 0},
                ])
                self.assertEqual(json.loads(json.dumps(patch)), patch)
            with self.subTest(name=name, mode='resume'):
                patch = stop.build_scale_patch(target, make_version(target, replicas=0), action="resume")
                self.assertEqual(patch, [
                    {'op': 'test', 'path': '/metadata/uid', 'value': target.uid},
                    {'op': 'test', 'path': '/metadata/resourceVersion', 'value': '17'},
                    {'op': 'test', 'path': '/spec/replicas', 'value': 0},
                    {'op': 'replace', 'path': '/spec/replicas', 'value': target.replicas},
                ])
        patch = stop.build_scale_patch(make_target('media'), make_version(make_target('media')), action='stop')
        patch[0]['value'] = 'mutated'
        self.assertEqual(
            stop.build_scale_patch(make_target('media'), make_version(make_target('media')), action='stop')[0]['value'],
            'uid-deployment-media',
        )

    def test_wrong_direction_never_toggles_a_deployment(self):
        target = make_target()
        for version, action in ((make_version(target, replicas=0), 'stop'),
                                (make_version(target), 'resume'),
                                (make_version(target), 'toggle')):
            with self.assertRaises(q.QuiesceError):
                stop.build_scale_patch(target, version, action=action)

    def test_auth_and_non_reviewed_or_malformed_targets_are_refused(self):
        auth = make_target('auth')
        self.assert_refused(auth, make_version(auth), {'unauthorized_workload'})
        unknown = make_target('redis')
        self.assert_refused(unknown, make_version(unknown), {'unauthorized_workload'})
        target = make_target()
        self.assert_refused(make_target(namespace='default'), make_version(target), {'unauthorized_workload'})
        for overrides in (
            {'replicas': 2}, {'replicas': True}, {'replicas': '3'},
            {'uid': ''}, {'uid': 'bad uid'}, {'uid': 'bad\x00uid'}, {'uid': 'x' * 254},
            {'original_pods': target.original_pods[:2]},
            {'original_pods': tuple(reversed(target.original_pods)) + (q.PodIdentity('x', 'y'),)},
            {'original_pods': (q.PodIdentity('same', 'one'), q.PodIdentity('same', 'two'), q.PodIdentity('three', 'three'))},
            {'original_pods': ('not-a-pod',) + target.original_pods[1:]},
            {'original_pods': None},
        ):
            with self.subTest(overrides=overrides):
                self.assert_refused(make_target(**overrides), make_version(target), {'invalid_inventory'})
        for bad in ({}, None, object(), read.DeploymentVersion('gateway', target.uid, '17', 3)):
            with self.subTest(bad=type(bad).__name__):
                self.assert_refused(bad, make_version(target), {'invalid_inventory'})
        self.assert_refused(target, object(), {'invalid_inventory'})
        self.assert_refused(target, {'name': 'gateway'}, {'invalid_inventory'})

    def test_version_identity_resource_version_and_state_are_strict(self):
        target = make_target()
        variants = {
            'wrong_name': make_version(target, name='chat'),
            'wrong_uid': make_version(target, uid='uid-deployment-other'),
            'bad_uid': make_version(target, uid=''),
            'bad_resource_version_space': make_version(target, resource_version='rv 1'),
            'bad_resource_version_empty': make_version(target, resource_version=''),
            'bad_resource_version_long': make_version(target, resource_version='r' * 129),
            'bad_resource_version_control': make_version(target, resource_version='rv\x7f'),
            'partial': make_version(target, replicas=2),
            'negative': make_version(target, replicas=-1),
            'bool': make_version(target, replicas=True),
            'float': make_version(target, replicas=3.0),
            'too_many': make_version(target, replicas=q.MAX_REPLICAS + 1),
        }
        for label, version in variants.items():
            with self.subTest(variant=label):
                self.assert_refused(target, version, {
                    'unexpected_replacement', 'invalid_inventory', 'producer_changed',
                })


_MISSING = object()


class CriExitTests(unittest.TestCase):
    def verify(self, identity=_MISSING, raw=_MISSING, *, stop_at=STOP_AT, now=NOW):
        if identity is _MISSING:
            identity = make_identity()
        if raw is _MISSING:
            raw = raw_cri()
        return stop.verify_cri_exit(
            identity,
            raw,
            stop_requested_at=stop_at,
            now=now,
        )

    def assert_refused(self, identity=_MISSING, raw=_MISSING, *,
                       stop_at=STOP_AT, now=NOW, codes=None):
        with self.assertRaises(q.QuiesceError) as caught:
            self.verify(identity, raw, stop_at=stop_at, now=now)
        if codes is not None:
            self.assertIn(caught.exception.code, codes)
        return caught.exception

    def test_positive_exit_is_bound_to_identity_and_not_a_drain_receipt(self):
        for state in ('CONTAINER_EXITED', 'EXITED'):
            with self.subTest(state=state):
                identity = make_identity(restart_count=2)
                raw = raw_cri(make_cri_document(
                    identity, state=state,
                    metadata={'name': identity.container_name, 'attempt': 2},
                ))
                result = self.verify(identity, raw)
                self.assertIsInstance(result, stop.CriExitEvidence)
                self.assertNotIsInstance(result, q.ShutdownReceipt)
                self.assertEqual(result.runtime_container_id, 'a' * 64)
                self.assertEqual(result.exit_code, 0)
                self.assertEqual(result.reason, 'Completed')
                self.assertEqual(result.identity, identity)
                self.assertEqual(result.started_at, STOP_AT.replace(second=0))
                self.assertEqual(result.finished_at, STOP_AT.replace(second=10))
                self.assertFalse(hasattr(result, 'graceful'))
                self.assertFalse(hasattr(result, 'verified'))
        bytes_result = self.verify(raw=raw_cri().encode('utf-8'))
        self.assertEqual(bytes_result.exit_code, 0)
        without_message = make_cri_document()
        without_message['status'].pop('message')
        self.assertEqual(self.verify(raw=raw_cri(without_message)).exit_code, 0)
        with_offsets = make_cri_document(
            createdAt='2026-12-25T19:00:00-05:00',
            startedAt='2026-12-26T00:00:00Z',
            finishedAt='2026-12-26T00:00:10.123456789Z',
        )
        self.assertEqual(self.verify(raw=raw_cri(with_offsets)).exit_code, 0)

    def test_kubernetes_second_precision_matches_cri_nanoseconds(self):
        result = self.verify(raw=raw_cri(startedAt='2026-12-26T00:00:00.123456789Z'))
        self.assertEqual(result.exit_code, 0)
        precise = make_identity(started_at='2026-12-26T00:00:00.123Z')
        result = self.verify(precise, raw_cri(make_cri_document(precise,
            startedAt='2026-12-26T00:00:00.123456789Z')))
        self.assertEqual(result.exit_code,0)
        self.assert_refused(precise, raw_cri(make_cri_document(precise,
            startedAt='2026-12-26T00:00:00.124Z')))

    def test_identity_must_be_typed_producer_and_coherent(self):
        base = make_identity()
        bad_identities = (
            {}, None, object(),
            make_identity(deployment_name='auth', deployment_uid='uid-deployment-auth'),
            make_identity(namespace='default'),
            make_identity(deployment_uid=''),
            make_identity(pod_name='bad pod'),
            make_identity(pod_uid='bad\x00uid'),
            make_identity(container_name=''),
            make_identity(container_id='a' * 64),
            make_identity(container_id='sha256:' + 'a' * 64),
            make_identity(container_id='containerd://'),
            make_identity(container_id='containerd://bad id'),
            make_identity(container_id='containerd://' + 'a' * 513),
            make_identity(restart_count=True),
            make_identity(restart_count=-1),
            make_identity(restart_count=(1 << 32)),
            make_identity(started_at=None),
            make_identity(started_at='not-a-time'),
            make_identity(image_id='bad image'),
        )
        for identity in bad_identities:
            with self.subTest(identity=identity):
                self.assert_refused(identity, raw_cri(make_cri_document(base)), codes={
                    'invalid_evidence', 'unauthorized_workload', 'unexpected_replacement',
                })

    def test_mismatched_runtime_id_labels_metadata_and_restart_are_refused(self):
        identity = make_identity(restart_count=1)
        base = make_cri_document(identity, metadata={
            'name': identity.container_name, 'attempt': 1,
        })
        variants = {
            'wrong_runtime_id': lambda d: d['status'].__setitem__('id', 'b' * 64),
            'prefixed_runtime_id': lambda d: d['status'].__setitem__('id', identity.container_id),
            'empty_runtime_id': lambda d: d['status'].__setitem__('id', ''),
            'missing_metadata': lambda d: d['status'].pop('metadata'),
            'wrong_metadata_name': lambda d: d['status']['metadata'].__setitem__('name', 'other'),
            'wrong_attempt': lambda d: d['status']['metadata'].__setitem__('attempt', 0),
            'bool_attempt': lambda d: d['status']['metadata'].__setitem__('attempt', True),
            'missing_attempt': lambda d: d['status']['metadata'].pop('attempt'),
            'wrong_started_at': lambda d: d['status'].__setitem__('startedAt', '2026-12-26T00:00:01Z'),
        }
        for key, expected in (
            ('io.kubernetes.pod.uid', 'uid-other'),
            ('io.kubernetes.pod.name', 'other-pod'),
            ('io.kubernetes.pod.namespace', 'default'),
            ('io.kubernetes.container.name', 'other'),
        ):
            base_labels = dict(base['status']['labels'])
            variants[f'wrong_{key}'] = lambda d, k=key, v=expected: d['status']['labels'].__setitem__(k, v)
            variants[f'missing_{key}'] = lambda d, k=key: d['status']['labels'].pop(k)
            self.assertIn(key, base_labels)
        for label, mutate in variants.items():
            with self.subTest(variant=label):
                doc = deepcopy(base)
                mutate(doc)
                self.assert_refused(identity, raw_cri(doc), codes={
                    'unexpected_replacement', 'invalid_evidence',
                })
        doc = deepcopy(base)
        doc['status']['labels'] = []
        self.assert_refused(identity, raw_cri(doc), codes={'invalid_evidence'})
        doc = deepcopy(base)
        doc['status'].pop('labels')
        self.assert_refused(identity, raw_cri(doc), codes={'invalid_evidence'})

    def test_state_exit_code_reason_and_message_fail_closed(self):
        for state in ('CONTAINER_RUNNING', 'CONTAINER_CREATED', 'CONTAINER_UNKNOWN',
                      'exited', '', None, ['CONTAINER_EXITED']):
            with self.subTest(state=state):
                self.assert_refused(raw=raw_cri(state=state), codes={'invalid_evidence'})
        for code in (1, 137, True, False, 0.0, '0', None):
            with self.subTest(exit_code=code):
                self.assert_refused(raw=raw_cri(exitCode=code), codes={
                    'invalid_evidence', 'forced_exit',
                })
        missing = make_cri_document()
        missing['status'].pop('exitCode')
        self.assert_refused(raw=raw_cri(missing), codes={'invalid_evidence'})
        for reason in ('OOMKilled', 'Error', 'Unknown', '', 'Completed ', None, 0):
            with self.subTest(reason=reason):
                self.assert_refused(raw=raw_cri(reason=reason), codes={
                    'invalid_evidence', 'forced_exit',
                })
        missing = make_cri_document()
        missing['status'].pop('reason')
        self.assert_refused(raw=raw_cri(missing), codes={'forced_exit'})
        for message in ('signal: killed', 'oom', 0, None, []):
            with self.subTest(message=message):
                self.assert_refused(raw=raw_cri(message=message), codes={
                    'invalid_evidence', 'forced_exit',
                })

    def test_json_shape_duplicates_and_bounds_are_rejected(self):
        good = raw_cri()
        for bad in ('', '   ', '{', '[]', 'null', '1', '"x"', 'true',
                    '{"status": {}} trailing'):
            with self.subTest(raw=bad):
                self.assert_refused(raw=bad, codes={'invalid_evidence'})
        self.assert_refused(raw=b'\xff\xfe', codes={'invalid_evidence'})
        self.assert_refused(raw={'status': {}}, codes={'invalid_evidence'})
        for bad_document in (
            [], None, 1, {'status': None}, {'status': []},
            {'status': make_cri_document()['status'], 'extra': 1},
            {'status': make_cri_document()['status'], 'info': []},
        ):
            with self.subTest(document=type(bad_document).__name__):
                self.assert_refused(raw=json.dumps(bad_document), codes={'invalid_evidence'})

        duplicated = good.replace('"exitCode": 0', '"exitCode": 0, "exitCode": 0', 1)
        self.assertNotEqual(duplicated, good)
        self.assert_refused(raw=duplicated, codes={'invalid_evidence'})
        duplicated = good.replace(
            '"io.kubernetes.pod.uid": "uid-pod-gateway-1"',
            '"io.kubernetes.pod.uid": "uid-pod-gateway-1", '
            '"io.kubernetes.pod.uid": "uid-pod-gateway-1"', 1,
        )
        self.assertNotEqual(duplicated, good)
        self.assert_refused(raw=duplicated, codes={'invalid_evidence'})
        duplicated = good.replace('"status":', '"status": {}, "status":', 1)
        self.assert_refused(raw=duplicated, codes={'invalid_evidence'})

        self.assert_refused(raw=b' ' * (stop.MAX_CRI_BYTES + 1), codes={'invalid_evidence'})
        nested = {}
        cursor = nested
        for _ in range(stop.MAX_JSON_DEPTH + 2):
            cursor['x'] = {}
            cursor = cursor['x']
        doc = make_cri_document()
        doc['info'] = nested
        self.assert_refused(raw=raw_cri(doc), codes={'invalid_evidence'})
        doc = make_cri_document()
        doc['info'] = {'x': 'y' * (stop.MAX_STRING_LENGTH + 1)}
        self.assert_refused(raw=raw_cri(doc), codes={'invalid_evidence'})
        doc = make_cri_document()
        doc['info'] = {f'k{i}': i for i in range(stop.MAX_OBJECT_KEYS + 1)}
        self.assert_refused(raw=raw_cri(doc), codes={'invalid_evidence'})
        doc = make_cri_document()
        doc['info'] = {'items': [0] * (stop.MAX_ARRAY_ITEMS + 1)}
        self.assert_refused(raw=raw_cri(doc), codes={'invalid_evidence'})
        bad_constant = good.replace('"exitCode": 0', '"exitCode": NaN', 1)
        self.assert_refused(raw=bad_constant, codes={'invalid_evidence'})

    def test_timestamps_must_be_sane_fresh_and_bracketed_by_requested_stop(self):
        identity = make_identity()
        for stop_at, now in (
            ('2026-12-26T00:00:05Z', STOP_AT),
            (datetime(2026, 12, 26, 0, 0, 5), STOP_AT),
            (STOP_AT.replace(tzinfo=None), STOP_AT),
            (STOP_AT, NOW.replace(tzinfo=None)),
            (NOW, STOP_AT),
            (datetime(1999, 12, 26, tzinfo=timezone.utc), NOW),
        ):
            with self.subTest(stop_at=stop_at, now=now):
                self.assert_refused(identity, raw_cri(), stop_at=stop_at, now=now,
                                    codes={'invalid_evidence'})

        for field, value in (
            ('createdAt', '2026-12-26T00:00:00'), ('createdAt', '2026-12-26T00:00:00+24:00'),
            ('createdAt', '2026-02-30T00:00:00Z'), ('createdAt', '1999-12-26T00:00:00Z'),
            ('createdAt', '2026-12-26T00:00:01Z'),
            ('startedAt', '2026-12-25T23:59:59.999Z'),
            ('finishedAt', '2026-12-26T00:00:05Z'),
            ('finishedAt', '2026-12-26T00:00:04Z'),
            ('finishedAt', 'not-a-time'),
            ('createdAt', None),
        ):
            with self.subTest(field=field, value=value):
                self.assert_refused(identity, raw_cri(**{field: value}), codes={
                    'invalid_evidence', 'unexpected_replacement', 'stale_evidence',
                })
        for field in ('createdAt', 'startedAt', 'finishedAt'):
            doc = make_cri_document()
            doc['status'].pop(field)
            self.assert_refused(identity, raw_cri(doc), codes={'invalid_evidence'})

        future_identity = make_identity(started_at='2026-12-26T00:00:06Z')
        self.assert_refused(
            future_identity, raw_cri(make_cri_document(future_identity)),
            codes={'unexpected_replacement'},
        )
        self.assert_refused(
            identity,
            raw_cri(finishedAt='2026-12-26T00:00:10Z'),
            stop_at=STOP_AT,
            now=datetime(2026, 12, 26, 0, 0, 41, tzinfo=timezone.utc),
            codes={'stale_evidence'},
        )
        self.assert_refused(
            identity,
            raw_cri(finishedAt='2026-12-26T00:00:35Z'),
            stop_at=STOP_AT,
            now=NOW,
            codes={'invalid_evidence'},
        )
        self.assert_refused(
            identity,
            raw_cri(finishedAt='2026-12-26T00:00:01Z'),
            stop_at=datetime(2026, 12, 26, 0, 0, 0, tzinfo=timezone.utc),
            now=datetime(2026, 12, 26, 0, 0, 35, tzinfo=timezone.utc),
            codes={'stale_evidence'},
        )
        self.assert_refused(
            identity,
            raw_cri(finishedAt='2026-12-26T00:00:01Z'),
            stop_at=datetime(2026, 12, 26, 0, 0, 0, tzinfo=timezone.utc),
            now=datetime(2026, 12, 26, 0, 5, 5, tzinfo=timezone.utc),
            codes={'stale_evidence'},
        )


class SourceBoundaryTests(unittest.TestCase):
    def test_module_has_no_io_commands_apply_or_shutdown_receipt(self):
        module = (
            ROOT / 'scripts' / 'vps' / 'nats_quiesce_stop.py'
        ).read_text(encoding='utf-8')
        for forbidden in (
            'import os', 'import subprocess', 'import socket', 'import requests',
            'import urllib', 'import http', 'subprocess.', 'os.system', 'os.popen',
            'Popen', 'shell=True', 'open(', 'print(', 'socket.', 'requests.',
            'urllib.', 'kubectl', 'crictl', 'write_marker', 'mark_marker',
            'stop_deployment', 'resume_deployment', 'ShutdownReceipt(',
            'application/json-patch+json',
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, module)


if __name__ == '__main__':
    unittest.main()
