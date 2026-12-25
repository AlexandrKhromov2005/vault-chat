import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts.vps import cnpg_activation_data as data, cnpg_active_profile as active

OP = 'a' * 32
PROFILE = active.parse_stage_only_profile(
    postgres_image='ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'b' * 64,
    operator_image='ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'c' * 64,
)


class FakeCluster:
    def __init__(self):
        self.events = []
        self.ready = True
        self.workloads = {}
        for d in data.DOMAINS:
            self.workloads[('statefulset', d.domain + '-postgres', data.NAMESPACE)] = 1
            self.workloads[('deployment', d.domain, data.NAMESPACE)] = 1
        self.workloads[('deployment', 'gateway', data.NAMESPACE)] = 3
        self.workloads[('deployment', 'haproxy', data.EDGE)] = 1
        self.pvc_override = None
        self.modified = None
        self.clients = '0'

    def __call__(self, *args, namespace=data.NAMESPACE, **kw):
        if args[0] == 'get':
            kind, name = args[1:3]
            if kind == 'pods':
                label = args[3].removeprefix('app=')
                count = next(n for (k, name, ns), n in self.workloads.items() if name == label and ns == namespace)
                return json.dumps({'items': [{}] * count})
            if kind == 'pvc':
                return json.dumps({'metadata': {'name': name, 'namespace': namespace,
                    'uid': self.pvc_override or name + '-uid'}, 'status': {'phase': 'Bound'}})
            n = self.workloads[(kind, name, namespace)]
            return json.dumps({'metadata': {'name': name, 'namespace': namespace, 'uid': name+'-uid'},
                'spec': {'replicas': n, 'template': {'fixture': 'changed' if self.modified == name else name}},
                'status': {'readyReplicas': n}})
        if args[0] == 'scale':
            kind, name = args[1].split('/')
            n = int(args[2].split('=')[1])
            self.workloads[kind, name, namespace] = n
            self.events.append(('scale', name, n))
            return ''
        if args[0] == 'rollout':
            return ''
        if args[0] == 'exec' and args[-1] == data.CLIENT_SQL:
            return self.clients
        raise AssertionError(args)


class DataMigrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fake = FakeCluster()
        self.m = data.DataMigration(root=self.root, profile=PROFILE, operation_id=OP,
            kubectl=self.fake, kubectl_command=mock.Mock(), private_dir=self.root/'private',
            verify_old_ready=lambda:self.fake.ready)

    def test_wait_retries_only_temporary_old_workload_readiness(self):
        original=self.m.observe_sources
        with mock.patch.object(self.m,'observe_sources',side_effect=[data.OldWorkloadNotReady('transient'), {'ready':True}]) as check:
            self.assertEqual(self.m.wait_ready_sources(clock=lambda:0,sleep=lambda _:None),{'ready':True})
            self.assertEqual(check.call_count,2)
        with mock.patch.object(self.m,'observe_sources',side_effect=data.ActivationDataError('changed identity')) as check:
            with self.assertRaisesRegex(data.ActivationDataError,'changed identity'):
                self.m.wait_ready_sources(clock=lambda:0,sleep=lambda _:None)
            self.assertEqual(check.call_count,1)
        with mock.patch.object(self.m,'observe_sources',side_effect=data.OldWorkloadNotReady('transient')):
            with self.assertRaises(data.OldWorkloadNotReady):
                self.m.wait_ready_sources(timeout=0,clock=lambda:0,sleep=lambda _:None)
        self.assertIsNotNone(original())
        self.assertEqual(self.fake.events,[])

    def test_freeze_and_verified_old_rollback_order(self):
        self.m.observe_sources()
        self.m.freeze_gateway(operation_id=OP)
        self.m.freeze_writers(operation_id=OP)
        self.assertEqual(self.fake.events[:2], [('scale','gateway',0),('scale','haproxy',0)])
        self.m.rollback(operation_id=OP, profile=PROFILE, capture=None)
        self.assertEqual(self.fake.events[-2:], [('scale','gateway',3),('scale','haproxy',1)])

    def test_reject_changed_old_identity_and_pvc(self):
        self.m.observe_sources()
        self.fake.modified = 'auth'
        with self.assertRaisesRegex(data.ActivationDataError, 'old application workload changed'):
            self.m.freeze_gateway(operation_id=OP)
        self.fake.modified = None
        self.fake.pvc_override = 'foreign-uid'
        with self.assertRaisesRegex(data.ActivationDataError, 'PVC identity changed'):
            self.m.freeze_gateway(operation_id=OP)
        self.assertEqual(self.fake.events, [])

    def test_never_rolls_back_active_or_ambiguous_marker(self):
        self.m.observe_sources()
        marker = active.marker_path(self.root)
        marker.symlink_to(self.root/'not-present')
        with self.assertRaisesRegex(data.ActivationDataError, 'legacy rollback forbidden'):
            self.m.rollback(operation_id=OP, profile=PROFILE, capture=None)
        self.assertEqual(self.fake.events, [])

    def test_writers_need_actual_zero_clients(self):
        self.m.observe_sources()
        self.m.freeze_gateway(operation_id=OP)
        self.fake.clients = '1'
        with self.assertRaisesRegex(data.ActivationDataError, 'runtime clients'):
            self.m.freeze_writers(operation_id=OP)

    def test_rollback_requires_dependency_readiness(self):
        self.m.observe_sources()
        self.fake.ready = False
        with self.assertRaisesRegex(data.ActivationDataError, 'readiness was not verified'):
            self.m.rollback(operation_id=OP, profile=PROFILE, capture=None)
