"""Deterministic fake-backend tests for the unactivated NATS quiesce module."""
from dataclasses import fields, replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import nats_ha_migration as migration
from scripts.vps import nats_quiesce as q


def metrics(**overrides):
    values = {item.name: 0 for item in fields(q.ConsumerMetrics)}
    values.update(overrides)
    return q.ConsumerMetrics(**values)


class FakeClock:
    def __init__(self, now=None, monotonic=100.0):
        self.current = now or datetime(2026, 12, 25, 6, 45, 10, tzinfo=timezone.utc)
        self._monotonic = float(monotonic)

    def now(self):
        return self.current

    def monotonic(self):
        return self._monotonic

    def advance(self, seconds):
        self.current += timedelta(seconds=seconds)
        self._monotonic += seconds


class FakeBackend:
    def __init__(self, clock, *, kind='standalone',
                 replicas=None):
        self.clock = clock
        self.kind = kind
        self.namespace = q.NAMESPACE
        self.pod_serial = 0
        self.deployments = {}
        self.original_pods = {}
        counts = {
            'gateway': 3, 'media': 1, 'calls': 1, 'chat': 1, 'auth': 1,
        }
        if replicas:
            counts.update(replicas)
        for name in q.FIXED_DEPLOYMENTS:
            pods = tuple(self._new_pod(name) for _ in range(counts[name]))
            self.original_pods[name] = pods
            self.deployments[name] = q.DeploymentState(
                namespace=q.NAMESPACE, name=name,
                uid=f'uid-{name}', replicas=counts[name],
                pods=pods, ready=True,
            )
        self.call_log = []
        self.stop_calls = []
        self.resume_calls = []
        self.health_calls = 0
        self.obs_calls = 0
        self.metrics = metrics()
        self.process_ready = True
        self.consumer_ready = True
        self.fcm_available = True
        self.extra_deployments = []
        self.advance_on_call = 0.0
        self.fail_stop = set()
        self.partial_stop = set()
        self.fail_resume = set()
        self.health_hook = None
        self.receipt_hook = None
        self.resume_receipt_hook = None
        self.after_stop_hook = None
        self.after_resume_hook = None
        self.observation_hook = None

    def _new_pod(self, name):
        self.pod_serial += 1
        return q.PodIdentity(
            name=f'{name}-p{self.pod_serial}',
            uid=f'pod-uid-{self.pod_serial}',
        )

    def _record(self, method, timeout):
        self.call_log.append((method, timeout))
        if self.advance_on_call:
            self.clock.advance(self.advance_on_call)

    def list_deployments(self, namespace, *, timeout):
        self._record('list_deployments', timeout)
        if namespace != q.NAMESPACE:
            raise RuntimeError('unexpected namespace')
        return list(self.deployments.values()) + list(self.extra_deployments)

    def consumer_health(self, namespace, *, timeout):
        self.health_calls += 1
        self._record('consumer_health', timeout)
        if self.health_hook is not None:
            self.health_hook(self, self.health_calls)
        auth = self.deployments['auth']
        return q.ConsumerHealth(
            namespace=q.NAMESPACE,
            deployment_name='auth',
            deployment_uid=auth.uid,
            process_ready=self.process_ready,
            consumer_ready=self.consumer_ready,
            fcm_available=self.fcm_available,
            observed_at=self.clock.now(),
            metrics=self.metrics,
        )

    def _standalone_payload(self, stamp, server_id, index):
        payload = {
            'server_id': server_id,
            'now': stamp.isoformat().replace('+00:00', 'Z'),
            'accounts': 1,
            'total': 1,
            'streams': 1,
            'consumers': 1,
            'messages': 0,
            'account_details': [{
                'name': '$G',
                'stream_detail': [{
                    'name': migration.STREAM_NAME,
                    'state': {'messages': 0, 'consumer_count': 1},
                    'consumer_detail': [{
                        'stream_name': migration.STREAM_NAME,
                        'name': migration.CONSUMER_NAME,
                        'num_pending': 0,
                        'num_ack_pending': 0,
                        'num_redelivered': 0,
                    }],
                }],
            }],
        }
        if index is None:
            return json.dumps(payload)
        return payload

    def _ha_payload(self, stamp, server_id, pod, stream_leader, consumer_leader):
        pods = tuple(migration.HA_PODS)

        def cluster(leader, group):
            peers = ([p for p in pods if p != pod]
                     if pod == leader else [pod, leader])
            return {
                'leader': leader,
                'name': 'vault-nats-ha',
                'raft_group': group,
                'replicas': [
                    {
                        'name': peer,
                        'current': pod == leader or peer == leader,
                    }
                    for peer in peers
                ],
            }

        consumer = {
            'stream_name': migration.STREAM_NAME,
            'name': migration.CONSUMER_NAME,
            'num_pending': 0,
            'num_ack_pending': 0,
            'num_redelivered': 0,
            'cluster': cluster(consumer_leader, 'consumer'),
        }
        stream = {
            'name': migration.STREAM_NAME,
            'state': {'messages': 0, 'consumer_count': 1},
            'cluster': cluster(stream_leader, 'stream'),
            'consumer_detail': [consumer],
        }
        return {
            'server_id': server_id,
            'now': stamp.isoformat().replace('+00:00', 'Z'),
            'accounts': 1,
            'total': 1,
            'streams': 1,
            'consumers': 1,
            'messages': 0,
            'account_details': [{'name': '$G', 'stream_detail': [stream]}],
        }

    def _make_observation(self, index, topology):
        now = self.clock.now()
        stamp = now - timedelta(seconds=10) + timedelta(seconds=index * 2)
        if topology.kind is q.TopologyKind.STANDALONE:
            payload = self._standalone_payload(stamp, 'N' + 'A' * 55, None)
            payloads = {'nats-0': payload}
        else:
            stream_leader = migration.HA_PODS[2]
            consumer_leader = migration.HA_PODS[1]
            payloads = {}
            for pod_index, pod in enumerate(migration.HA_PODS):
                server_id = 'N' + chr(ord('A') + pod_index) * 55
                payload = self._ha_payload(
                    stamp, server_id, pod, stream_leader, consumer_leader,
                )
                payloads[pod] = json.dumps(payload)
        return q.NatsObservation(
            authenticated=True,
            topology=topology,
            observed_at=now,
            payloads=payloads,
        )

    def observe_nats(self, topology, *, timeout):
        index = self.obs_calls
        self.obs_calls += 1
        self._record('observe_nats', timeout)
        observation = self._make_observation(index, topology)
        if self.observation_hook is not None:
            replacement = self.observation_hook(self, index, observation)
            if replacement is not None:
                observation = replacement
        return observation

    def stop_deployment(self, namespace, target, *, graceful, timeout):
        self.stop_calls.append(target.name)
        self._record('stop_deployment', timeout)
        if namespace != q.NAMESPACE or not graceful:
            raise RuntimeError('invalid stop request')
        if target.name not in q.STOP_ORDER:
            raise RuntimeError('unauthorized stop target')
        if target.name in self.fail_stop:
            raise RuntimeError('synthetic stop failure')
        state = self.deployments[target.name]
        if state.uid != target.uid or state.pods != target.original_pods:
            raise RuntimeError('stale stop target')
        if target.name in self.partial_stop:
            keep = state.pods[:1] if len(state.pods) > 1 else state.pods
            self.deployments[target.name] = q.DeploymentState(
                namespace=q.NAMESPACE, name=target.name, uid=target.uid,
                replicas=len(keep), pods=keep, ready=True,
            )
        else:
            self.deployments[target.name] = q.DeploymentState(
                namespace=q.NAMESPACE, name=target.name, uid=target.uid,
                replicas=0, pods=(), ready=False,
            )
        if self.after_stop_hook is not None:
            self.after_stop_hook(self, target.name)
        receipt = q.ShutdownReceipt(
            deployment_name=target.name,
            deployment_uid=target.uid,
            verified=True,
            graceful=True,
            forced=False,
            timed_out=False,
            events_dropped_delta=0,
            signals_lost_delta=0, events_failed_delta=0, event_encoding_failures_delta=0,
            signal_encoding_failures_delta=0, pending_after=0,
            stopped_pods=target.original_pods,
            observed_at=self.clock.now(),
        )
        if self.receipt_hook is not None:
            receipt = self.receipt_hook(self, target.name, receipt)
        return receipt

    def resume_deployment(self, namespace, target, *, timeout):
        self.resume_calls.append(target.name)
        self._record('resume_deployment', timeout)
        if namespace != q.NAMESPACE:
            raise RuntimeError('invalid resume namespace')
        if target.name not in q.STOP_ORDER:
            raise RuntimeError('unauthorized resume target')
        if target.name in self.fail_resume:
            raise RuntimeError('synthetic resume failure')
        state = self.deployments[target.name]
        if state.uid != target.uid:
            raise RuntimeError('replacement deployment')
        pods = tuple(self._new_pod(target.name) for _ in range(target.replicas))
        self.deployments[target.name] = q.DeploymentState(
            namespace=q.NAMESPACE, name=target.name, uid=target.uid,
            replicas=target.replicas, pods=pods, ready=True,
        )
        if self.after_resume_hook is not None:
            self.after_resume_hook(self, target.name)
        receipt = q.ResumeReceipt(
            deployment_name=target.name,
            deployment_uid=target.uid,
            replicas=target.replicas,
            verified=True,
            ready=True,
            observed_at=self.clock.now(),
        )
        if self.resume_receipt_hook is not None:
            receipt = self.resume_receipt_hook(self, target.name, receipt)
        return receipt


def make_fake(**kwargs):
    clock = FakeClock()
    return clock, FakeBackend(clock, **kwargs)


class QuiesceSuccessTests(unittest.TestCase):
    def test_standalone_success_resume_and_handle_reuse(self):
        clock, fake = make_fake()
        original = {name: (state.uid, state.replicas, state.pods)
                    for name, state in fake.deployments.items()}
        handle = q.quiesce(fake, topology='standalone', timeout=30, clock=clock)

        self.assertEqual(handle.topology, q.expected_topology('standalone'))
        self.assertEqual(handle.topology.kind, q.TopologyKind.STANDALONE)
        self.assertEqual(handle.stopped_names, q.STOP_ORDER)
        self.assertEqual(handle.evidence.drain_checks, 3)
        self.assertEqual(handle.evidence.preserved_auth.uid, 'uid-auth')
        self.assertEqual(fake.stop_calls, list(q.STOP_ORDER))
        self.assertEqual(fake.resume_calls, [])
        self.assertEqual(fake.obs_calls, 4)
        for name in ('gateway', 'media', 'calls', 'chat'):
            state = fake.deployments[name]
            self.assertEqual(state.uid, original[name][0])
            self.assertEqual(state.replicas, 0)
            self.assertEqual(state.pods, ())
        auth = fake.deployments['auth']
        self.assertEqual((auth.uid, auth.replicas, auth.pods), original['auth'])
        self.assertTrue(all(item[1] > 0 for item in fake.call_log))
        self.assertTrue(all(item[1] <= 30 for item in fake.call_log))

        result = handle.resume(fake, timeout=30, clock=clock)
        self.assertEqual(result.topology, handle.topology)
        self.assertEqual(result.resumed, ('chat', 'calls', 'media', 'gateway'))
        self.assertEqual(fake.resume_calls, list(result.resumed))
        for name in ('gateway', 'media', 'calls', 'chat'):
            uid, replicas, old_pods = original[name]
            state = fake.deployments[name]
            self.assertEqual(state.uid, uid)
            self.assertEqual(state.replicas, replicas)
            self.assertEqual(len(state.pods), replicas)
            self.assertTrue(state.ready)
            self.assertFalse({pod.uid for pod in state.pods}
                             & {pod.uid for pod in old_pods})
        auth = fake.deployments['auth']
        self.assertEqual((auth.uid, auth.replicas, auth.pods), original['auth'])
        resume_count = len(fake.resume_calls)
        with self.assertRaises(q.QuiesceError) as caught:
            handle.resume(fake, timeout=30, clock=clock)
        self.assertEqual(caught.exception.code, 'handle_reused')
        self.assertIsNone(caught.exception.intervention)
        self.assertEqual(len(fake.resume_calls), resume_count)

    def test_ha_topology_success(self):
        clock, fake = make_fake(kind='ha')
        handle = q.quiesce(fake, topology='ha', timeout=30, clock=clock)
        self.assertEqual(handle.topology, q.expected_topology('ha'))
        self.assertEqual(handle.topology.kind, q.TopologyKind.HA)
        self.assertEqual(handle.topology.broker_pods, migration.HA_PODS)
        self.assertEqual(handle.stopped_names, q.STOP_ORDER)
        self.assertEqual(fake.obs_calls, 4)
        result = handle.resume(fake, timeout=30, clock=clock)
        self.assertEqual(result.resumed, ('chat', 'calls', 'media', 'gateway'))
        self.assertTrue(all(state.ready for state in fake.deployments.values()))

    def test_callbacks_are_bounded_by_caller_timeout(self):
        clock, fake = make_fake()
        fake.advance_on_call = 0.25
        handle = q.quiesce(fake, topology='standalone', timeout=20, clock=clock)
        self.assertIsInstance(handle, q.QuiescedHandle)
        timeouts = [timeout for _, timeout in fake.call_log]
        self.assertTrue(all(0 < timeout <= 20 for timeout in timeouts))
        self.assertLess(timeouts[-1], timeouts[0])

        clock, fake = make_fake()
        fake.advance_on_call = 10
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=5, clock=clock)
        self.assertEqual(caught.exception.code, 'timeout')
        self.assertIsNone(caught.exception.intervention)
        self.assertEqual(fake.stop_calls, [])
        self.assertEqual(fake.resume_calls, [])


class QuiesceFailureRollbackTests(unittest.TestCase):
    def assert_restored(self, fake):
        for name in q.FIXED_DEPLOYMENTS:
            state = fake.deployments[name]
            self.assertTrue(state.ready, name)
            self.assertEqual(state.uid, f'uid-{name}', name)
            self.assertEqual(state.replicas, len(state.pods), name)

    def test_timeout_after_stop_has_separate_recovery_budget(self):
        clock, fake = make_fake()
        def spend(f,name):
            if name=='gateway': clock.advance(40)
        fake.after_stop_hook=spend
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake,topology='standalone',timeout=30,clock=clock)
        self.assertEqual(caught.exception.code,'timeout')
        self.assertIsNone(caught.exception.intervention)
        self.assertEqual(fake.resume_calls,['gateway'])
        self.assert_restored(fake)

    def test_invalid_baseline_refuses_without_stopping(self):
        clock,fake=make_fake()
        fake.observation_hook=lambda f,i,o:replace(o,authenticated=False)
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake,topology='standalone',timeout=30,clock=clock)
        self.assertEqual(caught.exception.code,'unauthenticated_nats')
        self.assertEqual(fake.stop_calls,[])
        self.assertEqual(fake.resume_calls,[])

    def test_entire_broker_replaced_after_baseline_refuses(self):
        clock,fake=make_fake()
        def replace_all(f,i,o):
            if i==0:return o
            raw=json.loads(o.payloads['nats-0']);raw['server_id']='N'+'C'*55
            return replace(o,payloads={'nats-0':json.dumps(raw)})
        fake.observation_hook=replace_all
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake,topology='standalone',timeout=30,clock=clock)
        self.assertEqual(caught.exception.code,'invalid_nats_observation')
        self.assertEqual(fake.resume_calls,['chat','calls','media','gateway'])
        self.assert_restored(fake)

    def test_partial_stop_rolls_back_reverse_order(self):
        clock, fake = make_fake(replicas={'calls': 2})
        fake.partial_stop = {'calls'}
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        error = caught.exception
        self.assertEqual(error.code, 'partial_stop')
        self.assertIsNone(error.intervention)
        self.assertEqual(fake.stop_calls, ['gateway', 'media', 'calls'])
        self.assertEqual(fake.resume_calls, ['calls', 'media', 'gateway'])
        self.assertEqual(error.resumed, ('calls', 'media', 'gateway'))
        self.assertNotIn('chat', fake.stop_calls)
        self.assertNotIn('auth', fake.stop_calls)
        self.assert_restored(fake)
        self.assertEqual(fake.deployments['calls'].replicas, 2)

    def test_stop_failure_before_mutation_rolls_back_only_verified_stops(self):
        clock, fake = make_fake()
        fake.fail_stop = {'media'}
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        error = caught.exception
        self.assertEqual(error.code, 'stop_failed')
        self.assertIsNone(error.intervention)
        self.assertEqual(fake.stop_calls, ['gateway', 'media'])
        self.assertEqual(fake.resume_calls, ['gateway'])
        self.assertEqual(error.resumed, ('gateway',))
        self.assert_restored(fake)

    def test_unverified_or_lossy_shutdown_receipts_are_rejected(self):
        variants = {
            'missing_receipt': lambda _f, _n, r: None,
            'unverified': lambda _f, _n, r: replace(r, verified=None),
            'not_graceful': lambda _f, _n, r: replace(r, graceful=False),
            'forced': lambda _f, _n, r: replace(r, forced=True),
            'timed_out': lambda _f, _n, r: replace(r, timed_out=True),
            'dropped': lambda _f, _n, r: replace(r, events_dropped_delta=1),
            'lost': lambda _f, _n, r: replace(r, signals_lost_delta=1),
            'no_timestamp': lambda _f, _n, r: replace(r, observed_at=None),
            'partial_pods': lambda _f, _n, r: replace(
                r, stopped_pods=r.stopped_pods[:-1]),
        }
        for label, mutate in variants.items():
            with self.subTest(variant=label):
                clock, fake = make_fake()
                fake.receipt_hook = (
                    lambda f, name, receipt, fn=mutate:
                    fn(f, name, receipt) if name == 'chat' else receipt
                )
                with self.assertRaises(q.QuiesceError) as caught:
                    q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
                error = caught.exception
                self.assertIn(error.code, {
                    'unverified_receipt', 'shutdown_loss', 'partial_stop',
                })
                self.assertIsNone(error.intervention)
                self.assertEqual(fake.stop_calls, list(q.STOP_ORDER))
                self.assertEqual(fake.resume_calls,
                                 ['chat', 'calls', 'media', 'gateway'])
                self.assert_restored(fake)

    def test_metrics_loss_or_pending_change_rolls_back(self):
        scenarios = {
            'loss_changed': (
                lambda f, call: setattr(
                    f, 'metrics', replace(f.metrics, auth_push_failures=1),
                ) if call == 2 else None,
                'metrics_loss_changed',
            ),
            'pending_increased': (
                lambda f, call: setattr(
                    f, 'metrics', replace(f.metrics, auth_push_pending=1),
                ) if call == 2 else None,
                'metrics_pending_increased',
            ),
            'pending_final': (
                lambda f, call: setattr(
                    f, 'metrics', replace(f.metrics, auth_push_pending=1),
                ) if call == 1 else None,
                'pending_not_zero',
            ),
        }
        for label, (mutate, expected) in scenarios.items():
            with self.subTest(variant=label):
                clock, fake = make_fake()
                fake.health_hook = mutate
                with self.assertRaises(q.QuiesceError) as caught:
                    q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
                error = caught.exception
                self.assertEqual(error.code, expected)
                self.assertIsNone(error.intervention)
                self.assertEqual(fake.resume_calls,
                                 ['chat', 'calls', 'media', 'gateway'])
                self.assert_restored(fake)

    def test_fcm_unavailable_or_unknown_health_is_rejected(self):
        clock, fake = make_fake()
        fake.fcm_available = False
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        self.assertEqual(caught.exception.code, 'fcm_unavailable')
        self.assertEqual(fake.stop_calls, [])
        self.assertEqual(fake.resume_calls, [])
        self.assertIsNone(caught.exception.intervention)

        clock, fake = make_fake()
        fake.process_ready = None
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        self.assertEqual(caught.exception.code, 'unknown_health')
        self.assertEqual(fake.stop_calls, [])

        clock, fake = make_fake()

        def lose_fcm(f, call_index):
            if call_index == 2:
                f.fcm_available = False

        fake.health_hook = lose_fcm
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        self.assertEqual(caught.exception.code, 'fcm_unavailable')
        self.assertIsNone(caught.exception.intervention)
        self.assertEqual(fake.resume_calls,
                         ['chat', 'calls', 'media', 'gateway'])
        self.assert_restored(fake)

    def test_stale_changed_or_unauthenticated_nats_observations_rejected(self):
        actions = {
            'stale_observed_at': (
                lambda f, i, o: replace(
                    o, observed_at=f.clock.now() - timedelta(seconds=31),
                ) if i == 0 else o,
                'stale_nats_observation',
            ),
            'unauthenticated': (
                lambda f, i, o: replace(o, authenticated=False) if i == 0 else o,
                'unauthenticated_nats',
            ),
            'topology_changed': (
                lambda f, i, o: replace(o, topology=q.expected_topology('ha'))
                if i == 0 else o,
                'topology_mismatch',
            ),
            'server_changed': (
                self._change_server,
                'invalid_nats_observation',
            ),
            'stale_payload': (
                self._stale_payloads,
                'stale_nats_observation',
            ),
            'nonzero_pending': (
                self._nonzero_pending,
                'drain_not_zero',
            ),
            'missing_broker_payload': (
                lambda f, i, o: replace(o, payloads={}) if i == 0 else o,
                'invalid_nats_observation',
            ),
        }
        for label, (hook, expected) in actions.items():
            with self.subTest(variant=label):
                clock, fake = make_fake()
                fake.observation_hook = lambda f,i,o: o if i==0 else hook(f,i-1,o)
                with self.assertRaises(q.QuiesceError) as caught:
                    q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
                error = caught.exception
                self.assertEqual(error.code, expected)
                self.assertIsNone(error.intervention)
                self.assertEqual(fake.resume_calls,
                                 ['chat', 'calls', 'media', 'gateway'])
                self.assert_restored(fake)

    @staticmethod
    def _change_server(fake, index, observation):
        if index != 1:
            return observation
        payloads = dict(observation.payloads)
        raw = payloads['nats-0']
        data = json.loads(raw)
        data['server_id'] = 'N' + 'B' * 55
        payloads['nats-0'] = json.dumps(data)
        return replace(observation, payloads=payloads)

    @staticmethod
    def _stale_payloads(fake, index, observation):
        payloads = {}
        for pod, raw in observation.payloads.items():
            data = json.loads(raw)
            stamp = datetime.fromisoformat(data['now'].replace('Z', '+00:00'))
            data['now'] = (
                stamp - timedelta(seconds=120)
            ).isoformat().replace('+00:00', 'Z')
            payloads[pod] = json.dumps(data)
        return replace(observation, payloads=payloads)

    @staticmethod
    def _nonzero_pending(fake, index, observation):
        if index != 1:
            return observation
        payloads = dict(observation.payloads)
        raw = payloads['nats-0']
        data = json.loads(raw)
        data['account_details'][0]['stream_detail'][0]['consumer_detail'][0][
            'num_ack_pending'] = 1
        payloads['nats-0'] = json.dumps(data)
        return replace(observation, payloads=payloads)

    def test_ha_changed_snapshot_rolls_back(self):
        clock, fake = make_fake(kind='ha')

        def change_leader(f, index, observation):
            if index != 1:
                return observation
            payloads = dict(observation.payloads)
            pod = migration.HA_PODS[0]
            data = json.loads(payloads[pod])
            data['account_details'][0]['stream_detail'][0]['cluster'][
                'leader'] = migration.HA_PODS[0]
            payloads[pod] = json.dumps(data)
            return replace(observation, payloads=payloads)

        fake.observation_hook = change_leader
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='ha', timeout=30, clock=clock)
        self.assertEqual(caught.exception.code, 'invalid_nats_observation')
        self.assertIsNone(caught.exception.intervention)
        self.assertEqual(fake.resume_calls,
                         ['chat', 'calls', 'media', 'gateway'])
        self.assert_restored(fake)

    def test_unauthorized_or_incomplete_inventory_never_mutates(self):
        clock, fake = make_fake()
        fake.extra_deployments = [q.DeploymentState(
            namespace=q.NAMESPACE, name='redis', uid='uid-redis',
            replicas=1, pods=(q.PodIdentity('redis-0', 'uid-redis-pod'),),
            ready=True,
        )]
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        self.assertEqual(caught.exception.code, 'unauthorized_workload')
        self.assertEqual(fake.stop_calls, [])
        self.assertEqual(fake.resume_calls, [])
        self.assertIsNone(caught.exception.intervention)

        clock, fake = make_fake()
        del fake.deployments['media']
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        self.assertEqual(caught.exception.code, 'invalid_inventory')
        self.assertEqual(fake.stop_calls, [])

    def test_recreated_producer_is_rejected(self):
        clock, fake = make_fake()

        def recreate_gateway(f, index, observation):
            if index != 1:
                return observation
            state = f.deployments['gateway']
            pods = tuple(f._new_pod('gateway') for _ in range(3))
            f.deployments['gateway'] = q.DeploymentState(
                namespace=q.NAMESPACE, name='gateway', uid=state.uid,
                replicas=3, pods=pods, ready=True,
            )
            return observation

        fake.observation_hook = recreate_gateway
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        error = caught.exception
        self.assertEqual(error.code, 'producer_recreated')
        self.assertIsNone(error.intervention)
        self.assertEqual(fake.resume_calls,
                         ['chat', 'calls', 'media', 'gateway'])
        self.assert_restored(fake)
        self.assertEqual(fake.deployments['gateway'].replicas, 3)

    def test_unexpected_replacement_is_not_touched(self):
        clock, fake = make_fake()

        def replace_gateway(f, name):
            if name != 'gateway':
                return
            f.deployments['gateway'] = q.DeploymentState(
                namespace=q.NAMESPACE, name='gateway',
                uid='replacement-uid', replicas=0, pods=(), ready=False,
            )

        fake.after_stop_hook = replace_gateway
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        error = caught.exception
        self.assertEqual(error.code, 'unexpected_replacement')
        self.assertIsNotNone(error.intervention)
        self.assertEqual([item.name for item in error.intervention.unresolved],
                         ['gateway'])
        self.assertEqual(fake.resume_calls, [])
        self.assertEqual(fake.deployments['gateway'].uid, 'replacement-uid')

    def test_rollback_resume_failure_surfaces_intervention(self):
        clock, fake = make_fake(replicas={'calls': 2})
        fake.partial_stop = {'calls'}
        fake.fail_resume = {'media'}
        with self.assertRaises(q.QuiesceError) as caught:
            q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        error = caught.exception
        self.assertEqual(error.code, 'partial_stop')
        self.assertIsNotNone(error.intervention)
        self.assertEqual(error.resumed, ('calls',))
        self.assertEqual(error.intervention.resumed, ('calls',))
        self.assertEqual([item.name for item in error.intervention.unresolved],
                         ['media', 'gateway'])
        self.assertEqual(fake.resume_calls, ['calls', 'media'])
        self.assertEqual(fake.deployments['calls'].replicas, 2)
        self.assertTrue(fake.deployments['calls'].ready)
        self.assertEqual(fake.deployments['gateway'].replicas, 0)
        self.assertEqual(fake.deployments['media'].replicas, 0)


class HandleResumeFailureTests(unittest.TestCase):
    def assert_quiesced(self, fake):
        for name in q.STOP_ORDER:
            state = fake.deployments[name]
            self.assertEqual(state.replicas, 0, name)
            self.assertEqual(state.pods, (), name)
        self.assertTrue(fake.deployments['auth'].ready)

    def test_resume_failure_surfaces_intervention_and_blocks_reuse(self):
        clock, fake = make_fake()
        handle = q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        fake.fail_resume = {'calls'}
        with self.assertRaises(q.QuiesceError) as caught:
            handle.resume(fake, timeout=30, clock=clock)
        error = caught.exception
        self.assertEqual(error.code, 'resume_failed')
        self.assertIsNotNone(error.intervention)
        self.assertEqual(error.resumed, ('chat',))
        self.assertEqual([item.name for item in error.intervention.unresolved],
                         ['calls', 'media', 'gateway'])
        self.assertEqual(fake.resume_calls, ['chat', 'calls'])
        self.assertTrue(fake.deployments['chat'].ready)
        self.assertTrue(fake.deployments['auth'].ready)
        for name in ('calls', 'media', 'gateway'):
            self.assertEqual(fake.deployments[name].replicas, 0, name)
        count = len(fake.resume_calls)
        with self.assertRaises(q.QuiesceError) as caught:
            handle.resume(fake, timeout=30, clock=clock)
        self.assertEqual(caught.exception.code, 'handle_needs_intervention')
        self.assertEqual(len(fake.resume_calls), count)

    def test_unexpected_replacement_during_resume_is_not_touched(self):
        clock, fake = make_fake()
        handle = q.quiesce(fake, topology='standalone', timeout=30, clock=clock)

        def replace_calls(f, name):
            if name != 'chat':
                return
            f.deployments['calls'] = q.DeploymentState(
                namespace=q.NAMESPACE, name='calls',
                uid='replacement-uid', replicas=0, pods=(), ready=False,
            )

        fake.after_resume_hook = replace_calls
        with self.assertRaises(q.QuiesceError) as caught:
            handle.resume(fake, timeout=30, clock=clock)
        error = caught.exception
        self.assertEqual(error.code, 'unexpected_replacement')
        self.assertIsNotNone(error.intervention)
        self.assertEqual(error.resumed, ('chat',))
        self.assertEqual([item.name for item in error.intervention.unresolved],
                         ['calls', 'media', 'gateway'])
        self.assertEqual(fake.resume_calls, ['chat'])
        self.assertEqual(fake.deployments['calls'].uid, 'replacement-uid')
        self.assertTrue(fake.deployments['chat'].ready)

    def test_recreated_producer_blocks_handle_resume_before_any_resume(self):
        clock, fake = make_fake()
        handle = q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        state = fake.deployments['gateway']
        fake.deployments['gateway'] = q.DeploymentState(
            namespace=q.NAMESPACE, name='gateway', uid=state.uid,
            replicas=1, pods=(fake._new_pod('gateway'),), ready=True,
        )
        with self.assertRaises(q.QuiesceError) as caught:
            handle.resume(fake, timeout=30, clock=clock)
        error = caught.exception
        self.assertEqual(error.code, 'producer_recreated')
        self.assertIsNotNone(error.intervention)
        self.assertEqual(fake.resume_calls, [])
        self.assertEqual(error.intervention.resumed, ())

    def test_bad_resume_receipt_surfaces_intervention(self):
        clock, fake = make_fake()
        handle = q.quiesce(fake, topology='standalone', timeout=30, clock=clock)
        fake.resume_receipt_hook = lambda f, name, receipt: replace(
            receipt, replicas=(receipt.replicas or 0) + 1,
        ) if name == 'chat' else receipt
        with self.assertRaises(q.QuiesceError) as caught:
            handle.resume(fake, timeout=30, clock=clock)
        error = caught.exception
        self.assertEqual(error.code, 'unverified_receipt')
        self.assertIsNotNone(error.intervention)
        self.assertEqual(fake.resume_calls, ['chat'])
        self.assertEqual([item.name for item in error.intervention.unresolved],
                         ['chat', 'calls', 'media', 'gateway'])


class SourceBoundaryTests(unittest.TestCase):
    def test_module_has_no_real_io_or_command_strings(self):
        source = (ROOT / 'scripts' / 'vps' / 'nats_quiesce.py').read_text()
        for forbidden in (
            'import os', 'import subprocess', 'import socket', 'import requests',
            'import logging', 'subprocess.', 'os.system', 'os.popen', 'Popen',
            'shell=True', 'open(', 'print(', 'socket.', 'requests.',
            'write_marker', 'mark_marker', 'activate(',
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
