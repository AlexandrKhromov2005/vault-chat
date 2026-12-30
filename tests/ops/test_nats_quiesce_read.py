import copy
import unittest

from scripts.vps import nats_quiesce as q, nats_quiesce_read as r
from test_nats_quiesce_inventory import make_fixture, raw_lists, deployment_object, replicaset_object, pod_object


def fixture():
    x = make_fixture()
    for name in ('redis', 'profile-cache'):
        x['deployments'].append(deployment_object(name, 1))
        x['replicasets'].append(replicaset_object(name, 1))
        x['pods'].append(pod_object(name, name+'-pod', 'uid-pod-'+name))
    for i, d in enumerate(x['deployments']):
        d['metadata']['resourceVersion'] = str(i+1)
    for rs in x['replicasets']:
        rs['metadata']['labels'] = {'app': rs['metadata']['ownerReferences'][0]['name']}
    return x


class Transport:
    def __init__(self, x, final=None):
        self.x, self.final, self.calls = x, final or x, []
    def read_list(self, kind, namespace, *, timeout):
        assert namespace == q.NAMESPACE and 0 < timeout <= 30
        first = not self.calls
        self.calls.append(kind)
        d, rs, u = raw_lists(self.x if first or kind != 'deployments' else self.final)
        return {'deployments': d, 'replicasets': rs, 'pods': u}[kind]


class ReadTests(unittest.TestCase):
    def test_exact_full_projection_and_bracket(self):
        t = Transport(fixture())
        got = r.collect_inventory(t, timeout=10)
        self.assertEqual(len(got.snapshot.deployments), 5)
        self.assertEqual(len(got.snapshot.containers), 7)
        self.assertEqual(len(got.versions), 7)
        self.assertEqual(t.calls, ['deployments', 'replicasets', 'pods', 'deployments'])

    def test_deployment_resource_version_or_uid_changed_is_refused(self):
        x = fixture()
        for key in ('resourceVersion', 'uid'):
            y = copy.deepcopy(x)
            y['deployments'][0]['metadata'][key] = 'changed'
            with self.assertRaises(q.QuiesceError):
                r.collect_inventory(Transport(x, y), timeout=10)

    def test_unrelated_or_mislabelled_workload_is_refused(self):
        for kind in ('deployment', 'selector', 'pod'):
            x = fixture()
            if kind == 'deployment':
                x['deployments'].append(deployment_object('unknown', 1))
            elif kind == 'selector':
                x['deployments'][-1]['spec']['selector'] = {'matchLabels': {'app': 'auth'}}
            else:
                x['pods'][-1]['metadata']['labels']['app'] = 'auth'
            with self.assertRaises(q.QuiesceError):
                r.collect_inventory(Transport(x), timeout=10)

    def test_timeout_and_unknown_transport(self):
        with self.assertRaises(q.QuiesceError):
            r.collect_inventory(Transport(fixture()), timeout=float('nan'))
        t = Transport(fixture())
        readings = iter([0.0, 0.1, 11.0])
        with self.assertRaises(q.QuiesceError):
            r.collect_inventory(t, timeout=10, clock=lambda: next(readings))
        self.assertEqual(t.calls, ['deployments'])


class HealthReadTests(unittest.TestCase):
    def make_health(self, **overrides):
        from test_nats_quiesce_evidence import auth_metrics_text, NOW
        values = {**r._HEALTH_BOOLS, **{k: NOW.timestamp() - 3.125 for k in r._HEALTH_TIMES}}
        values.update(overrides)
        return auth_metrics_text() + ''.join(
            f'# TYPE {k} gauge\n{k} {v}\n' for k,v in values.items()
        )
    def test_exact_fresh_independent_health(self):
        from test_nats_quiesce_evidence import NOW
        got = r.verify_auth_health_metrics(self.make_health(),observed_at=NOW,now=NOW)
        self.assertEqual(len(got.last_success),4)
    def test_no_positive_provider_or_stale_info_refused(self):
        from test_nats_quiesce_evidence import NOW
        for changes in (
            {'vault_push_provider_ready':0},
            {'vault_push_provider_unknown':1},
            {'vault_push_consumer_running':0},
            {'vault_push_broker_connection_ready':0},
            {'vault_push_broker_consumer_info_last_success_timestamp_seconds':NOW.timestamp()-31},
            {'vault_push_provider_last_success_timestamp_seconds':0},
            {'vault_push_provider_last_success_timestamp_seconds':NOW.timestamp()+3},
        ):
            with self.subTest(changes=changes):
                with self.assertRaises(q.QuiesceError):
                    r.verify_auth_health_metrics(self.make_health(**changes),observed_at=NOW,now=NOW)
    def test_duplicate_and_missing_type_refused(self):
        from test_nats_quiesce_evidence import NOW
        raw = self.make_health()
        for bad in (raw+'vault_push_provider_ready 1\n',raw.replace('# TYPE vault_push_provider_ready gauge\n','')):
            with self.assertRaises(q.QuiesceError):
                r.verify_auth_health_metrics(bad,observed_at=NOW,now=NOW)

    def test_idle_unknown_requires_fresh_preflight_and_retained_acceptance(self):
        from datetime import timedelta
        from test_nats_quiesce_evidence import NOW
        success=NOW-timedelta(seconds=1)
        anchor=q.ProviderPreflight('auth-original',NOW,success)
        later=NOW+timedelta(seconds=40)
        values={k:later.timestamp()-1 for k in r._HEALTH_TIMES}
        values.update(vault_push_provider_ready=0,vault_push_provider_fresh=0,
                      vault_push_provider_unknown=1,
                      vault_push_provider_last_success_timestamp_seconds=success.timestamp())
        raw=self.make_health(**values)
        with self.assertRaises(q.QuiesceError):
            r.verify_auth_health_metrics(raw,observed_at=later,now=later)
        got=r.verify_auth_health_metrics(raw,observed_at=later,now=later,
                                        provider_preflight=anchor,deployment_uid='auth-original')
        self.assertIsNone(got.provider_ready)
        self.assertEqual(got.provider_last_success,success)
        for overrides in (
            {'vault_push_provider_last_success_timestamp_seconds':0},
            {'vault_push_provider_last_success_timestamp_seconds':success.timestamp()-1},
            {'vault_push_provider_last_success_timestamp_seconds':later.timestamp()-1},
            {'vault_push_provider_last_success_timestamp_seconds':later.timestamp()+3},
            {'vault_push_provider_fresh':1,'vault_push_provider_unknown':0},
            {'vault_push_broker_connection_ready':0},
        ):
            with self.subTest(overrides=overrides),self.assertRaises(q.QuiesceError):
                r.verify_auth_health_metrics(self.make_health(**{**values,**overrides}),
                    observed_at=later,now=later,provider_preflight=anchor,deployment_uid='auth-original')
        with self.assertRaises(q.QuiesceError):
            r.verify_auth_health_metrics(raw,observed_at=later,now=later,
                    provider_preflight=anchor,deployment_uid='replaced-auth')
        expired=NOW+timedelta(seconds=301)
        updated={**values,**{k:expired.timestamp()-1 for k in r._HEALTH_TIMES if '_provider_' not in k}}
        with self.assertRaises(q.QuiesceError):
            r.verify_auth_health_metrics(self.make_health(**updated),observed_at=expired,now=expired,
                    provider_preflight=anchor,deployment_uid='auth-original')
        # A newer genuine acceptance may appear while draining; never permit a
        # retained timestamp to regress before the initial trusted acceptance.
        newer={**values,'vault_push_provider_ready':1,'vault_push_provider_fresh':1,
               'vault_push_provider_unknown':0,'vault_push_provider_last_success_timestamp_seconds':later.timestamp()-1}
        self.assertTrue(r.verify_auth_health_metrics(self.make_health(**newer),observed_at=later,now=later,
                    provider_preflight=anchor,deployment_uid='auth-original').provider_ready)
