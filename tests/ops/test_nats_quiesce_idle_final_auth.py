from dataclasses import replace
from datetime import timedelta
import json,unittest
from unittest.mock import patch
from scripts.vps import nats_quiesce_idle_final_auth as f
from tests.ops.test_nats_quiesce_idle_producers import Tests as ProducerTests
from tests.ops.test_nats_quiesce_idle_evidence import IdleTests
from tests.ops.test_nats_quiesce_backend import Watch,ExitWatch
from tests.ops.test_nats_quiesce_broker import fixture as broker_fixture,wrapped
q=f.q

class Tests(unittest.TestCase):
    def setUp(self):
        fixture=ProducerTests();fixture.setUp();self.addCleanup(fixture.doCleanups)
        self.fixture=fixture;self.t=fixture.t;self.b=fixture.b;self.clock=fixture.clock
        self.h=fixture.quiesce();self.version=2;self.sent_delta=0
        _,self.brokers=broker_fixture('ha');mapping={'services':'services','statefulsets':'statefulsets','pods':'pods','persistentvolumeclaims':'claims','endpointslices':'slices'}
        self.t.read_list=lambda kind,namespace,timeout:wrapped(self.brokers)[mapping[kind]]
        def watch(ident,*,timeout):
            w=Watch(self.t,ident);self.t.watches.append(w)
            def finish(*,timeout):
                stamp=self.t.stopped['auth']+timedelta(milliseconds=500)
                base=f.idle.auth_idle_metrics(IdleTests().auth(stamp,count=fixture.accepted),observed_at=stamp,now=stamp).metrics
                obj={'time':stamp.isoformat(),'level':'INFO','msg':'auth push workers drained','receipt_version':self.version,
                     **{k:True for k in f.receipt._TRUE},**{k:0 for k in f.receipt._ZERO},
                     **{k:getattr(base,v) for k,v in f.receipt._COUNTERS.items()}}
                if self.version==2:obj.update(sent_total=fixture.accepted+self.sent_delta,provider_last_success_unix_nanos=0)
                return [json.dumps(obj)]
            w.finish=finish;return w
        def exit_watch(ident,*,timeout):
            w=ExitWatch(self.t,ident);self.t.watches.append(w);return w
        self.t.watch_final_auth_receipt=watch;self.t.watch_final_auth_exit=exit_watch
        self.t.scale_final_auth_patch=lambda namespace,ops,timeout:self.t.scale_patch(namespace,'auth',ops,timeout=timeout)
    def stop(self):return f.stop_final_auth(self.h,timeout=120)
    def test_exact_v2_idle_auth_and_auth_first_resume(self):
        handle=self.stop();self.assertEqual(handle.evidence.runtime_exit.exit_code,0)
        self.assertEqual(handle.evidence.after.watermark,handle.evidence.before.phase.watermark)
        self.assertFalse(handle.evidence.backup_authorized);self.assertFalse(handle.evidence.provider_ready_verified)
        self.assertEqual(self.t.patches,[(n,0) for n in (*q.STOP_ORDER,'auth')])
        with self.assertRaises(q.QuiesceError):self.h.resume()
        self.assertEqual(handle.resume().resumed,('auth',*reversed(q.STOP_ORDER)))
        self.assertEqual(self.t.patches,[(n,0) for n in (*q.STOP_ORDER,'auth')]+[(n,3 if n=='gateway' else 1) for n in ('auth',*reversed(q.STOP_ORDER))])
        self.assertTrue(all(w.closed for w in self.t.watches))
        with self.assertRaises(q.QuiesceError):handle.resume()
    def test_v1_receipt_never_proves_idle_and_auth_first_rollback(self):
        self.version=1
        with self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertEqual(caught.exception.resumed,('auth',*reversed(q.STOP_ORDER)))
        self.assertEqual(self.t.patches[4:6],[('auth',0),('auth',1)])
    def test_changed_sent_total_even_if_broker_unchanged_refused(self):
        self.sent_delta=1
        with self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertEqual(caught.exception.resumed,('auth',*reversed(q.STOP_ORDER)))
        self.assertTrue(all(w.closed for w in self.t.watches))
    def test_pull_waiter_after_actual_auth_stop_refused_and_recovered(self):
        observe=self.b.observe_nats
        def waiting(topology,*,timeout):
            value=observe(topology,timeout=timeout)
            if self.t.states['auth'].replicas==0:
                rows={}
                for name,text in value.payloads.items():
                    raw=json.loads(text);raw['account_details'][0]['stream_detail'][0]['consumer_detail'][0]['num_waiting']=1;rows[name]=json.dumps(raw)
                value=replace(value,payloads=rows)
            return value
        with patch.object(self.b,'observe_nats',side_effect=waiting),self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertEqual(caught.exception.resumed,('auth',*reversed(q.STOP_ORDER)))
    def test_broker_failure_after_auth_stopped_restores_first(self):
        observe=self.b.observe_nats
        def fail(topology,*,timeout):
            if self.t.states['auth'].replicas==0:raise q.QuiesceError('fixture',code='invalid_nats_observation')
            return observe(topology,timeout=timeout)
        with patch.object(self.b,'observe_nats',side_effect=fail):
            with self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertEqual(caught.exception.resumed,('auth',*reversed(q.STOP_ORDER)))
    def test_auth_controller_replacement_never_resumes_producers(self):
        self.t.states['auth']=replace(self.t.states['auth'],uid='changed')
        with self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertIsNotNone(caught.exception.intervention)
        self.assertEqual(self.t.patches,[(n,0) for n in q.STOP_ORDER])
    def test_provider_acceptance_between_producer_stop_and_auth_fence_refused(self):
        self.fixture.accepted+=1
        with self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertNotIn(('auth',0),self.t.patches)
        self.assertEqual(caught.exception.resumed,('auth',*reversed(q.STOP_ORDER)))
if __name__=='__main__':unittest.main()
