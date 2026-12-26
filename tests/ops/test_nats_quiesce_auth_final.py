import datetime,json,unittest
from dataclasses import replace
from unittest.mock import patch
from scripts.vps import nats_quiesce as q,nats_quiesce_auth_final as final,nats_quiesce_auth_receipt as receipt
from tests.ops.test_nats_quiesce_backend import Clock,Transport,Backend,Watch,ExitWatch


class AuthWatch(Watch):
    def finish(self,*,timeout):
        stamp=self.owner.stopped['auth']+datetime.timedelta(milliseconds=500)
        return [json.dumps({'time':stamp.isoformat(),'level':'INFO','msg':'auth push workers drained','receipt_version':1,
            **{k:True for k in receipt._TRUE},**{k:0 for k in receipt._ZERO},**{k:0 for k in receipt._COUNTERS}})]


class FinalTransport(Transport):
    def watch_final_auth_receipt(self,ident,*,timeout):
        assert ident.deployment_name=='auth';w=AuthWatch(self,ident);self.watches.append(w);return w
    def watch_final_auth_exit(self,ident,*,timeout):
        assert ident.deployment_name=='auth';w=ExitWatch(self,ident);self.watches.append(w);return w
    def scale_final_auth_patch(self,namespace,ops,*,timeout):
        assert namespace==q.NAMESPACE
        self.scale_patch(namespace,'auth',ops,timeout=timeout)


class Tests(unittest.TestCase):
    def setUp(self):
        self.clock=Clock();self.t=FinalTransport(self.clock)
        self.b=Backend(self.t,monotonic=self.clock.monotonic,now=self.clock.now,sleep=self.clock.sleep)
        for name,value in [('read.collect_inventory',self.t.snap),('broker.observe',self.t.observe)]:
            p=patch('scripts.vps.nats_quiesce_backend.'+name,side_effect=value);p.start();self.addCleanup(p.stop)
        self.h=q.quiesce(self.b,topology='standalone',timeout=90,clock=self.clock)
    def stop(self):return final.stop_final_auth(self.b,self.h,timeout=90,clock=self.clock)
    def test_exact_five_stops_and_auth_first_resume(self):
        h=self.stop();self.assertEqual(h.evidence.runtime_exit.exit_code,0)
        self.assertEqual(self.t.patches,[(x,0) for x in (*q.STOP_ORDER,'auth')])
        with self.assertRaises(q.QuiesceError):self.h.resume(self.b,timeout=90,clock=self.clock)
        r=h.resume(self.b,clock=self.clock);self.assertEqual(r.resumed,('auth',*reversed(q.STOP_ORDER)))
        self.assertTrue(all(w.closed for w in self.t.watches))
        self.assertEqual(self.t.patches,[(x,0) for x in (*q.STOP_ORDER,'auth')]+[(x,1 if x!='gateway' else 3) for x in ('auth',*reversed(q.STOP_ORDER))])
        with self.assertRaises(q.QuiesceError):h.resume(self.b,clock=self.clock)
    def test_unclean_auth_rolls_back_first(self):
        self.t.unclean='auth'
        with self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertEqual(caught.exception.code,'forced_exit')
        self.assertEqual(caught.exception.resumed,('auth',*reversed(q.STOP_ORDER)))
        self.assertTrue(all(w.closed for w in self.t.watches))
    def test_unknown_provider_refuses_auth_patch_then_recovers_producers(self):
        self.t.provider=False
        with self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertEqual(caught.exception.code,'fcm_unavailable')
        self.assertNotIn(('auth',0),self.t.patches)
        self.assertEqual(self.t.states['gateway'].replicas,3)
    def test_replaced_auth_fails_closed(self):
        self.t.states['auth']=replace(self.t.states['auth'],uid='changed')
        with self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertIsNotNone(caught.exception.intervention)
        self.assertEqual(self.t.patches,[(x,0) for x in q.STOP_ORDER])
    def test_post_stop_broker_failure_rolls_back(self):
        original=self.b.observe_nats
        def fail_after(topology,*,timeout):
            if self.t.states['auth'].replicas==0:
                raise q.QuiesceError('synthetic broker refusal',code='invalid_nats_observation')
            return original(topology,timeout=timeout)
        with patch.object(self.b,'observe_nats',side_effect=fail_after):
            with self.assertRaises(q.QuiesceError) as caught:self.stop()
        self.assertEqual(caught.exception.code,'invalid_nats_observation')
        self.assertEqual(caught.exception.resumed,('auth',*reversed(q.STOP_ORDER)))
