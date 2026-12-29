from dataclasses import replace
from datetime import timedelta
import copy,json,unittest
from unittest.mock import patch
from scripts.vps import nats_quiesce_idle_collect as c
from tests.ops.test_nats_quiesce_idle_evidence import IdleTests
from tests.ops.test_nats_backup_watermark import TestHAWatermark
from tests.ops.test_nats_quiesce_backend import Transport,Clock
from tests.ops.test_nats_quiesce_evidence import chat_metrics_text,chat_values
from tests.ops.test_nats_cutover_edge_fence import uid
q=c.q

class CollectTests(unittest.TestCase):
    def setUp(self):
        at,self.rounds=TestHAWatermark().fixture();self.clock=Clock();self.clock.current=at-timedelta(seconds=6)
        self.t=Transport(self.clock);self.t.cluster_uid=uid(999);self.calls=[];self.index=0
        for idx,name in enumerate(q.FIXED_DEPLOYMENTS):
            st=self.t.states[name];pods=tuple(replace(p,uid=uid(1000+idx*10+n)) for n,p in enumerate(st.pods));ident=uid(2000+idx)
            self.t.states[name]=replace(st,uid=ident,pods=pods)
            self.t.containers[name]=[replace(x,pod_uid=p.uid,deployment_uid=ident) for x,p in zip(self.t.containers[name],pods)]
        self.raw=self.t.snap();self.metrics_mutate=None;self.authenticated=True;self.after=None
        def inventory(t,**kw):
            self.calls.append('inventory');return self.after if self.after is not None and len(self.calls)>1 else self.raw
        def metrics(ident,*,timeout):
            assert timeout>0;self.calls.append(ident.deployment_name)
            if self.metrics_mutate:self.metrics_mutate()
            if ident.deployment_name=='auth':return IdleTests().auth(self.clock.now())
            return chat_metrics_text(values=chat_values(vault_event_queue_pending=0))
        def observe(t,topology,**kw):
            self.calls.append('broker');values=copy.deepcopy(self.rounds[self.index]);self.index+=1
            for v in values.values():v['now']=self.clock.now().isoformat().replace('+00:00','Z')
            return q.NatsObservation(self.authenticated,topology,self.clock.now(),{k:json.dumps(v) for k,v in values.items()})
        self.t.read_metrics=metrics
        for obj,name,side in ((c.read,'collect_inventory',inventory),(c.broker,'observe',observe)):
            p=patch.object(obj,name,side_effect=side);p.start();self.addCleanup(p.stop)
    def collect(self,**kw):
        return c.collect(self.t,**{'cluster_uid':self.t.cluster_uid,'timeout':30,'monotonic':self.clock.monotonic,'now':self.clock.now,'sleep':self.clock.sleep,**kw})
    def test_exact_three_bracketed_direct_rounds_no_mutation(self):
        got=self.collect();self.assertEqual(self.calls,['inventory','auth','chat','broker','inventory']*3)
        self.assertEqual(got.accepted_count,7);self.assertEqual(got.phase.watermark.last,8)
        self.assertFalse(got.provider_ready_verified);self.assertFalse(got.backup_authorized);self.assertFalse(got.activation)
        self.assertEqual(self.t.patches,[]);self.assertEqual(self.t.watches,[])
    def test_wrong_cluster_or_timeout_no_reads(self):
        for kw in ({'cluster_uid':uid(888)},{'timeout':False},{'timeout':float('nan')}):
            with self.assertRaises(q.QuiesceError):self.collect(**kw)
        self.assertEqual(self.calls,[])
    def test_stop_if_app_replaced_during_read(self):
        snap=self.raw.snapshot;ids=list(snap.containers);ids[-1]=replace(ids[-1],container_id='containerd://'+'f'*64)
        self.after=replace(self.raw,snapshot=replace(snap,containers=tuple(ids)))
        with self.assertRaises(q.QuiesceError):self.collect()
        self.assertEqual(self.calls,['inventory','auth','chat','broker','inventory']);self.assertEqual(self.t.patches,[])
    def test_false_authentication_or_consumed_deadline_refused(self):
        self.authenticated=False
        with self.assertRaises(q.QuiesceError):self.collect()
        self.metrics_mutate=lambda:self.clock.sleep(100)
        with self.assertRaises(q.QuiesceError):self.collect(timeout=1)
    def test_cluster_pin_changes_during_read_refused(self):
        self.metrics_mutate=lambda:setattr(self.t,'cluster_uid',uid(888))
        with self.assertRaises(q.QuiesceError):self.collect()
        self.assertEqual(self.t.patches,[])

    def test_initial_zero_deployment_refused_without_metrics(self):
        s=self.raw.snapshot;st=list(s.deployments);st[0]=replace(st[0],replicas=0,pods=())
        self.raw=replace(self.raw,snapshot=replace(s,deployments=tuple(st)))
        with self.assertRaises(q.QuiesceError):self.collect()
        self.assertEqual(self.calls,['inventory'])
if __name__=='__main__':unittest.main()
