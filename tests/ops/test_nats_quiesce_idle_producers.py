from dataclasses import replace
from datetime import timedelta
import copy,json,unittest
from unittest.mock import patch
from scripts.vps import nats_quiesce_idle_producers as p
from tests.ops.test_nats_quiesce_idle_evidence import IdleTests
from tests.ops.test_nats_backup_watermark import TestHAWatermark
from tests.ops.test_nats_quiesce_backend import Transport,Clock
from tests.ops.test_nats_quiesce_stop import STOP_AT
from tests.ops.test_nats_quiesce_evidence import chat_values,chat_metrics_text
from tests.ops.test_nats_cutover_edge_fence import uid
q=p.q

class Tests(unittest.TestCase):
    def setUp(self):
        now,rounds=TestHAWatermark().fixture();self.clock=Clock();self.clock.current=max(now,STOP_AT)+timedelta(seconds=5)
        self.t=Transport(self.clock);self.t.cluster_uid=uid(999);self.calls=[];self.accepted=7
        for idx,name in enumerate(q.FIXED_DEPLOYMENTS):
            st=self.t.states[name];pods=tuple(replace(x,uid=uid(1000+idx*10+n)) for n,x in enumerate(st.pods));ident=uid(2000+idx)
            self.t.states[name]=replace(st,uid=ident,pods=pods)
            self.t.containers[name]=[replace(x,pod_uid=po.uid,deployment_uid=ident) for x,po in zip(self.t.containers[name],pods)]
        self.b=p.b.Backend(self.t,monotonic=self.clock.monotonic,now=self.clock.now,sleep=self.clock.sleep)
        def metrics(ident,*,timeout):
            self.calls.append(ident.deployment_name)
            if ident.deployment_name=='auth':return IdleTests().auth(self.clock.now(),count=self.accepted)
            return chat_metrics_text(values={k:0 for k in chat_values()})
        def observe(t,topology,**kw):
            values=copy.deepcopy(rounds[0]);self.clock.sleep(.1)
            for v in values.values():v['now']=self.clock.now().isoformat().replace('+00:00','Z')
            return q.NatsObservation(True,topology,self.clock.now(),{k:json.dumps(v) for k,v in values.items()})
        self.t.read_metrics=metrics
        for obj,name,side in ((p.collect.read,'collect_inventory',self.t.snap),(p.collect.broker,'observe',observe)):
            patcher=patch.object(obj,name,side_effect=side);patcher.start();self.addCleanup(patcher.stop)
    def quiesce(self):return p.quiesce(self.b,cluster_uid=self.t.cluster_uid,timeout=150)
    def test_idle_only_handle_no_provider_readiness_no_backup_permission(self):
        h=self.quiesce();self.assertNotIsInstance(h,q.QuiescedHandle)
        self.assertFalse(h.evidence.backup_authorized);self.assertFalse(h.evidence.provider_ready_verified)
        self.assertEqual(self.t.patches,[(n,0) for n in q.STOP_ORDER]);self.assertEqual(len(h.evidence.shutdown_receipts),4)
        self.assertEqual(h.evidence.final.auth.accepted_count,7);self.assertEqual(self.t.states['auth'].replicas,1)
        self.assertEqual(h.resume().resumed,tuple(reversed(q.STOP_ORDER)))
        with self.assertRaises(q.QuiesceError):h.resume()
    def test_growing_provider_count_after_first_stop_recovers(self):
        scale=self.t.scale_patch
        def changed(namespace,name,ops,*,timeout):
            scale(namespace,name,ops,timeout=timeout)
            if ops[-1]['value']==0:self.accepted+=1
        self.t.scale_patch=changed
        with self.assertRaises(q.QuiesceError) as caught:self.quiesce()
        self.assertEqual(self.t.patches,[('gateway',0),('gateway',3)])
        self.assertIsNone(caught.exception.intervention)
    def test_lost_patch_response_exact_uid_recovered(self):
        scale=self.t.scale_patch
        def lost(namespace,name,ops,*,timeout):
            scale(namespace,name,ops,timeout=timeout)
            if name=='media' and ops[-1]['value']==0:raise OSError('fixture')
        self.t.scale_patch=lost
        with self.assertRaises(q.QuiesceError) as caught:self.quiesce()
        self.assertEqual(self.t.patches,[('gateway',0),('media',0),('media',1),('gateway',3)])
        self.assertIsNone(caught.exception.intervention)
    def test_replaced_auth_or_cluster_during_stop_fails_closed(self):
        scale=self.t.scale_patch
        def replaced(namespace,name,ops,*,timeout):
            scale(namespace,name,ops,timeout=timeout)
            if ops[-1]['value']==0:self.t.cluster_uid=uid(888)
        self.t.scale_patch=replaced
        with self.assertRaises(q.QuiesceError) as caught:self.quiesce()
        self.assertEqual(self.t.patches,[('gateway',0)])
        self.assertIsNotNone(caught.exception.intervention)
    def test_auth_runtime_replacement_is_not_recovered_by_resuming_producers(self):
        scale=self.t.scale_patch
        def changed(namespace,name,ops,*,timeout):
            scale(namespace,name,ops,timeout=timeout)
            if ops[-1]['value']==0:
                self.t.containers['auth']=[replace(self.t.containers['auth'][0],container_id='containerd://'+'f'*64)]
        self.t.scale_patch=changed
        with self.assertRaises(q.QuiesceError) as caught:self.quiesce()
        self.assertEqual(self.t.patches,[('gateway',0)])
        self.assertIsNotNone(caught.exception.intervention)

    def test_preflight_invalid_no_patch(self):
        self.t.read_metrics=lambda *args,**kw:b'invalid'
        with self.assertRaises(q.QuiesceError):self.quiesce()
        self.assertEqual(self.t.patches,[])
if __name__=='__main__':unittest.main()
