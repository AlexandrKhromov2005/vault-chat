import json
from dataclasses import replace
import unittest
from scripts.vps import nats_quiesce as q,nats_quiesce_app_receipts as a
from tests.ops.test_nats_quiesce_stop import make_target,make_identity,make_cri_document,STOP_AT,NOW

TIME='2026-12-26T00:00:07Z'

def receipt(name):
    if name=='calls':
        nested={k:True for k in a._CALLS_TRUE};nested.update({k:False for k in a._CALLS_FALSE});nested.update({k:0 for k in a._CALLS_ZERO});nested.update({k:2 for k in a._CALLS_COUNTS});nested.update(receipt_version=1,kind='calls_termination',status='drained',events_generation=1)
        return {'time':TIME,'level':'notice','application':'vault_calls','pid':'<0.7.0>','msg':json.dumps(nested)}
    if name=='media':return {'time':TIME,'level':'INFO','msg':'media producers drained','receipt_version':1,'grpc_graceful':True,'workers_stopped':True}
    return {'time':TIME,'level':'INFO','msg':'gateway transports drained','receipt_version':1,'http_graceful':True,'websocket_graceful':True,'hub_graceful':True}

def fixture(name):
    t=make_target(name); out=[]
    for index,p in enumerate(t.original_pods):
        ident=make_identity(deployment_name=name,deployment_uid=t.uid,pod_name=p.name,pod_uid=p.uid,container_name=name,container_id='containerd://'+str(index+1)*64)
        out.append(a.AppStopInput(ident,json.dumps(receipt(name)),json.dumps(make_cri_document(ident))))
    return t,out

class Tests(unittest.TestCase):
    def verify(self,t,inputs):return a.verify_nonchat_shutdown(t,inputs,stop_requested_at=STOP_AT,now=NOW)
    def test_exact_all_three_workload_receipts(self):
        for name in ('media','calls','gateway'):
            t,inputs=fixture(name);r=self.verify(t,inputs);self.assertEqual(r.stopped_pods,t.original_pods);self.assertTrue(r.verified);self.assertTrue(r.graceful)
    def test_unclean_exit_and_time_refused(self):
        t,inputs=fixture('media');item=inputs[0];bad=receipt('media');bad['time']='2026-12-26T00:00:11Z'
        for candidate in [replace(item,raw_log=json.dumps(bad)),replace(item,raw_cri=json.dumps(make_cri_document(item.identity,exitCode=255,reason='Unknown'))),replace(item,raw_log=json.dumps(dict(receipt('media'),workers_stopped=False))),replace(item,identity=replace(item.identity,pod_uid='unknown'))]:
            with self.assertRaises(q.QuiesceError):self.verify(t,[candidate])
    def test_calls_requires_strict_seal_and_counters(self):
        t,inputs=fixture('calls');item=inputs[0]
        with self.assertRaises(q.QuiesceError):self.verify(t,[replace(item,raw_log=json.dumps(dict(receipt('calls'),level='info')))])
        for key,value in [('producer_quiescence_verified',False),('producer_seal_verified',False),('events_generation',2),('events_restarts',1),('events_dropped_total',1),('events_outstanding',True),('events_frozen',False),('events_published_during_drain',3)]:
            obj=receipt('calls');nested=json.loads(obj['msg']);nested[key]=value;obj['msg']=json.dumps(nested)
            with self.subTest(key=key),self.assertRaises(q.QuiesceError):self.verify(t,[replace(item,raw_log=json.dumps(obj))])
    def test_gateway_must_cover_all_exact_pods_without_duplicate_container(self):
        t,inputs=fixture('gateway')
        with self.assertRaises(q.QuiesceError):self.verify(t,inputs[:-1])
        with self.assertRaises(q.QuiesceError):self.verify(t,[inputs[0]]*len(inputs))
        duplicate=replace(inputs[1].identity,container_id=inputs[0].identity.container_id);inputs[1]=replace(inputs[1],identity=duplicate,raw_cri=json.dumps(make_cri_document(duplicate)))
        with self.assertRaises(q.QuiesceError):self.verify(t,inputs)

if __name__=='__main__':unittest.main()
