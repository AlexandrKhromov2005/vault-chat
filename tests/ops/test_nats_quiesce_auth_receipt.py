import json
from dataclasses import replace
from datetime import timedelta
import unittest
from scripts.vps import nats_quiesce as q,nats_quiesce_auth_receipt as a,nats_quiesce_evidence as e
from tests.ops.test_nats_quiesce_evidence import auth_metrics_text
from tests.ops.test_nats_quiesce_stop import STOP_AT,NOW


class Tests(unittest.TestCase):
    def setUp(self):
        self.base=e.parse_auth_metrics(auth_metrics_text())
        self.base=replace(self.base,auth_push_pending=0,auth_push_signals_in_work=0,
                          auth_push_stream_pending=0,auth_push_stream_ack_pending=0)
        self.obj={'time':STOP_AT.isoformat(),'level':'INFO','msg':'auth push workers drained','receipt_version':1,
                  **{k:True for k in a._TRUE},**{k:0 for k in a._ZERO},
                  **{k:getattr(self.base,v) for k,v in a._COUNTERS.items()}}
    def verify(self,obj=None,base=None,stamp=None):
        return a.verify_auth_receipt(json.dumps(self.obj if obj is None else obj), self.base if base is None else base,
            baseline_observed_at=STOP_AT-timedelta(seconds=1) if stamp is None else stamp,stop_requested_at=STOP_AT,now=NOW)
    def test_exact_frozen_receipt(self):
        self.assertEqual(self.verify(),STOP_AT)
    def test_all_fields_reject_changes(self):
        for k in a._TRUE+a._ZERO+tuple(a._COUNTERS):
            obj=dict(self.obj); obj[k]=not obj[k] if k in a._TRUE else obj[k]+1
            with self.subTest(field=k),self.assertRaises(q.QuiesceError):self.verify(obj)
        for k in a._KEYS:
            obj=dict(self.obj);obj.pop(k)
            with self.subTest(missing=k),self.assertRaises(q.QuiesceError):self.verify(obj)
    def test_stale_future_or_pending_refused(self):
        for stamp in (STOP_AT-timedelta(seconds=31),STOP_AT+timedelta(seconds=1)):
            with self.assertRaises(q.QuiesceError):self.verify(stamp=stamp)
        with self.assertRaises(q.QuiesceError):self.verify(base=replace(self.base,auth_push_pending=1))
        with self.assertRaises(q.QuiesceError):self.verify(dict(self.obj,time=(STOP_AT-timedelta(seconds=1)).isoformat()))

    def test_exact_bound_clean_auth_runtime(self):
        from scripts.vps import nats_quiesce_stop as stop,nats_quiesce_app_receipts as app
        from tests.ops.test_nats_quiesce_stop import make_identity,make_target,make_version,make_cri_document
        t=make_target('auth');pod=t.original_pods[0]
        i=make_identity(deployment_name='auth',deployment_uid=t.uid,pod_name=pod.name,pod_uid=pod.uid,container_name='auth')
        item=app.AppStopInput(i,json.dumps(self.obj),json.dumps(make_cri_document(i)))
        def verify(x=item,target=t):
            return a.verify_bound_final_auth_shutdown(target,x,self.base,baseline_observed_at=STOP_AT-timedelta(seconds=1),stop_requested_at=STOP_AT,now=NOW)
        self.assertEqual(verify().exit_code,0)
        self.assertEqual(stop.build_final_auth_scale_patch(t,make_version(t),action='stop')[-1]['value'],0)
        self.assertEqual(stop.build_final_auth_scale_patch(t,make_version(t,replicas=0),action='resume')[-1]['value'],1)
        with self.assertRaises(q.QuiesceError):stop.build_scale_patch(t,make_version(t),action='stop')
        with self.assertRaises(q.QuiesceError):stop.verify_cri_exit(i,item.raw_cri,stop_requested_at=STOP_AT,now=NOW)
        with self.assertRaises(q.QuiesceError):stop.build_final_auth_scale_patch(make_target('media'),make_version(make_target('media')),action='stop')
        for bad in (replace(item,identity=replace(i,pod_uid='other')),replace(item,raw_cri=json.dumps(make_cri_document(i,exitCode=255,reason='Unknown'))),replace(item,raw_log=json.dumps(dict(self.obj,time=(STOP_AT+timedelta(seconds=10)).isoformat())))):
            with self.assertRaises(q.QuiesceError):verify(bad)
