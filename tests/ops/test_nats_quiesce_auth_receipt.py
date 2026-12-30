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
    def verify(self,obj=None,base=None,stamp=None,idle=None):
        return a.verify_auth_receipt(json.dumps(self.obj if obj is None else obj), self.base if base is None else base,
            baseline_observed_at=STOP_AT-timedelta(seconds=1) if stamp is None else stamp,stop_requested_at=STOP_AT,now=NOW,idle_baseline=idle)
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

    def test_v2_receipt_idle_binding_rejects_new_send_or_acceptance(self):
        from scripts.vps import nats_quiesce_idle_evidence as idle
        stamp=STOP_AT-timedelta(seconds=1)
        last_ns=int((stamp-timedelta(seconds=60)).timestamp())*1_000_000_000+123_456_789
        last=float(last_ns)/1_000_000_000
        anchor=idle.AuthIdleRead(stamp,self.base,4,'unknown',last)
        v2=dict(self.obj,receipt_version=2,sent_total=4,provider_last_success_unix_nanos=last_ns)
        self.assertEqual(self.verify(v2,idle=anchor),STOP_AT)
        self.assertEqual(self.verify(v2),STOP_AT) # strict migration remains compatible
        for obj in (self.obj,dict(v2,sent_total=5),dict(v2,provider_last_success_unix_nanos=0),
                    dict(v2,provider_last_success_unix_nanos=last_ns+1_000_000),dict(v2,sent_total=True),
                    dict(v2,provider_last_success_unix_nanos=float(last_ns)),
                    dict(v2,provider_last_success_unix_nanos=2**64-1),dict(v2,receipt_version=1)):
            with self.assertRaises(q.QuiesceError):self.verify(obj,idle=anchor)
        for changed in (replace(anchor,observed_at=stamp-timedelta(seconds=1)),replace(anchor,metrics=replace(self.base,auth_push_failures=0)),
                        replace(anchor,provider_state='failed'),replace(anchor,accepted_count=True)):
            with self.assertRaises(q.QuiesceError):self.verify(v2,idle=changed)
        zero=replace(anchor,accepted_count=0,provider_last_success=0)
        self.assertEqual(self.verify(dict(v2,sent_total=0,provider_last_success_unix_nanos=0),idle=zero),STOP_AT)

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
