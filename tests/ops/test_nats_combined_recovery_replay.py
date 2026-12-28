import json,unittest,uuid
from dataclasses import replace
from datetime import timedelta
from scripts.vps import nats_combined_recovery_replay as m,nats_quiesce as q,nats_cutover_provider_proof as p
from tests.ops.test_nats_cutover_internal_receipt import InternalReceiptTests
from tests.ops.test_nats_cutover_provider_proof import ProviderProof


class RecoveryReplayTests(unittest.TestCase):
    def fixture(self):
        _,args=InternalReceiptTests().fixture();journal=args['journal']
        _,_,before,after=ProviderProof().make()
        states=[]
        for i,x in enumerate(before.apps):
            states.append(replace(x,uid=str(uuid.UUID(int=900+i)),pods=tuple(replace(y,uid=str(uuid.UUID(int=3000+i*10+n))) for n,y in enumerate(x.pods))))
        apps=tuple(states);auth_state=next(x for x in states if x.name=='auth')
        auth=replace(before.auth,deployment_uid=auth_state.uid,pod_uid=auth_state.pods[0].uid)
        at=before.observed_at;old_at=at+timedelta(seconds=1);mid=at+timedelta(seconds=5);new_at=mid+timedelta(seconds=1);end=mid+timedelta(seconds=5)
        def cursor(n):return replace(before.cursor,last=n,delivered_consumer=n,ack_consumer=n)
        def metrics(n):return replace(before.metrics,auth_push_signal_deliveries=before.metrics.auth_push_signal_deliveries+n,auth_push_signals_acked=before.metrics.auth_push_signals_acked+n)
        captures=[replace(before,observed_at=at,apps=apps,auth=auth,cursor=cursor(0),sent=0,metrics=metrics(0),mark_count=0),
            replace(before,observed_at=mid,apps=apps,auth=auth,cursor=cursor(1),sent=0,metrics=metrics(1),mark_count=0),
            replace(after,observed_at=end,apps=apps,auth=auth,cursor=cursor(2),sent=1,metrics=metrics(2),mark_count=1,provider_success=new_at.timestamp())]
        obs=[m.Observation('synthetic-fixture',str(uuid.UUID(int=8000)),str(uuid.UUID(int=8001)),'a'*64,'b'*64,end+timedelta(hours=1),1,c.mark_count,c.sent,c) for c in captures]
        return dict(journal=journal,checkpoint_sha256='e'*64,scope='synthetic-fixture',baseline=obs[0],replayed=obs[1],positive=obs[2],old_puback='a'*64,new_puback='b'*64,old_publish_at=old_at,new_publish_at=new_at)

    def test_exact_paired_replay_only(self):
        x=self.fixture();raw=m.accept(**x);v=json.loads(raw)
        self.assertEqual(raw,m.accept(**x));self.assertEqual(v['old_provider_calls'],0);self.assertEqual(v['new_provider_calls'],1)
        self.assertTrue(v['old_mark_unchanged']);self.assertFalse(v['activation']);self.assertFalse(v['restore_verified']);self.assertFalse(v['device_delivery'])

    def test_reject_cross_scope_source_cluster_and_signal_or_recipient(self):
        x=self.fixture();b=x['baseline'];r=x['replayed']
        for change in (dict(scope='approved-real-provider'),dict(old_puback='b'*64),dict(new_puback='a'*64),
                       dict(replayed=replace(r,recipient_uid=str(uuid.UUID(int=8002)))),dict(replayed=replace(r,old_mark_expiry=r.old_mark_expiry+timedelta(seconds=1))),
                       dict(positive=replace(x['positive'],eligible_recipients=0)),dict(replayed=replace(r,cluster_uid=x['journal'].identity.cluster_uid)),
                       dict(baseline=replace(b,old_mark_expiry=b.capture.observed_at))):
            with self.assertRaises(q.QuiesceError):m.accept(**dict(x,**change))

    def test_reject_new_duplicate_old_delivery_or_runtime_drift(self):
        x=self.fixture();r=x['replayed'];a=x['positive'];c=a.capture
        for bad in (replace(a,accepted_provider_calls=0),replace(a,new_mark_count=0),
                    replace(a,capture=replace(c,provider_ready=None)),replace(a,capture=replace(c,cursor=replace(c.cursor,last=3))),
                    replace(a,capture=replace(c,provider_success=x['new_publish_at'].timestamp()-1)),
                    replace(a,capture=replace(c,auth=replace(c.auth,restart_count=1))),
                    replace(a,capture=replace(c,metrics=replace(c.metrics,auth_push_signals_retried=1)))):
            with self.assertRaises(q.QuiesceError):m.accept(**dict(x,positive=bad))
        with self.assertRaises(q.QuiesceError):m.accept(**dict(x,replayed=replace(r,accepted_provider_calls=1,capture=replace(r.capture,sent=1))))
        with self.assertRaises(q.QuiesceError):m.accept(**dict(x,new_publish_at=x['old_publish_at']))

    def test_reject_source_or_duplicate_app_identity(self):
        x=self.fixture();b=x['baseline'];c=b.capture;app=c.apps[0]
        for bad in (replace(app,uid=x['journal'].identity.deployments[0].uid),replace(app,uid=c.apps[1].uid)):
            with self.assertRaises(q.QuiesceError):m.accept(**dict(x,baseline=replace(b,capture=replace(c,apps=(bad,*c.apps[1:])))))
