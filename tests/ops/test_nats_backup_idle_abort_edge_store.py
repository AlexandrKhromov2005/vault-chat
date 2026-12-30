from dataclasses import asdict,replace
from datetime import datetime,timezone,timedelta
import unittest
from unittest.mock import patch
from scripts.vps import nats_backup_idle_abort_store as a
from tests.ops.test_nats_backup_idle_abort_store import Tests as RecoveryTests
from tests.ops import test_nats_backup_idle_abort_store as fixtures

class Tests(unittest.TestCase):
    def setUp(self):
        f=RecoveryTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.store=f.store;self.intent=f.intent;self.pin=f.pin
        f.attempt()
        for n in f.order:f.app(n)
        f.recovered();i=self.intent;self.pods=self.store.gateway_pods();self.challenge=self.store.pin.challenge;self.baseline,_=a.history._history(self.pin.original,self.store.original_docs)
    def negative(self):return a.edge.real.m.OutsideFence(self.store.pin.probe_id,datetime.now(timezone.utc),False)
    def reads(self):return [a.normal.observer.Read(self.store.pin.probe_id,datetime.now(timezone.utc),uid,200,True,self.challenge['old_message_sha256'],self.challenge['attachment_sha256']) for _,uid in self.pods]
    def outside(self):return a.normal.observer.Read(self.store.pin.probe_id,datetime.now(timezone.utc),None,200,True,self.challenge['old_message_sha256'],self.challenge['attachment_sha256'])
    def attempt(self,reads=None,**changes):
        direct=reads if reads is not None else self.reads();d=self.store.digests
        data=dict(recovery_sha256=d[a.RECOVERED],phase_sha256=self.pin.phase_sha256,fence_sha256=dict(self.pin.original.prefix)[a.store.KINDS[3]],challenge_sha256=a.j.digest(a.private._canonical(self.challenge)),direct_reads=[asdict(x) for x in direct],request=asdict(a.edge.real._request(self.intent.edge_uid,'19',dict(self.baseline.spec(),replicas=0),1)),backup_authenticated=False);data.update(changes)
        return self.store.retain(self.f.doc(a.EDGE_ATTEMPT,**data),negative=self.negative(),direct_reads=direct)
    def reopened(self,**changes):
        outside=self.outside();d=self.store.digests;data=dict(attempt_sha256=d[a.EDGE_ATTEMPT],recovery_sha256=d[a.RECOVERED],phase_sha256=self.pin.phase_sha256,edge_uid=self.intent.edge_uid,edge_rv='20',outside=asdict(outside),backup_authenticated=False,edge_reopened=True);data.update(changes)
        return self.store.retain(self.f.doc(a.EDGE_REOPENED,**data),outside=outside)
    def contain(self):
        return self.store.retain(self.f.doc(a.CONTAIN_ATTEMPT,reopen_sha256=self.store.digests[a.EDGE_ATTEMPT],request=asdict(a.edge.real._request(self.intent.edge_uid,'20',self.baseline.spec(),0)),backup_authenticated=False))
    def contained(self):
        negative=self.negative();return self.store.retain(self.f.doc(a.CONTAINED,attempt_sha256=self.store.digests[a.CONTAIN_ATTEMPT],outside=asdict(negative),backup_authenticated=False),negative=negative)
    def test_exact_direct_and_public_no_send_abort_reopen_not_backup(self):
        self.attempt();h=self.reopened();self.assertEqual(self.store.verify_reopened(),h)
        with self.assertRaises(a.q.QuiesceError):self.store.verify_complete()
    def test_wrong_direct_read_or_claim_is_rejected(self):
        rows=self.reads();rows[0]=replace(rows[0],new_message_sent=True)
        with self.assertRaises(a.q.QuiesceError):self.attempt(rows)
        self.attempt()
        with self.assertRaises(a.q.QuiesceError):self.reopened(backup_authenticated=True)
        with self.assertRaises(a.q.QuiesceError):self.reopened(edge_rv='19')
    def test_containment_after_lost_response_or_reopened_never_succeeds(self):
        self.attempt();self.reopened();self.contain();self.contained()
        with self.assertRaises(a.q.QuiesceError):self.store.verify_reopened()
        with self.assertRaises(a.q.QuiesceError):self.reopened()
    def test_reject_pre_containment_negative_even_if_fresh_and_equal_timestamp(self):
        self.attempt();old=self.negative();self.reopened();attempt=self.contain()
        bound=self.store._containment_retained[1]
        for negative in (old,replace(old,observed_at=bound)):
            raw=self.f.doc(a.CONTAINED,attempt_sha256=attempt,outside=asdict(negative),backup_authenticated=False)
            with self.assertRaisesRegex(a.q.QuiesceError,'must follow durable attempt'):self.store.retain(raw,negative=negative)
            self.assertNotIn(a.CONTAINED,self.store.digests)
        negative=replace(old,observed_at=bound+timedelta(microseconds=1));raw=self.f.doc(a.CONTAINED,attempt_sha256=attempt,outside=asdict(negative),backup_authenticated=False)
        with patch.object(a.private,'_now',return_value=bound+timedelta(milliseconds=1)):self.store.retain(raw,negative=negative)
        self.assertTrue(self.store.failed)
    def test_bound_after_durable_append_and_no_reopened_rv_equality(self):
        self.attempt();self.reopened();now=self.negative().observed_at;late=False;actual=a.store.Store.retain
        def retain(store,*args,**kw):
            nonlocal late
            digest=actual(store,*args,**kw);late=True;return digest
        def clock():return now+timedelta(seconds=5) if late else now
        raw=self.f.doc(a.CONTAIN_ATTEMPT,reopen_sha256=self.store.digests[a.EDGE_ATTEMPT],request=asdict(a.edge.real._request(self.intent.edge_uid,'21',self.baseline.spec(),0)),backup_authenticated=False)
        with patch.object(a.store.Store,'retain',new=retain),patch.object(a.private,'_now',side_effect=clock):attempt=self.store.retain(raw)
        self.assertEqual(self.store._containment_retained,(attempt,now+timedelta(seconds=5)))
        negative=replace(self.negative(),observed_at=now+timedelta(seconds=1));raw=self.f.doc(a.CONTAINED,attempt_sha256=attempt,outside=asdict(negative),backup_authenticated=False)
        with patch.object(a.private,'_now',return_value=now+timedelta(seconds=6)),self.assertRaisesRegex(a.q.QuiesceError,'must follow durable attempt'):self.store.retain(raw,negative=negative)
    def test_containment_negative_expiring_during_append_never_acks(self):
        self.attempt();self.reopened();attempt=self.contain();negative=self.negative();now=negative.observed_at;late=False;actual=a.store.Store.retain
        raw=self.f.doc(a.CONTAINED,attempt_sha256=attempt,outside=asdict(negative),backup_authenticated=False)
        def retain(store,*args,**kw):
            nonlocal late
            digest=actual(store,*args,**kw);late=True;return digest
        def clock():return now+timedelta(seconds=40) if late else now
        with patch.object(a.store.Store,'retain',new=retain),patch.object(a.private,'_now',side_effect=clock),self.assertRaisesRegex(a.q.QuiesceError,'freshness bound'):self.store.retain(raw,negative=negative)
        self.assertTrue(late);self.assertTrue(self.store.failed);self.assertIn(a.CONTAINED,self.store.digests)

    def test_missing_direct_or_fabricated_public_receipt(self):
        with self.assertRaises(a.q.QuiesceError):self.attempt(self.reads()[:-1])
        self.attempt();bad=asdict(self.outside());bad['attachment_sha256']='a'*64
        with self.assertRaises(a.q.QuiesceError):self.reopened(outside=bad)
class PhaseThreeEdgeTests(unittest.TestCase):
    def chain(self,paused):
        f=fixtures.PhaseThreeTests();f.setUp();self.addCleanup(f.doCleanups)
        if paused:
            raw=f.media();f.retain(raw,f.observe(raw))
        for name in f.order:
            raw=f.app(name);f.retain(raw,f.observe(raw))
        raw=f.recovered()
        with self.assertRaises(a.q.QuiesceError):f.retain(raw)
        observation=f.observe(raw);f.retain(raw,observation);self.assertEqual(a.MEDIA in f.store.digests,paused)
        e=Tests();e.f=f;e.store=f.store;e.intent=f.i;e.pin=f.pin;e.pods=f.store.gateway_pods();e.challenge=f.store.pin.challenge;e.baseline,_=a.history._history(f.pin.original,f.store.original_docs)
        # The independent observation is receipt/scope specific, never reused
        # as authorization for edge receipts. Those retain their own TLS/CAS.
        edge_attempt=f.doc(a.EDGE_ATTEMPT);self.assertIsNone(f.store.media_requirement(edge_attempt))
        with self.assertRaises(a.q.QuiesceError):f.store.require_media(edge_attempt,observation)
        e.attempt();self.assertIn(a.EDGE_ATTEMPT,e.store.digests)
        e.reopened();e.contain();e.contained();self.assertTrue(e.store.failed)
        with self.assertRaises(a.q.QuiesceError):e.store.verify_reopened()
    def test_running_no_media_receipt_then_edge_and_containment(self):self.chain(False)
    def test_paused_then_running_then_edge_and_containment(self):self.chain(True)

if __name__=='__main__':unittest.main()
