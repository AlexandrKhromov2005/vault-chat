from datetime import datetime,timezone
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch
import unittest
from scripts.vps import nats_backup_idle_abort_reopen as r
from tests.ops.test_nats_backup_idle_media import Tests as MediaTests

class Tests(unittest.TestCase):
    def setUp(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.intent=f.intent;self.cluster=SimpleNamespace(ROOT=r.ledger.ROOT,kubectl=lambda *a,**kw:None)
        raw=b'independently-pinned-fixture-proof';(f.stage/'abort-applications-recovered.json').write_bytes(raw)
        self.ready=r.recovery.Recovered(self.intent.deployments,r.j.digest(raw),f.digest,'5'*64,'b'*64)
        self.challenge=r.edge.real.Challenge('7'*64,'8'*64,'9'*64);self.baseline=SimpleNamespace(probe_id='6'*64);self.replica=0;self.events=[];self.fail=False;self.fail_direct=False;self.lose=False
        def snap(cluster,intent,baseline,replicas):
            if self.replica!=replicas:raise r.q.QuiesceError('fixture state differs',code='fixture')
            return intent.edge_uid,'20' if replicas else '19',{'replicas':replicas}
        def mutate(cluster,request,replicas):
            self.replica=replicas;self.events.append(('patch',replicas));self.assertTrue((f.stage/(r.ATTEMPT if replicas else r.CONTAIN_ATTEMPT)).is_file())
            if replicas and self.lose:raise OSError('fixture lost response')
        for obj,n,kw in ((r.ledger,'_guard',{'return_value':None}),(r.recovery,'observe_recovered',{'return_value':self.ready}),
            (r.recovery,'_read_recovered',{'return_value':self.ready}),(r.edge,'_snapshot',{'side_effect':snap}),(r.edge,'_containment_snapshot',{'side_effect':lambda c,i,b:snap(c,i,b,1)}),
            (r.edge,'observe_fenced',{'side_effect':lambda **kw:r.edge.Observation(self.intent.edge_uid,'19','b'*64,self.negative())}),
            (r.edge.real,'_patch',{'side_effect':mutate})):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
    def negative(self):return r.edge.real.m.OutsideFence(self.baseline.probe_id,datetime.now(timezone.utc),False)
    def direct(self,pod):
        self.events.append(('direct',pod.uid));return r.normal.observer.Read(self.baseline.probe_id,datetime.now(timezone.utc),pod.uid,200,True,self.challenge.old_message_sha256 if not self.fail_direct else '0'*64,self.challenge.attachment_sha256)
    def outside(self,ids):
        self.events.append(('outside',ids));return r.normal.observer.Read(self.baseline.probe_id,datetime.now(timezone.utc),None,200,True,self.challenge.old_message_sha256,self.challenge.attachment_sha256,new_message_sent=self.fail)
    def retain(self,raw):self.events.append(('retain',));return r.j.digest(raw)
    def reopen(self):return r.reopen(cluster=self.cluster,intent=self.intent,baseline=self.baseline,expected_recovery_sha256=self.ready.proof_sha256,fence_sha256='b'*64,challenge=self.challenge,outside_observer=self.negative,direct_reader=self.direct,outside_read=self.outside,source=[],ha=[],data_render=[],jobs=[],retain=self.retain)
    def test_abort_reopens_once_but_does_not_advance_or_authenticate_backup(self):
        phase=self.f.phase;result=self.reopen();self.assertEqual(self.f.phase,phase);self.assertEqual(self.replica,1);self.assertFalse(result.backup_authenticated);self.assertTrue(result.edge_reopened)
        self.assertEqual([x[0] for x in self.events],['direct']*3+['retain','patch','outside','outside','retain']);self.assertTrue((self.f.stage/r.EXPOSED).exists())
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1)])
    def test_direct_wrong_old_bytes_refused_without_cas(self):
        self.fail_direct=True
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertFalse((self.f.stage/r.ATTEMPT).exists());self.assertEqual(self.replica,0)
    def test_bad_public_read_contains_once(self):
        self.fail=True
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual(self.replica,0);self.assertTrue((self.f.stage/r.CONTAINED).exists());self.assertFalse((self.f.stage/r.EXPOSED).exists())
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1),('patch',0)])
    def test_lost_response_is_not_retried(self):
        self.lose=True
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual(self.replica,0);self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1),('patch',0)])
    def test_durable_retention_failure_never_changes_edge(self):
        with patch.object(self,'retain',return_value='0'*64),self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual(self.replica,0);self.assertTrue((self.f.stage/r.ATTEMPT).is_file());self.assertNotIn(('patch',1),self.events)
    def test_recovered_data_drift_after_cas_contains_original_edge(self):
        wrong=replace(self.ready,storage_sha256='0'*64)
        with patch.object(r.recovery,'_read_recovered',side_effect=[self.ready,wrong]),self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual(self.replica,0);self.assertTrue((self.f.stage/r.CONTAINED).is_file())
    def test_conflicting_ordinary_attempt_refused(self):
        (self.f.stage/'edge-reopen-attempt.json').write_bytes(b'old')
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual(self.events,[])
    def test_bad_public_read_and_unavailable_converged_snapshot_still_contains(self):
        self.fail=True;original=r.edge._snapshot.side_effect
        # Reproduce the original silent-return failure on the first converged
        # one-replica read after the bad public proof (the direct reads have already passed).
        def failed_after_outside(c,i,b,n):
            if n==1 and any(x[0]=='outside' for x in self.events):raise OSError('fixture readiness read')
            return original(c,i,b,n)
        r.edge._snapshot.side_effect=failed_after_outside
        with self.assertRaisesRegex(r.q.QuiesceError,'containment independently confirmed'):self.reopen()
        self.assertEqual(self.replica,0);self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1),('patch',0)])
        self.assertTrue((self.f.stage/r.CONTAINED).is_file());self.assertNotEqual(r.edge._containment_snapshot.call_count,0)
    def test_rollout_failure_before_ready_still_contains_exact_desired_edge(self):
        first=True
        def rollout(*args,**kw):
            nonlocal first
            if first:first=False;raise OSError('fixture rollout timeout')
        self.cluster.kubectl=rollout
        with self.assertRaisesRegex(r.q.QuiesceError,'containment independently confirmed'):self.reopen()
        self.assertEqual(self.replica,0);self.assertTrue((self.f.stage/r.CONTAINED).is_file());self.assertFalse(any(x[0]=='outside' for x in self.events))
    def test_permanent_read_failure_explicitly_unconfirmed_and_never_reopens_again(self):
        self.fail=True;r.edge._containment_snapshot.side_effect=OSError('fixture transport unavailable')
        with self.assertRaisesRegex(r.q.QuiesceError,'edge may remain exposed') as cm:self.reopen()
        self.assertEqual(cm.exception.code,r.edge.CONTAINMENT_UNCONFIRMED);self.assertEqual(self.replica,1)
        self.assertFalse((self.f.stage/r.CONTAIN_ATTEMPT).exists());self.assertFalse((self.f.stage/r.CONTAINED).exists());self.assertTrue((self.f.stage/r.ATTEMPT).is_file())
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1)])
    def test_containment_retention_failure_never_mutates_without_independent_attempt(self):
        self.fail=True;retain=self.retain
        def reject(raw):return '0'*64 if b'real-idle-abort-edge-containment-attempt' in raw else retain(raw)
        with patch.object(self,'retain',side_effect=reject),self.assertRaisesRegex(r.q.QuiesceError,'edge may remain exposed') as cm:self.reopen()
        self.assertEqual(cm.exception.code,r.edge.CONTAINMENT_UNCONFIRMED);self.assertEqual(self.replica,1);self.assertTrue((self.f.stage/r.CONTAIN_ATTEMPT).is_file());self.assertFalse((self.f.stage/r.CONTAINED).exists())
        self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1)])
    def test_containment_resource_version_drift_after_retention_never_mutates(self):
        self.fail=True;first=(self.intent.edge_uid,'20',{'replicas':1})
        r.edge._containment_snapshot.side_effect=[first,(first[0],'21',first[2])]
        with self.assertRaisesRegex(r.q.QuiesceError,'edge may remain exposed'):self.reopen()
        self.assertEqual(self.replica,1);self.assertFalse((self.f.stage/r.CONTAINED).exists());self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1)])
    def test_lost_stop_response_is_confirmed_by_reads_without_repeating_cas(self):
        self.fail=True;mutate=r.edge.real._patch.side_effect
        def lose(c,req,n):
            mutate(c,req,n)
            if n==0:raise OSError('fixture lost containment response')
        r.edge.real._patch.side_effect=lose
        with self.assertRaisesRegex(r.q.QuiesceError,'containment independently confirmed'):self.reopen()
        self.assertEqual(self.replica,0);self.assertTrue((self.f.stage/r.CONTAINED).is_file());self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1),('patch',0)])
    def test_denied_stop_never_retries_or_claims_closed(self):
        self.fail=True;mutate=r.edge.real._patch.side_effect
        def deny(c,req,n):
            if n==0:raise OSError('fixture stop denied')
            return mutate(c,req,n)
        r.edge.real._patch.side_effect=deny
        with self.assertRaisesRegex(r.q.QuiesceError,'edge may remain exposed'):self.reopen()
        self.assertEqual(self.replica,1);self.assertFalse((self.f.stage/r.CONTAINED).exists());self.assertEqual(r.edge.real._patch.call_count,2)
    def test_interrupt_after_exposure_still_attempts_containment(self):
        first=True
        def rollout(*args,**kw):
            nonlocal first
            if first:first=False;raise KeyboardInterrupt
        self.cluster.kubectl=rollout
        with self.assertRaisesRegex(r.q.QuiesceError,'containment independently confirmed'):self.reopen()
        self.assertEqual(self.replica,0);self.assertTrue((self.f.stage/r.CONTAINED).is_file())
if __name__=='__main__':unittest.main()
