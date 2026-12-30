from dataclasses import replace
from datetime import datetime,timezone
from types import SimpleNamespace
from unittest.mock import patch
import unittest
from scripts.vps import nats_backup_idle_reopen as r
from tests.ops.test_nats_backup_idle_media import Tests as MediaTests

class Tests(unittest.TestCase):
    def setUp(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.h=f.h;self.intent=f.intent;self.cluster=SimpleNamespace(ROOT=r.ledger.ROOT,kubectl=lambda *a,**kw:None)
        f.phase=6;f.digest='a'*64;self.ready=r.resume.Ready(self.intent.deployments,'1'*64,'2'*64,'3'*64,f.identity,'4'*64,'5'*64,f.digest)
        self.candidate=r.base.Candidate('20261229T000000Z','1'*64,'2'*64,'3'*64,'b'*64);self.challenge=r.edge.real.Challenge('7'*64,'8'*64,'9'*64);self.baseline=SimpleNamespace(probe_id='6'*64)
        self.replica=0;self.events=[];self.fail=False;self.drift=False;self.fail_direct=False
        def snap(cluster,intent,baseline,replicas):
            if self.replica!=replicas:raise r.q.QuiesceError('fixture state differs',code='fixture')
            return intent.edge_uid,'20' if replicas else '19',{'replicas':replicas}
        def mutate(cluster,request,replicas):
            self.replica=replicas;self.events.append(('patch',replicas))
            name='edge-reopen-attempt.json' if replicas else 'edge-containment-attempt.json';self.assertTrue((f.stage/name).is_file())
        def patcher(obj,n,**kw):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
        patcher(r.ledger,'_guard',return_value=None);patcher(r,'_ready',side_effect=lambda **kw:self.ready.applications);patcher(r,'_fast_ready',return_value=self.ready.applications)
        patcher(r.edge,'_snapshot',side_effect=snap);patcher(r.edge,'_containment_snapshot',side_effect=lambda c,i,b:snap(c,i,b,1));patcher(r.edge,'observe_fenced',side_effect=lambda **kw:r.edge.Observation(self.intent.edge_uid,'19','b'*64,self.negative()))
        patcher(r.edge.real,'_patch',side_effect=mutate)
    def negative(self):return r.edge.real.m.OutsideFence(self.baseline.probe_id,datetime.now(timezone.utc),False)
    def direct(self,pod):
        self.events.append(('direct',pod.uid));return r.observer.Read(self.baseline.probe_id,datetime.now(timezone.utc),pod.uid,200,True,self.challenge.old_message_sha256 if not self.fail_direct else '0'*64,self.challenge.attachment_sha256)
    def outside(self,ids):
        self.events.append(('outside',ids));return r.observer.Read(self.baseline.probe_id,datetime.now(timezone.utc),None,200,True,self.challenge.old_message_sha256,self.challenge.attachment_sha256,new_message_sent=self.fail)
    def retain(self,raw):self.events.append(('retain',));return r.j.digest(raw)
    def reopen(self):return r.reopen(cluster=self.cluster,intent=self.intent,handle=self.h,ready=self.ready,candidate=self.candidate,candidate_sha256='e'*64,baseline=self.baseline,fence_sha256='b'*64,challenge=self.challenge,outside_observer=self.negative,direct_reader=self.direct,outside_read=self.outside,source=[],ha=[],retain=self.retain)
    def test_exact_direct_tls_before_one_reopen_and_public_old_data(self):
        result=self.reopen();self.assertEqual(self.f.phase,7);self.assertEqual(self.replica,1);self.assertFalse(result.backup_verified)
        self.assertEqual([x[0] for x in self.events],['direct']*3+['retain','patch','outside','outside','retain']);self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1)])
    def test_no_reopen_if_old_canary_direct_changed(self):
        self.fail_direct=True
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual(self.replica,0);self.assertEqual(self.f.phase,6);self.assertFalse((self.f.stage/'edge-reopen-attempt.json').exists())
    def test_public_failure_contains_exact_edge_and_refuses_retry(self):
        self.fail=True
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual(self.replica,0);self.assertEqual(self.f.phase,6);self.assertTrue((self.f.stage/'edge-contained.json').is_file());self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1),('patch',0)])
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1),('patch',0)])
    def test_bad_public_read_containment_does_not_depend_on_converged_snapshot(self):
        self.fail=True;original=r.edge._snapshot.side_effect
        def snap(c,i,b,n):
            if n==1 and any(x[0]=='outside' for x in self.events):raise OSError('fixture readiness observation failed')
            return original(c,i,b,n)
        r.edge._snapshot.side_effect=snap
        with self.assertRaisesRegex(r.q.QuiesceError,'containment independently confirmed'):self.reopen()
        self.assertEqual(self.replica,0);self.assertEqual(self.f.phase,6);self.assertTrue((self.f.stage/'edge-contained.json').is_file());self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1),('patch',0)])
    def test_unavailable_containment_explicit_and_never_reopens_again(self):
        self.fail=True;r.edge._containment_snapshot.side_effect=OSError('fixture transport unavailable')
        with self.assertRaisesRegex(r.q.QuiesceError,'edge may remain exposed') as cm:self.reopen()
        self.assertEqual(cm.exception.code,r.edge.CONTAINMENT_UNCONFIRMED);self.assertEqual(self.replica,1);self.assertEqual(self.f.phase,6);self.assertTrue((self.f.stage/'edge-reopen-attempt.json').is_file());self.assertFalse((self.f.stage/'edge-contained.json').exists())
        with self.assertRaises(r.q.QuiesceError):self.reopen()
        self.assertEqual([x for x in self.events if x[0]=='patch'],[('patch',1)])
if __name__=='__main__':unittest.main()
