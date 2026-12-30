from dataclasses import asdict,replace
from datetime import datetime,timezone
from types import SimpleNamespace
from unittest.mock import patch
import os,stat,unittest
from scripts.vps import nats_backup_idle_complete as x
from tests.ops.test_nats_backup_idle_media import Tests as MediaTests
from tests.ops.test_nats_backup_idle_authenticate import Tests as AuthTests

class Tests(unittest.TestCase):
    def setUp(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.intent=f.intent;self.cluster=SimpleNamespace(ROOT=x.ledger.ROOT,kubectl=lambda *a,**kw:None);f.phase=7;f.digest='a'*64
        self.exposed=x.reopen.Exposed('b'*64,f.digest);self.ready=x.resume.Ready(self.intent.deployments,'1'*64,'2'*64,'3'*64,f.identity,'4'*64,'5'*64,'6'*64)
        self.candidate=x.base.Candidate('20261229T000000Z','1'*64,'2'*64,'3'*64,'4'*64);self.challenge=x.edge.real.Challenge('7'*64,'8'*64,'9'*64);self.baseline=SimpleNamespace(probe_id='6'*64);self.events=[];self.value=object();self.fail=False
        def live(**kwargs):
            self.events.append(('live',self.f.phase));return x.reopen.observer.Read(self.baseline.probe_id,datetime.now(timezone.utc),None,200,True,self.challenge.old_message_sha256,self.challenge.attachment_sha256)
        def cleanup(intent,value,phase,proof):
            self.assertEqual(self.f.phase,9);self.assertEqual((self.f.stage/'operation-complete.json').read_bytes(),proof);self.events.append(('cleanup',))
        for obj,n,kw in ((x.ledger,'_guard',{'return_value':self.value}),(x.resume,'_candidate',{'return_value':b'fixture'}),
            (x,'_offhost',{'side_effect':lambda *a,**kw:b'fixture'}),(x,'_live',{'side_effect':live}),(x,'_remove_exact_guard',{'side_effect':cleanup})):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
        self.receipt=x.auth.Authenticated(x.j.digest(self.intent.encode()),'d'*64,'2'*64,'3'*64,{},1)
    def retain(self,raw):
        self.events.append(('retain',self.f.phase));return '0'*64 if self.fail else x.j.digest(raw)
    def complete(self):return x.complete(cluster=self.cluster,intent=self.intent,handle=self.f.h,ready=self.ready,exposed=self.exposed,candidate=self.candidate,candidate_sha256='d'*64,
        authenticated=self.receipt,expected_authenticated_sha256='e'*64,baseline=self.baseline,challenge=self.challenge,outside_read=lambda ids:None,source=[],ha=[],retain=self.retain)
    def test_only_authenticated_then_complete_then_cleanup(self):
        r=self.complete();self.assertEqual(self.f.phase,9);self.assertTrue(r.backup_authenticated);self.assertFalse(r.restore_verified);self.assertEqual(self.events[-1],('cleanup',))
        self.assertTrue((self.f.stage/'offhost-authenticated.json').is_file());self.assertTrue((self.f.stage/'operation-complete.json').is_file())
    def test_offhost_failure_or_retention_failure_never_clears_guard(self):
        with patch.object(x,'_offhost',side_effect=x.q.QuiesceError('fixture',code='fixture')),self.assertRaises(x.q.QuiesceError):self.complete()
        self.assertEqual(self.events,[]);self.assertEqual(self.f.phase,7)
        self.fail=True
        with self.assertRaises(x.q.QuiesceError):self.complete()
        self.assertEqual(self.f.phase,7);self.assertNotIn(('cleanup',),self.events)
        with self.assertRaises(x.q.QuiesceError):self.complete()

@unittest.skipUnless(os.geteuid()!=0,'nonroot test checks actual unsafe marker rejection')
class CleanupTests(unittest.TestCase):
    def test_user_owned_pending_marker_never_removed(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);f.phase=9;f.digest='a'*64;intent=f.intent;proof=b'fixture'
        root=f.root;op=root/'journal';op.mkdir();(op/'intent.json').write_bytes(intent.encode());(op/x.ledger._phase_name(8)).write_bytes(x.private._canonical({'proof_sha256':x.j.digest(proof)}));(f.stage/'operation-complete.json').write_bytes(proof)
        marker=root/x.ledger.NAME;marker.write_bytes(intent.encode());marker.chmod(0o600);value=object()
        with patch.object(x.ledger,'ROOT',root),patch.object(x.ledger,'_guard',return_value=value),patch.object(x.ledger,'_path',return_value=op),self.assertRaises(x.q.QuiesceError):x._remove_exact_guard(intent,value,f.digest,proof)
        self.assertEqual(marker.read_bytes(),intent.encode())

@unittest.skipUnless(AuthTests.__unittest_skip__ is False if hasattr(AuthTests,'__unittest_skip__') else True,'actual age required')
class ActualOffhostTests(unittest.TestCase):
    def test_actual_age_receipt_exact_and_stale_refused(self):
        f=AuthTests();f.setUp();self.addCleanup(f.doCleanups);actual=f.authenticate();cand=x.base.Candidate(f.folder.name,f.doc['base_manifest_sha256'],actual.checkpoint_sha256,actual.ciphertext_sha256,'a'*64)
        pin=x.j.digest(x.private._canonical(asdict(actual)))
        with patch.object(x.media,'_stage',return_value=f.stage):
            valid=x._offhost(f.intent,cand,f.pin,actual,pin,int(f.now.timestamp()));self.assertEqual(x.j.digest(valid),pin)
            with self.assertRaises(x.q.QuiesceError):x._offhost(f.intent,cand,f.pin,actual,pin,int(f.now.timestamp())+4000)
            with self.assertRaises(x.q.QuiesceError):x._offhost(f.intent,cand,f.pin,actual,'0'*64,int(f.now.timestamp()))
if __name__=='__main__':unittest.main()
