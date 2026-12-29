from dataclasses import replace
from datetime import datetime,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import hashlib,unittest
from scripts.vps import nats_backup_idle_media as m
from tests.ops.test_nats_quiesce_idle_final_auth import Tests as FinalTests
from tests.ops.test_nats_ha_media_capture import fixture as media_fixture,check,uid
q=m.final.q

class Tests(unittest.TestCase):
    def setUp(self):
        f=FinalTests();f.setUp();self.addCleanup(f.doCleanups);self.h=f.stop();self.f=f
        targets=self.h._producer.evidence.original_targets
        rows=tuple(m.ledger.j.DeploymentIdentity(t.name,t.uid,t.replicas,tuple(sorted((p.name,p.uid) for p in t.original_pods))) for t in targets)
        self.intent=m.ledger.Intent('1'*64,f.t.cluster_uid,'2'*40,'3'*64,'4'*64,'5'*64,uid(100),'18','6'*64,rows,datetime.now(timezone.utc))
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.stage=self.root/('nats-idle-backup-'+self.intent.operation_id+'-artifacts');self.stage.mkdir()
        self.phase=2;self.digest='a'*64;self.events=[];self.state='RUNNING';self.identity=check(media_fixture());self.fail=False;self.replace=False
        def advance(intent,*,phase,expected_previous_sha256,proof_sha256,observed_at):
            self.assertEqual(self.digest,expected_previous_sha256);self.assertEqual(m.ledger.PHASES[self.phase],phase)
            self.phase+=1;self.digest=m.ledger.j.digest(phase.encode());self.events.append(phase);return self.digest
        def task(transport,expected,action,end):
            self.assertEqual(expected,self.identity);self.events.append(action)
            if action=='pause':self.assertTrue((self.stage/'media-pause-intent.json').is_file());self.assertEqual(self.phase,3);self.state='PAUSED'
            else:self.state='RUNNING'
        def enc(path,recipient,destination,timeout):
            self.events.append('capture');self.assertEqual(self.state,'PAUSED');self.assertEqual(self.h._producer._lock.acquire(blocking=False),False)
            if self.fail:raise OSError('synthetic encryption failure')
            destination.write_bytes(b'ciphertext-fixture')
            if self.replace:self.identity=replace(self.identity,container_id='containerd://'+'f'*64)
        for obj,n,kw in ((m.ledger,'STATE',{'new':self.root}),(m.ledger,'_directory',{'side_effect':lambda *a,**k:None}),
            (m.ledger,'read_chain',{'side_effect':lambda *a:(self.phase,self.digest,datetime.now(timezone.utc),frozenset())}),
            (m.ledger,'advance',{'side_effect':advance}),(m.ledger.private,'_read',{'side_effect':lambda d,n:(d/n).read_bytes()}),
            (m.ledger.private,'_write',{'side_effect':lambda d,n,raw:(d/n).write_bytes(raw)}),
            (m.target,'TargetTransport',{'new':type(f.t)}),(m.media,'observe',{'side_effect':lambda *a:self.identity}),
            (m.media,'_status',{'side_effect':lambda *a:self.state}),(m.media,'_task',{'side_effect':task}),(m.media,'_encrypt',{'side_effect':enc}),
            (m,'_digest_regular',{'side_effect':lambda path:(hashlib.sha256(path.read_bytes()).hexdigest(),path.lstat())})):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
    def capture(self):return m.capture(intent=self.intent,handle=self.h,recipient='age1fixture',expected_previous_sha256='a'*64,timeout=60)
    def test_exact_intent_before_pause_and_resume_before_receipt(self):
        r=self.capture();self.assertEqual(self.events,['media_pause_intent','pause','capture','resume','media_resumed']);self.assertEqual(self.state,'RUNNING');self.assertFalse(r.backup_verified)
        self.assertTrue((self.stage/'media-resumed.json').is_file());self.assertEqual(self.phase,4)
    def test_failed_encryption_recovers_exact_task_leaves_pending_intent(self):
        self.fail=True
        with self.assertRaises(OSError):self.capture()
        self.assertEqual(self.events,['media_pause_intent','pause','capture','resume']);self.assertEqual(self.phase,3)
        self.assertFalse((self.stage/'media-resumed.json').exists())
    def test_replaced_task_is_not_resumed(self):
        self.replace=True
        with self.assertRaises(q.QuiesceError):self.capture()
        self.assertNotIn('resume',self.events);self.assertEqual(self.phase,3)
    def test_wrong_ledger_or_deployment_identity_refused_before_pause(self):
        self.digest='b'*64
        with self.assertRaises(q.QuiesceError):self.capture()
        self.digest='a'*64;rows=list(self.intent.deployments);rows[-1]=replace(rows[-1],uid=uid(101));self.intent=replace(self.intent,deployments=tuple(rows))
        with self.assertRaises(q.QuiesceError):self.capture()
        self.assertEqual(self.events,[])
if __name__=='__main__':unittest.main()
