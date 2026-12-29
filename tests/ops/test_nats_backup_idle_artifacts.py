from dataclasses import replace
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import os,shutil,subprocess,time,unittest
from scripts.vps import nats_backup_idle_artifacts as m
from tests.ops.test_nats_backup_idle_authenticate import Tests as AuthTests
from tests.ops.test_nats_backup_idle_journal import Tests as JournalTests

class PinsTests(unittest.TestCase):
    def test_strict_real_intent_decode_and_pin_bounds(self):
        f=JournalTests();f.setUp();self.assertEqual(m._intent(f.i.encode()),f.i)
        with self.assertRaises(m.ledger.q.QuiesceError):m._intent(f.i.encode().replace(b'approved-real-provider',b'synthetic-fixture'))
        pin=m.Pin('1'*64,'2'*64,'3'*64,'4'*64,'20261229T000000Z','5'*64,100,'6'*64,100,'7'*64)
        self.assertEqual(m.Pin.decode(pin.encode()),pin)
        with self.assertRaises(m.ledger.q.QuiesceError):replace(pin,archive_bytes=0)
        with self.assertRaises(m.ledger.q.QuiesceError):m.Pin.decode(pin.encode()+b' ')

@unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'),'actual age required')
class Tests(unittest.TestCase):
    def setUp(self):
        f=AuthTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f
        manifest,n=m.base.receipt.ciphertext_manifest(f.folder);cipher=f.stage/m.base.SIDE
        self.pin=m.Pin(f.intent.operation_id,m.j.digest(f.intent.encode()),f.pin,'8'*64,f.folder.name,manifest,n,m.base.receipt.digest(cipher),cipher.stat().st_size,'9'*64)
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.parent=Path(self.tmp.name)
    def wire(self):
        out=BytesIO();seen=[];m._emit(self.f.stage,self.pin,out,guard=lambda:seen.append(True),source_side=False);self.assertEqual(seen,[True,True]);return out.getvalue()
    def receive(self,data):
        wire=self.parent/'wire';wire.write_bytes(data);proc=subprocess.Popen(['cat',str(wire)],stdout=subprocess.PIPE)
        try:return m._receive(self.parent,self.pin,proc,deadline=time.monotonic()+15)
        finally:
            if proc.poll() is None:proc.kill()
            proc.wait();proc.stdout.close()
    def test_real_age_frames_and_independent_authentication(self):
        got=self.receive(self.wire());self.assertEqual(set(x.name for x in got.iterdir()),{self.pin.backup_id,*m.NAMES[:2]})
        a=m.auth.authenticate(directory=got,identity=self.f.key,intent=self.f.intent,expected_candidate_sha256=self.f.pin,fence_sha256=self.f.fence,media_phase_sha256=self.f.media_phase,now=int(self.f.now.timestamp()))
        self.assertFalse(a.restore_verified);self.assertEqual(a.candidate_sha256,self.f.pin)
    def test_partial_frame_retained_refuses_retry(self):
        wire=self.wire()
        with self.assertRaises((m.ledger.q.QuiesceError,m.framed.source.t.probe.ProbeError)):self.receive(wire[:-1])
        self.assertTrue((self.parent/('idle-backup-'+self.pin.operation_id)).is_dir())
        with self.assertRaises(FileExistsError):self.receive(wire)
    def test_wrong_sidecar_or_symlink_refused(self):
        c=self.f.stage/m.base.SIDE;c.unlink();c.symlink_to(self.f.key)
        with self.assertRaises((OSError,RuntimeError)):self.wire()
if __name__=='__main__':unittest.main()
