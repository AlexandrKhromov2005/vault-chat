from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import os,subprocess,unittest
from scripts.vps import cnpg_nats_real_activation_archive as a
from tests.ops.test_cnpg_nats_real_post_restore_verify import VerifyRealRestore

class Tests(unittest.TestCase):
    def setUp(self):
        td=TemporaryDirectory();self.addCleanup(td.cleanup);self.root=Path(td.name);v=VerifyRealRestore();v.setUp();self.addCleanup(v.doCleanups);self.v=v
        self.marker=v.source['marker_raw'];sha=a.j.digest(self.marker);record=replace(v.record,cnpg_marker_sha256=sha);journal=replace(v.journal,identity=replace(v.journal.identity,cnpg_marker_sha256=sha));self.journal=journal;self.docs={n:(journal.encode() if n==a.j.JOURNAL_NAME else ('fixture '+n).encode()) for n in a.plan.PENDING}
        self.terminal=b'independent terminal fixture proof';self.lab=b'independent operational synthetic fixture proof'
        self.value=a.active.CombinedProfile(record,'1'*64,'2'*64,'3'*64,tuple(sorted((d.name,d.replicas) for d in journal.identity.deployments)),'4'*64,'5'*64)
        self.prepared=a.plan.Prepared(self.value,{n:a.j.digest(raw) for n,raw in self.docs.items()},a.j.digest(self.terminal),a.j.digest(self.lab),'6'*64,'7'*64)
        for n,raw in (*self.docs.items(),('.env.cnpg',self.marker),('.env.cluster',b'VAULT_RUNTIME=k3s\n')):(self.root/n).write_bytes(raw)
        self.events=[];self.fail=False;self.fail_live=False
        def unlink(root,name,raw):
            self.assertEqual(root,self.root);self.assertEqual((root/name).read_bytes(),raw);self.assertTrue((root/a.ARCHIVE/name).is_file());self.assertTrue((root/a.COMMIT).exists());self.events.append(name);(root/name).unlink()
        for obj,n,kw in ((a.plan.entry,'require_lock',{}),(a.private,'_read',{'side_effect':lambda root,n,*_: (root/n).read_bytes()}),(a,'_unlink_exact',{'side_effect':unlink})):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
    def retain(self,raw):return '0'*64 if self.fail else a.j.digest(raw)
    def check(self):
        self.assertTrue((self.root/a.COMMIT).exists())
        if self.fail_live:raise RuntimeError('fixture live changed')
    def archive(self):return a._archive_commit(self.root,self.prepared,self.journal,self.docs,self.terminal,self.lab,self.retain,self.check)
    def test_exact_documents_and_separate_terminal_archive_before_cleanup(self):
        digest,terminal,intent=self.archive();arch=self.root/a.ARCHIVE
        self.assertEqual(a.j.digest(intent),digest);self.assertEqual(a.j.digest((arch/'terminal-journal.json').read_bytes()),terminal);self.assertEqual(a.j.decode((arch/'terminal-journal.json').read_bytes()).phase,'committed')
        self.assertEqual((self.root/'.env.cnpg').read_bytes(),self.marker);self.assertEqual((self.root/'.env.cluster').read_bytes(),b'VAULT_RUNTIME=k3s\n')
        self.assertEqual((self.root/a.active.NAME).read_bytes(),self.value.encode());self.assertEqual(self.events[-2:],[a.j.JOURNAL_NAME,a.COMMIT]);self.assertFalse(any((self.root/n).exists() for n in (*a.plan.PENDING,a.COMMIT)))
        self.assertEqual((arch/a.j.JOURNAL_NAME).read_bytes(),self.journal.encode())
    def test_independent_retention_failure_never_writes_new_marker(self):
        self.fail=True
        with self.assertRaises(Exception):self.archive()
        self.assertTrue((self.root/a.COMMIT).exists());self.assertFalse((self.root/a.active.NAME).exists());self.assertEqual(self.events,[])
        with self.assertRaises(Exception):self.archive()
    def test_live_drift_after_marker_write_keeps_pending_and_archives(self):
        self.fail_live=True
        with self.assertRaises(RuntimeError):self.archive()
        self.assertTrue((self.root/a.COMMIT).exists());self.assertTrue((self.root/a.active.NAME).exists());self.assertTrue((self.root/a.ARCHIVE/a.j.JOURNAL_NAME).exists());self.assertEqual(self.events,[])
    def test_new_guard_rejects_dangling_marker(self):
        with TemporaryDirectory() as d:
            p=Path(d)/a.COMMIT;p.symlink_to('absent')
            with self.assertRaises(a.j.JournalError):a.j.require_no_pending(Path(d))
            script=Path(__file__).resolve().parents[2]/'scripts/vps/common.sh';proc=subprocess.run(['sh','-c','. "$1"; require_no_pending_nats','sh',str(script)],env={**os.environ,'VAULT_ROOT':d},capture_output=True,timeout=10)
            self.assertNotEqual(proc.returncode,0);self.assertIn(b'NATS transition pending',proc.stderr)
if __name__=='__main__':unittest.main()
