"""Actual inherited descriptor exercise on temporary local files, no cluster."""
import fcntl,os,tempfile,unittest
from pathlib import Path
from scripts.vps import nats_cutover_locked_backup as m,nats_quiesce as q

@unittest.skipUnless(os.geteuid()==0,'run in disposable user namespace')
class LockedBackupDescriptorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.root.chmod(0o700);self.backups=self.root/'backups';self.backups.mkdir(mode=0o700)
        self.lock=self.root/'.vps.lock';self.fd=os.open(self.lock,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600);self.addCleanup(os.close,self.fd)
        fcntl.flock(self.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        script=self.root/'scripts/vps/backup.sh';script.parent.mkdir(parents=True)
        script.write_text("""#!/bin/sh
set -eu
test "$VAULT_LOCK_HELD" = 1
python3 - <<'PY_CHILD'
import fcntl,os
from pathlib import Path
root=Path(os.environ['VAULT_ROOT']);held=os.fstat(8);named=(root/'.vps.lock').stat()
assert (held.st_dev,held.st_ino)==(named.st_dev,named.st_ino)
fcntl.flock(8,fcntl.LOCK_EX|fcntl.LOCK_NB)
other=os.open(root/'.vps.lock',os.O_RDWR)
try:
 try:fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
 except BlockingIOError:pass
 else:raise AssertionError('lock not held')
finally:os.close(other)
out=Path(os.environ['VAULT_BACKUP_ROOT'])/'20261227T000000Z';out.mkdir(mode=0o700)
fd=os.open(out/'COMPLETE',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,'wb') as f:f.write(b'2\\n')
PY_CHILD
""");script.chmod(0o700)
    def test_inherited_descriptor_is_same_and_parent_still_holds(self):
        m._backup_root(self.backups)
        m._run(self.root,self.fd,self.backups,10)
        self.assertEqual(m._completed(self.backups,set()).name,'20261227T000000Z')
        other=os.open(self.lock,os.O_RDWR)
        try:
            with self.assertRaises(BlockingIOError):fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
        finally:os.close(other)
    def test_wrong_descriptor_and_incomplete_result_refused(self):
        bad=os.open(self.root/'wrong',os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
        try:
            with self.assertRaises(q.QuiesceError):m._run(self.root,bad,self.backups,10)
        finally:os.close(bad)
        self.assertEqual(list(self.backups.iterdir()),[])
        out=self.backups/'20261227T000000Z';out.mkdir(mode=0o700)
        with self.assertRaises((q.QuiesceError,ValueError,OSError)):m._completed(self.backups,set())

if __name__=='__main__':unittest.main()
