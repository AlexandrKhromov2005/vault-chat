import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from scripts.vps import siem_backup_receipt as receipt,siem_bundle_offsite as offsite,siem_bundle_verify as verify,siem_repository_archive as repository
from tests.ops import test_siem_backup_receipt as fixtures

class FakeTransfer:
    def __init__(self):self.remote={};self.bad_read=None;self.calls=[]
    def list_names(self,dest):return {name[len(dest)+1:] for name in self.remote if name.startswith(dest+'/')}
    def copy_immutable(self,local,remote):
        data=local.read();self.calls.append(('copy',remote))
        assert self.remote.setdefault(remote,data)==data
    def read_digest(self,remote,*,max_bytes):
        data=self.remote[remote];assert len(data)<=max_bytes
        return len(data),hashlib.sha256(data).hexdigest() if not remote.endswith(self.bad_read or '/never') else '0'*64
    def write_marker_immutable(self,remote,text):self.calls.append(('marker',remote));assert self.remote.setdefault(remote,text)==text

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        f=fixtures.SiemBackupReceiptTests();f.setUp();self.bid=fixtures.BACKUP_ID;self.now=f.now;self.remote='backup:/vault-chat';self.dest=offsite.scoped_destination(self.remote,self.bid)
        raw=dict(zip(receipt.BUNDLE_FILES,(b'fake manifest ciphertext',b'fake repository ciphertext'),strict=True))
        meta={name:receipt.hash_artifact(data) for name,data in raw.items()};text=receipt.build_receipt(f.manifest_text,meta,f.verified_at);raw['receipt.json']=text.encode()
        for name,data in raw.items():p=self.root/name;p.write_bytes(data);p.chmod(0o600)
        checked=receipt.verify_receipt(f.manifest_text,text,meta,self.bid,now=self.now)
        self.verified=verify.VerifiedBundle(checked,repository.ArchiveSummary(20,12,100,2),receipt.sha256_text(text));self.transfer=FakeTransfer()
    def publish(self):
        with patch.object(verify,'verify_private_bundle',return_value=self.verified):return offsite.publish_verified_bundle(str(self.root),'unused',self.bid,self.remote,self.transfer,now=self.now)
    def test_exact_offsite_and_marker_last_idempotent(self):
        a=self.publish();self.assertEqual(a.files,3);self.assertEqual(self.transfer.calls[-1],('marker',self.dest+'/COMPLETE'));self.assertEqual((self.root/'COMPLETE').read_bytes(),self.transfer.remote[self.dest+'/COMPLETE']);self.assertEqual(self.publish(),a)
    def test_failed_remote_digest_no_marker(self):
        self.transfer.bad_read='siem-repository.tar.gz.age'
        with self.assertRaises(offsite.OffsiteError):self.publish()
        self.assertNotIn(self.dest+'/COMPLETE',self.transfer.remote);self.assertFalse((self.root/'COMPLETE').exists())
    def test_wrong_remote_completion_readback_no_local_marker(self):
        self.transfer.bad_read='COMPLETE'
        with self.assertRaises(offsite.OffsiteError):self.publish()
        self.assertFalse((self.root/'COMPLETE').exists())
    def test_unexpected_remote_or_changed_receipt_refused(self):
        self.transfer.remote[self.dest+'/extra']=b'no'
        with self.assertRaises(offsite.OffsiteError):self.publish()
        self.assertFalse(self.transfer.calls);self.transfer.remote.clear()
        (self.root/'receipt.json').write_text('{}')
        with self.assertRaises(offsite.OffsiteError):self.publish()
        self.assertFalse(self.transfer.calls)
    def test_scope(self):
        for remote in ['backup:../evil','backup:/x/../y','backup://wrong','/tmp','backup:','backup:/']:
            with self.assertRaises(offsite.OffsiteError):offsite.scoped_destination(remote,self.bid)

if __name__=='__main__':unittest.main()
