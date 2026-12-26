import json
from pathlib import Path
import tempfile
import unittest
from scripts.vps import cnpg_backup_receipt as receipt

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'20261225T190000Z';self.root.mkdir(mode=0o700)
        for f in receipt.MANIFEST_FILES:(self.root/f).write_bytes((f+'\n').encode())
        (self.root/'COMPLETE').write_text('2\n')
        (self.root/'SHA256SUMS').write_text(''.join(f'{receipt.digest(self.root/f)}  {f}\n' for f in sorted(receipt.MANIFEST_FILES)))
        self.now=receipt.timestamp(self.root.name)+30
        manifest,sizes=receipt.ciphertext_manifest(self.root)
        self.obj={'version':1,'backup_id':self.root.name,'verified_at':self.now,'manifest_sha256':manifest,
                  'archive_bytes':sizes,'authenticated_files':list(receipt.FILES),'cnpg_active':False,'plaintext_sha256':{f:'a'*64 for f in receipt.PLAINTEXT_FILES}}
    def verify(self):
        return receipt.verify_receipt(self.root,json.dumps(self.obj),'a'*32,now=self.now)
    def test_exact_fresh_complete_receipt(self):
        self.assertEqual(self.verify().archive_sha256,self.obj['manifest_sha256'])
    def test_changed_ciphertext_and_missing_calls_refused(self):
        (self.root/'calls.dump.age').write_bytes(b'changed')
        with self.assertRaises(receipt.BackupReceiptError):self.verify()
        (self.root/'calls.dump.age').unlink()
        with self.assertRaises((receipt.BackupReceiptError,OSError)):self.verify()
    def test_stale_incomplete_or_active_receipt_refused(self):
        for key,value in [('verified_at',self.now-4000),('authenticated_files',receipt.FILES[:-1]),('cnpg_active',True)]:
            old=self.obj[key];self.obj[key]=value
            with self.assertRaises(receipt.BackupReceiptError):self.verify()
            self.obj[key]=old

    def test_exact_plaintext_recovery_bound_to_receipt(self):
        for name in receipt.PLAINTEXT_FILES:(self.root/name).write_bytes((name+'-plain').encode())
        self.obj['cnpg_active']=True
        self.obj['plaintext_sha256']={name:receipt.digest(self.root/name) for name in receipt.PLAINTEXT_FILES}
        self.assertTrue(receipt.verify_plaintext_receipt(self.root,json.dumps(self.obj),now=self.now+100000)['cnpg_active'])
        (self.root/'calls.dump').write_bytes(b'different')
        with self.assertRaises(receipt.BackupReceiptError):
            receipt.verify_plaintext_receipt(self.root,json.dumps(self.obj),now=self.now+100000)
