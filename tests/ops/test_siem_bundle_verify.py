import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from scripts.vps import siem_backup_receipt as receipt
from scripts.vps import siem_bundle_verify as v
from tests.ops import test_siem_backup_receipt as receipt_fixtures
BACKUP_ID = receipt_fixtures.BACKUP_ID
from tests.ops.test_siem_repository_archive import fixture, UUID


class FakeProcess:
    def __init__(self, value, code=0): self.stdout=io.BytesIO(value); self.code=code
    def poll(self): return self.code
    def wait(self, timeout=None): return self.code
    def kill(self): self.code=-9


class FakeTimer:
    def cancel(self): pass


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        f=receipt_fixtures.SiemBackupReceiptTests();f.setUp()
        f.manifest_obj['snapshot']['uuid']=UUID
        f.manifest_obj['snapshot']['indices']=['vault-siem-2026.12.24']
        f.manifest_obj['snapshot']['shards']={'total':1,'successful':1,'failed':0}
        self.manifest=receipt.canonical_json(f.manifest_obj)
        self.now=f.now; self.key=self.root/'key';self.key.write_bytes(b'local fake private identity');self.key.chmod(0o600)
        artifacts={'siem-manifest.json.age':b'fake manifest ciphertext','siem-repository.tar.gz.age':b'fake archive ciphertext'}
        metadata={name:receipt.hash_artifact(data) for name,data in artifacts.items()}
        artifacts['receipt.json']=receipt.build_receipt(self.manifest,metadata,f.verified_at).encode()
        for name,data in artifacts.items():
            p=self.root/name;p.write_bytes(data);p.chmod(0o600)

    def verify(self, code=0):
        processes=[(FakeProcess(self.manifest.encode()),FakeTimer()),(FakeProcess(fixture(),code),FakeTimer())]
        with patch.object(v,'_age',side_effect=processes):
            return v.verify_private_bundle(str(self.root),str(self.key),BACKUP_ID,now=self.now)

    def test_exact_verified_receipt_and_complete_age(self):
        result=self.verify(); self.assertEqual(result.archive.index_count,1)
        with self.assertRaises(v.BundleVerificationError): self.verify(code=1)

    def test_ciphertext_modified_rejected(self):
        p=self.root/'siem-repository.tar.gz.age'; p.write_bytes(b'wrong ciphertext')
        with self.assertRaises(receipt.SiemBackupReceiptError): self.verify()

    def test_permissions_links_and_symlinks_refused_before_age(self):
        p=self.root/'siem-repository.tar.gz.age'; p.chmod(0o644)
        with self.assertRaises(v.BundleVerificationError): self.verify()
        p.chmod(0o600); moved=self.root/'other'; p.rename(moved); p.symlink_to(moved)
        with self.assertRaises(v.BundleVerificationError): self.verify()
        p.unlink(); p.hardlink_to(moved)
        with self.assertRaises(v.BundleVerificationError): self.verify()

    def test_key_symlink_refused(self):
        target=self.root/'other-key'; self.key.rename(target); self.key.symlink_to(target)
        with self.assertRaises(v.BundleVerificationError): self.verify()

if __name__=='__main__': unittest.main()
