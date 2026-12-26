"""Pure control-flow tests; real age pipeline is separately isolated acceptance."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from scripts.vps import siem_backup_receipt as receipt
from scripts.vps import siem_bundle_capture as capture
from scripts.vps import siem_repository_archive as repository
from scripts.vps import siem_snapshot_api as snapshot
from tests.ops import test_siem_backup_receipt as fixtures

RECIPIENT = 'age1' + 'a' * 58


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)
        self.key = self.root / 'key'
        self.key.write_bytes(b'fake private identity')
        self.key.chmod(0o600)
        f = fixtures.SiemBackupReceiptTests()
        f.setUp()
        self.now = f.now
        self.manifest = f.manifest_text
        obj = f.manifest_obj
        self.cap = snapshot.SnapshotCapture(self.manifest, len(obj['snapshot']['indices']), obj['repository']['location'])
        self.bid = fixtures.BACKUP_ID
        self.files = dict(zip(receipt.BUNDLE_FILES, (b'ciphertext manifest', b'ciphertext repository'), strict=True))
        self.meta = {n: receipt.hash_artifact(v) for n,v in self.files.items()}
        self.summary = repository.ArchiveSummary(20, 12, 100, self.cap.index_count)

    def write(self, root, name):
        with capture._create_file(root, name) as f:
            f.write(self.files[name])

    def run_capture(self, authentication=None):
        if authentication is None:
            authentication = lambda *args: (self.meta, self.summary)
        with patch.object(capture, '_encrypt_manifest', side_effect=lambda root, *_: self.write(root, receipt.BUNDLE_FILES[0])), \
             patch.object(capture, '_encrypt_repository', side_effect=lambda root, *_: self.write(root, receipt.BUNDLE_FILES[1])), \
             patch.object(capture, '_authenticate', side_effect=authentication):
            return capture.export_verified_bundle(self.cap, self.bid, str(self.root), RECIPIENT,
                str(self.key), lambda _: self.fail('unexpected export'), now=self.now)

    def test_receipt_published_last_and_exact(self):
        def auth(*_):
            self.assertFalse((self.root/self.bid/'receipt.json').exists())
            return self.meta, self.summary
        result = self.run_capture(auth)
        self.assertEqual(self.summary, result.archive)
        target = self.root/self.bid
        self.assertEqual(set(p.name for p in target.iterdir()), {*receipt.BUNDLE_FILES, 'receipt.json'})
        text = (target/'receipt.json').read_text()
        self.assertEqual(receipt.sha256_text(text), result.receipt_sha256)
        receipt.verify_receipt(self.manifest, text, self.meta, self.bid, now=self.now)
        with self.assertRaises(capture.CaptureError): self.run_capture()

    def test_failed_authentication_does_not_publish_receipt(self):
        def fail(*_): raise capture.CaptureError('synthetic auth failure')
        with self.assertRaises(capture.CaptureError): self.run_capture(fail)
        self.assertFalse((self.root/self.bid/'receipt.json').exists())

    def test_mismatch_and_insecure_key_fail_before_output(self):
        old = self.cap
        self.cap = snapshot.SnapshotCapture(old.manifest, old.index_count+1, old.repository_location)
        with self.assertRaises(capture.CaptureError): self.run_capture()
        self.assertFalse((self.root/self.bid).exists())
        self.cap = old
        self.key.chmod(0o644)
        with self.assertRaises(ValueError): self.run_capture()
        self.assertFalse((self.root/self.bid).exists())

if __name__ == '__main__': unittest.main()
