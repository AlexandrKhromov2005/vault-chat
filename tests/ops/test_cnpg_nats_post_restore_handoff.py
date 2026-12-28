import json,tempfile,unittest
from pathlib import Path
from scripts.vps import (cnpg_nats_post_restore_handoff as h,cnpg_backup_receipt as b,
    nats_cutover_journal as j,nats_cutover_provider_intent as canonical)
from tests.ops.test_cnpg_nats_post_backup_verify import BackupVerifyTests

class NewHandoffTests(unittest.TestCase):
    def fixture(self,tmp):
        raw,args=BackupVerifyTests().fixture();record=args['record'];root=Path(tmp)/args['backup_id'];root.mkdir(mode=0o700)
        def write(name,data):
            path=root/name;path.write_bytes(data);path.chmod(0o600)
        plain={name:j.digest(name.encode()) for name in h.NAMES.values()}
        receipt=dict(version=1,backup_id=root.name,verified_at=b.timestamp(root.name),manifest_sha256=args['manifest_sha256'],
            archive_bytes=args['archive_bytes'],authenticated_files=list(b.FILES),cnpg_active=True,plaintext_sha256=plain)
        for name in plain:write(name,name.encode())
        receipt_raw=canonical._canonical(receipt);write(h.RECEIPT,receipt_raw);write(h.RUNTIME,record.encode());write(h.CHECKPOINT,raw);write(h.READY,b'1\n')
        pins=dict(record_sha256=j.digest(record.encode()),checkpoint_sha256=args['expected_sha256'],receipt_sha256=j.digest(receipt_raw),attempt_sha256=args['attempt_sha256'])
        return root,pins,record,receipt
    def test_exact_purpose_and_all_independent_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root,pins,record,_=self.fixture(tmp);proof=h.verify_prepared(root,**pins)
            self.assertEqual(proof['source_cluster_uid'],record.cluster_uid);self.assertEqual(proof['artifacts'],7)
            self.assertIs(proof['activation'],False);self.assertIs(proof['restore_verified'],False)
            for k in pins:
                with self.subTest(k=k),self.assertRaises((ValueError,RuntimeError)):h.verify_prepared(root,**dict(pins,**{k:'0'*64}))
            (root/h.READY).unlink()
            with self.assertRaises((ValueError,RuntimeError)):h.verify_prepared(root,**pins)
    def test_forged_receipt_and_plaintext_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root,pins,_,receipt=self.fixture(tmp)
            (root/'chat.dump').write_bytes(b'altered')
            with self.assertRaises((ValueError,RuntimeError)):h.verify_prepared(root,**pins)
            receipt['plaintext_sha256']['chat.dump']=j.digest(b'altered')
            (root/h.RECEIPT).write_bytes(canonical._canonical(receipt))
            with self.assertRaises((ValueError,RuntimeError)):h.verify_prepared(root,**pins)
    def test_unexpected_and_symlink_artifacts_not_eligible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root,pins,_,_=self.fixture(tmp);(root/'COMPLETE').touch()
            with self.assertRaises((ValueError,RuntimeError)):h.verify_prepared(root,**pins)
            (root/'COMPLETE').unlink();(root/'chat.dump').unlink();(root/'chat.dump').symlink_to(root/'auth.dump')
            with self.assertRaises((OSError,ValueError,RuntimeError)):h.verify_prepared(root,**pins)
