import unittest
from dataclasses import replace
from scripts.vps import nats_cutover_checkpoint as ck,nats_cutover_locked_source as l,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_nats_cutover_operations import fixture
from tests.ops.test_nats_backup_watermark import observe


class Tests(unittest.TestCase):
    def test_exact_canonical_checkpoint(self):
        old=fixture()[3];r=observe()
        c=l.QuiescedCheckpoint(old.identity.verified_backup_receipt_sha256,'a'*64,r.identity,r.watermark)
        jr=j.Journal(old.identity).advance('applications_quiesced',c.digest())
        raw=ck.encode(jr,c);self.assertEqual(ck.decode(raw,jr),c)
        for bad in (raw[:-1],raw.replace(b'"version":1',b'"version":1,"version":1'),raw.replace(b'"last":8',b'"last":9')):
            with self.assertRaises((q.QuiesceError,ValueError)):ck.decode(bad,jr)
        with self.assertRaises(q.QuiesceError):ck.encode(jr,replace(c,shutdown_sha256='0'*64))
        self.assertEqual(ck.decode(raw,jr.advance('standalone_stopped','f'*64)),c)


if __name__=='__main__':unittest.main()
