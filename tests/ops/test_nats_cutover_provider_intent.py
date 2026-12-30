import json,unittest
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import os,fcntl
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture
from scripts.vps import nats_cutover_provider_intent as m,nats_cutover_journal as j,nats_quiesce as q
from tests.ops.test_nats_cutover_provider_proof import ProviderProof
from tests.ops.test_nats_cutover_internal_receipt import InternalReceiptTests


class ProviderIntentTests(unittest.TestCase):
    def args(self):
        challenge,receipt,before,after=ProviderProof().make();_,args=InternalReceiptTests().fixture()
        return dict(journal=args['journal'],receipt=receipt,challenge=challenge,before=before),after
    def test_hash_binds_before_and_exact_receipt(self):
        args,after=self.args();raw=m.intent(**args);result=json.loads(m.accepted(**args,after=after,puback_signal=args['challenge'].signal_id));self.assertEqual(result['intent_sha256'],j.digest(raw));self.assertEqual(result['acceptance']['scope'],'synthetic-fixture')
        bad=dict(args,before=replace(args['before'],mark_count=1))
        with self.assertRaises(q.QuiesceError):m.intent(**bad)
        bad=dict(args,challenge=replace(args['challenge'],started_at=args['before'].observed_at+timedelta(seconds=121)))
        with self.assertRaises(q.QuiesceError):m.intent(**bad)
        with self.assertRaises(q.QuiesceError):m.accepted(**args,after=after,puback_signal='f'*64)
    @unittest.skipUnless(os.geteuid()==0,'root private file test')
    def test_exclusive_intent_partial_proof_and_replay_refusal(self):
        args,after=self.args()
        with TemporaryDirectory() as path,patch.object(m,'_now',return_value=args['challenge'].started_at) as clock:
            root=Path(path);x,*_=fresh_fixture();rows,_=InternalReceiptTests().fixture()
            for name,data in (('.env.cnpg',x['cnpg_marker_raw']),('DEPLOYED_COMMIT',(args['journal'].identity.deployed_commit+'\n').encode()),(j.JOURNAL_NAME,args['journal'].encode()),(j.CLIENT_RESUME_INTENT_NAME,InternalReceiptTests().enc(rows))):
                f=root/name;f.write_bytes(data);f.chmod(0o600)
            fd=os.open(root/'.vps.lock',os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600);self.addCleanup(os.close,fd);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            kw=dict(root=root,lock_fd=fd,**args)
            with self.assertRaises((q.QuiesceError,j.JournalError)):m.begin(**dict(kw,lock_fd=-1))
            self.assertEqual(m.begin(**kw),j.digest(m.intent(**args)))
            with self.assertRaises(q.QuiesceError):m.begin(**kw)
            clock.return_value=after.observed_at
            root.joinpath(j.PROVIDER_INTENT_NAME).chmod(0o644)
            with self.assertRaises(q.QuiesceError):m.complete(**kw,after=after,puback_signal=args['challenge'].signal_id)
            root.joinpath(j.PROVIDER_INTENT_NAME).chmod(0o600)
            proof=m.complete(**kw,after=after,puback_signal=args['challenge'].signal_id)
            self.assertEqual(proof,j.digest(root.joinpath(j.PROVIDER_PROOF_NAME).read_bytes()))
            with self.assertRaises(q.QuiesceError):m.complete(**kw,after=after,puback_signal=args['challenge'].signal_id)
            with self.assertRaises(j.JournalError):j.require_no_pending(root)
