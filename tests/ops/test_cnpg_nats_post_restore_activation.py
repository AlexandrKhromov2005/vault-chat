import tempfile,unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from unittest.mock import patch
from scripts.vps import cnpg_nats_post_restore_activation as a,nats_cutover_journal as j,nats_quiesce as q
from tests.ops.test_cnpg_nats_post_restore_pair import NewPairTests
from tests.ops.test_cnpg_nats_active_profile import record,REPLICAS

class NewActivationTests(unittest.TestCase):
    def test_external_acceptance_exact_and_distinct(self):
        proof,stage,_=NewPairTests().fixture();_,_,ap=a.pair.receipts(**proof);doc=dict(version=1,kind='new-post-restore-external-acceptance',scope=stage.scope,cluster_uid=stage.target_uid,stage_sha256='1'*64,attempt_sha256='2'*64,app_sha256=proof['app_sha256'],attachment_sha256=ap['restored_attachment_sha256'],external_accepted_message_sha256=ap['external_accepted_message_sha256'],restored_new_message_sha256=ap['new_message_sha256'],new_external_message_sha256='3'*64,ready_http=200,activation=False)
        def check(d):
            raw=a.private._canonical(d);return a._external(raw,j.digest(raw),stage=stage,attempt_sha='2'*64,edge_stage_sha='1'*64,ap=ap,app_sha=proof['app_sha256'])
        self.assertEqual(check(doc),doc)
        for k,v in [('ready_http',True),('activation',True),('cluster_uid','other'),('stage_sha256','0'*64),('new_external_message_sha256',ap['new_message_sha256']),('attachment_sha256','0'*64),('scope','approved-real-provider')]:
            with self.subTest(field=k),self.assertRaises(q.QuiesceError):check(dict(doc,**{k:v}))
    def test_active_pair_never_claims_edge_fenced(self):
        from tests.ops.test_cnpg_nats_post_restore_edge import NewRestoredEdgeTests
        previous=NewRestoredEdgeTests().pair();current=dict(previous,kind='post-containment-recovery-paired-active-read-only',edge_fenced=False,live_gateway_evidence_sha256='b'*64)
        raw=a.private._canonical(previous);digest=j.digest(raw)
        self.assertEqual(a._same_active_pair(raw,digest,a.private._canonical(current)),current)
        for bad in (dict(current,edge_fenced=True),dict(current,kind=previous['kind']),dict(current,target_cluster_uid='other')):
            with self.assertRaises(q.QuiesceError):a._same_active_pair(raw,digest,a.private._canonical(bad))
    def test_all_current_gateway_reads_fresh_and_correct(self):
        now=datetime.now(timezone.utc);p={'ready_gateway_uids':['a','b','c']};e={'new_external_message_sha256':'1'*64};reads=tuple(a.ExternalRead(uid,now,'1'*64) for uid in p['ready_gateway_uids']);a._check_reads(reads,p,e,now)
        for bad in (reads[:-1],(a.ExternalRead('a',now-timedelta(seconds=31),'1'*64),*reads[1:]),(a.ExternalRead('a',now,'2'*64),*reads[1:])):
            with self.assertRaises(q.QuiesceError):a._check_reads(bad,p,e,now)
    def test_durable_archive_and_interrupted_marker_write(self):
        marker=b'cnpg fixture';v=a.profile.CombinedProfile(record(marker=j.digest(marker)),'2'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'6'*64);docs={n:n.encode()+b'\n' for n in a.PENDING};external=b'external acceptance\n'
        write=a.private._write
        for fail in (True,False):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d)
                for n,b in docs.items():write(root,n,b)
                def writer(r,n,b):
                    if fail and r==root and n==a.MARKERS[1]:raise OSError('injected crash')
                    write(r,n,b)
                with patch.object(a.entry,'require_lock'),patch.object(a.private,'_read',side_effect=lambda r,n,*args:(r/n).read_bytes()),patch.object(a.private,'_write',side_effect=writer):
                    if fail:
                        with self.assertRaises(OSError):a._archive_commit(root,marker,v,docs,external)
                        self.assertTrue(all((root/n).read_bytes()==b for n,b in docs.items()));self.assertTrue((root/j.COMBINED_INTENT_NAME).exists())
                        with self.assertRaises(q.QuiesceError):a._archive_commit(root,marker,v,docs,external)
                    else:
                        a._archive_commit(root,marker,v,docs,external);self.assertEqual((root/a.MARKERS[2]).read_bytes(),v.encode());self.assertTrue(all(not (root/n).exists() for n in (*a.PENDING,j.COMBINED_INTENT_NAME)))
                    self.assertTrue(all((root/a.ARCHIVE/n).read_bytes()==b for n,b in docs.items()));self.assertEqual((root/a.ARCHIVE/'external-acceptance.json').read_bytes(),external)
