from types import SimpleNamespace
from unittest.mock import patch
import unittest
from scripts.vps import nats_backup_idle_coordinator as c
from tests.ops.test_nats_backup_idle_media import Tests as MediaTests

class Tests(unittest.TestCase):
    def setUp(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.events=[];self.code='f'*64;self.cluster=SimpleNamespace(ROOT=c.ledger.ROOT);self.challenge=c.reopen.edge.real.Challenge('7'*64,'8'*64,'9'*64)
        self.stopped=c.start.Stopped(f.intent,object(),'a'*64,'b'*64,'c'*64,f.h,[],[]);self.candidate=c.base.Candidate('20261229T000000Z','1'*64,'2'*64,'3'*64,'4'*64);self.exposed=c.reopen.Exposed('5'*64,'6'*64)
        (f.stage/'backup-candidate.json').write_bytes(b'candidate');self.pin=c.j.digest(b'candidate');(f.stage/c.base.SIDE).write_bytes(b'ciphertext')
        self.auth=c.auth.Authenticated(c.j.digest(f.intent.encode()),self.pin,self.candidate.checkpoint_sha256,self.candidate.checkpoint_ciphertext_sha256,{},1)
        def patcher(obj,n,**kw):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
        def event(name,value):
            def call(**kwargs):self.events.append(name);return value
            return call
        patcher(c.source,'code_files',return_value=[]);patcher(c.source,'code_digest',return_value=self.code);patcher(c.ledger.entry,'require_lock')
        patcher(c.start,'start',side_effect=event('start',self.stopped));patcher(c.base,'capture',side_effect=event('base',self.candidate));patcher(c.resume,'resume',side_effect=event('resume',object()))
        patcher(c.reopen,'reopen',side_effect=event('reopen',self.exposed));patcher(c.ledger,'read_chain',return_value=(7,self.exposed.phase_sha256,None,None))
        patcher(c.base.receipt,'ciphertext_manifest',return_value=(self.candidate.manifest_sha256,10));patcher(c.media,'_digest_regular',return_value=(self.candidate.checkpoint_ciphertext_sha256,SimpleNamespace(st_size=10)))
        patcher(c.ledger,'_path',return_value=f.stage);(f.stage/c.ledger._phase_name(3)).write_bytes(b'media-phase')
        patcher(c.complete,'complete',side_effect=event('complete',c.complete.Completed(self.candidate.backup_id,'a'*64,'b'*64)))
    def offhost(self,pin,intent,fence,media_phase):
        self.events.append('offhost');self.assertEqual(pin.candidate_sha256,self.pin);self.assertEqual(pin.exposed_sha256,self.exposed.proof_sha256);self.assertEqual(media_phase,c.j.digest(b'media-phase'));return self.auth,'d'*64
    def exercise(self):return c.run(cluster=self.cluster,code_sha256=self.code,challenge=self.challenge,positive_observer=lambda:None,outside_observer=lambda:None,direct_reader=lambda p:None,outside_read=lambda p:None,retain=c.j.digest,offhost_authenticate=self.offhost)
    def test_exact_transaction_order_reopen_before_offhost(self):
        r=self.exercise();self.assertEqual(self.events,['start','base','resume','reopen','offhost','complete']);self.assertTrue(r.backup_authenticated);self.assertFalse(r.restore_verified)
    def test_dump_failure_recovers_only_typed_handle_and_no_offhost(self):
        with patch.object(c.base,'capture',side_effect=OSError('fixture')),self.assertRaises(c.q.QuiesceError):self.exercise()
        self.assertEqual(self.events,['start']);self.assertEqual(self.f.h._producer._state,'resumed');self.assertEqual(len(self.f.f.t.patches),10)
    def test_code_drift_refused_before_any_preflight(self):
        self.code='0'*64
        with self.assertRaises(c.q.QuiesceError):self.exercise()
        self.assertEqual(self.events,[])
    def test_unconfirmed_edge_error_propagates_without_offhost(self):
        err=c.q.QuiesceError('edge may remain exposed',code=c.reopen.edge.CONTAINMENT_UNCONFIRMED)
        with patch.object(c.reopen,'reopen',side_effect=err),self.assertRaisesRegex(c.q.QuiesceError,'edge may remain exposed') as cm:self.exercise()
        self.assertEqual(cm.exception.code,c.reopen.edge.CONTAINMENT_UNCONFIRMED);self.assertEqual(self.events,['start','base','resume'])
if __name__=='__main__':unittest.main()
