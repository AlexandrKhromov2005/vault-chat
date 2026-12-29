from dataclasses import asdict,replace
from datetime import datetime,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch,Mock
import unittest
from scripts.vps import cnpg_nats_real_activation_plan as a
from tests.ops.test_cnpg_nats_real_final_exposure_launcher import FinalLauncherTests

class Tests(unittest.TestCase):
    def setUp(self):
        x=FinalLauncherTests();x.setUp();self.addCleanup(x.doCleanups);self.x=x;self.v=x.v;self.pin=x.pin;self.result=x.run_launcher();self.raw=(x.dir/a.terminal.COMPLETION_NAME).read_bytes();self.sha=self.result['completion_sha256'];self.record=self.v.record;self.sp=self.pin.drain_pin.fence_pin.source_pin
        self.lab={'version':1,'kind':'synthetic-idle-operational-acceptance','scope':'synthetic-fixture','deployed_commit':self.record.deployed_commit,'code_sha256':self.sp.code_sha256,
            'full_ci_sha256':'1'*64,'idle_backup_roundtrip_sha256':'2'*64,'idle_abort_recovery_sha256':'3'*64,'idle_fresh_restore_sha256':'4'*64,'actual_idle_backup_verified':True,'actual_abort_recovery_verified':True,'actual_fresh_restore_verified':True,'activation':False,'real_provider_verified':False}
    def test_exact_terminal_and_operational_scope_separate(self):
        doc=a._terminal(self.raw,self.sha,self.pin);self.assertEqual(doc['scope'],'approved-real-provider');raw=a.private._canonical(self.lab)
        self.assertEqual(a.lab_proof(raw,a.j.digest(raw),self.record,self.sp.code_sha256)['scope'],'synthetic-fixture')
        for updates in ({'actual_abort_recovery_verified':False},{'scope':'approved-real-provider'},{'real_provider_verified':True},{'code_sha256':'0'*64}):
            bad=a.private._canonical({**self.lab,**updates})
            with self.assertRaises(Exception):a.lab_proof(bad,a.j.digest(bad),self.record,self.sp.code_sha256)
        bad=a.private._canonical({**doc,'source_exit_verified':False})
        with self.assertRaises(Exception):a._terminal(bad,a.j.digest(bad),self.pin)
    def test_exact_pending_set_and_independent_digest_required(self):
        doc=a._terminal(self.raw,self.sha,self.pin);p=self.pin.drain_pin;fp=p.fence_pin
        expected={n:'a'*64 for n in a.PENDING};expected.update({a.j.JOURNAL_NAME:self.sp.journal_sha256,a.j.COMBINED_INTENT_NAME:fp.intent_sha256,a.j.COMBINED_EDGE_START_ATTEMPT_NAME:fp.start_sha256,a.j.COMBINED_REAL_ACCEPTANCE_NAME:fp.candidate_sha256,
            a.j.REAL_POST_FENCE_ATTEMPT_NAME:p.fence_attempt_sha256,a.j.REAL_POST_FENCE_PROOF_NAME:p.fence_proof_sha256,a.j.REAL_POST_DRAIN_ATTEMPT_NAME:self.pin.drain_attempt_sha256,a.j.REAL_POST_BACKUP_CANDIDATE_NAME:self.pin.backup_candidate_sha256,
            a.f.INTENT:doc['receipts'][a.terminal.KINDS[1]],a.f.START:doc['receipts'][a.terminal.KINDS[2]],a.f.NAME:doc['receipts'][a.terminal.KINDS[4]]})
        with TemporaryDirectory() as d:
            root=Path(d)
            with self.assertRaises(Exception):a._pending(root,self.pin,doc,{**expected,a.j.JOURNAL_NAME:'0'*64})
            for name in a.PENDING:(root/name).write_bytes(b'changed')
            with patch.object(a.private,'_read',return_value=b'changed'),self.assertRaises(Exception):a._pending(root,self.pin,doc,expected)
            (root/a.j.ROLLBACK_INTENT_NAME).symlink_to(root/'missing')
            with patch.object(a.private,'_read') as read,self.assertRaises(Exception):a._pending(root,self.pin,doc,expected)
            read.assert_not_called()
    def test_read_only_plan_rechecks_all_gateways_and_never_activates(self):
        v=self.v;z=v.x;args=dict(v.source);restore={k:None for k in a.f.RESTORE_KEYS};restore['drain_pin']=self.pin.drain_pin
        proof=v.run_verify();data=[{'kind':'ConfigMap','apiVersion':'v1','metadata':{'name':'data-fixture','namespace':'vault-chat'}}];jobs=[{'kind':'Job','apiVersion':'batch/v1','metadata':{'name':'jobs-fixture','namespace':'vault-chat'}}];data_sha=a.render.digest(data);jobs_sha=a.render.digest(jobs);stream='{}';pending={a.j.REAL_POST_BACKUP_CANDIDATE_NAME:z.candidate};lab=a.private._canonical(self.lab)
        ch=a.f.e.Challenge(**self.sp.challenge);outside=lambda:a.f.e.ExternalAcceptance(self.sp.probe_id,datetime.now(timezone.utc),True,200,*asdict(ch).values())
        reads=lambda pod:a.f.c.pair.GatewayRead(pod.uid,datetime.now(timezone.utc),200,*asdict(ch).values())
        with patch.object(a.entry,'require_lock'),patch.object(a.terminal.source,'code_files',return_value=[]),patch.object(a.terminal.source,'code_digest',return_value=self.sp.code_sha256),patch.object(a,'_pending',return_value=pending),patch.object(a.f,'_proven',return_value=proof),patch.object(a.f.e,'_active',return_value=('uid','rv',{})),patch.object(a.f,'_live',return_value={'activation':False}),patch.object(a.f.c,'_inventory',return_value=('inventory',self.x.pods)),patch.object(a.operational,'build',return_value={'apply':{'app':stream},'layer_sha256':{'app':a.j.digest(stream.encode())}}),patch.object(a.combined,'preflight_stream',return_value=({'stream_sha256':a.j.digest(stream.encode())},stream)),patch.object(a.private,'_write') as write:
            prepared=a.inspect(pin=self.pin,terminal_raw=self.raw,terminal_sha256=self.sha,pending_hashes={},operational_lab_raw=lab,operational_lab_sha256=a.j.digest(lab),restore=restore,data=data,jobs=jobs,data_sha256=data_sha,jobs_sha256=jobs_sha,outside_confirm_accepted=outside,gateway_reader=reads,**args)
            self.assertFalse(prepared.activation);self.assertEqual(prepared.profile.runtime,self.record);self.assertEqual(prepared.profile.verified_restore_sha256,self.pin.restore_proof_sha256);write.assert_not_called()
if __name__=='__main__':unittest.main()
