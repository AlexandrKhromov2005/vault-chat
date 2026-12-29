"""Pure synthetic schema fixtures, never actual real provider acceptance."""
from dataclasses import asdict,replace
from datetime import datetime,timedelta,timezone
import json
from unittest import TestCase
from unittest.mock import patch,Mock

from scripts.vps import cnpg_nats_real_post_restore_verify as v
from tests.ops.test_cnpg_nats_post_drain_launcher import DrainLauncherTests
from tests.ops.test_nats_combined_paired_receipt import PairedReceiptTests
from tests.ops.test_nats_cutover_edge_fence import uid

j,p,q=v.j,v.private,v.q


class VerifyRealRestore(TestCase):
    def setUp(self):
        x=DrainLauncherTests();x.setUp();self.addCleanup(x.doCleanups);self.x=x
        source=x.f.fixture.args;self.source=source;self.record=source['record'];self.journal=x.journal
        original=json.loads(source['paired_raw']);checkpoint=x.cp['checkpoint_sha256'];now=datetime.now(timezone.utc)
        fixture=PairedReceiptTests().fixture(gateway_count=3);new_target=uid(30000);recipient=uid(30001)
        stores=[{**a,'uid':uid(30100+n),'volume_uid':uid(30200+n),'volume':'new-independent-pv-'+str(n)} for n,a in enumerate(original['active_stores'])]
        stage=json.loads(fixture['stage_raw']);stage.update(scope=v.m.SCOPE,backup_id=x.base['backup_id'],journal_sha256=j.digest(self.journal.encode()),checkpoint_sha256=checkpoint,
            base_manifest_sha256=x.base['manifest_sha256'],source_cluster_uid=self.record.cluster_uid,source_commit=self.record.deployed_commit,target_cluster_uid=new_target,active_stores=stores)
        replay=json.loads(fixture['replay_raw']);replay.update(scope=v.m.SCOPE,journal_sha256=j.digest(self.journal.encode()),checkpoint_sha256=checkpoint,cluster_uid=new_target,recipient_uid=recipient)
        sp=x.pin.fence_pin.source_pin;message='d'*64
        reads=tuple(v.pair.GatewayRead(uid(30300+n),now,200,sp.challenge['new_message_sha256'],sp.challenge['attachment_sha256'],message) for n in range(3))
        self.stage,self.replay=stage,replay
        sr,rr=p._canonical(stage),p._canonical(replay)
        paired={**original,'scope':v.m.SCOPE,'checkpoint_sha256':checkpoint,'stage_sha256':j.digest(sr),'replay_sha256':j.digest(rr),
                'target_cluster_uid':new_target,'active_stores':stores,'gateway_evidence_sha256':j.digest(p._canonical([asdict(r) for r in reads])),
                'observed_at':now}
        pr=p._canonical(paired);self.paired=paired
        terminal={'version':1,'kind':'independent-real-post-drain-completion','scope':v.m.SCOPE,'cluster_uid':sp.cluster_uid,'operation_id':x.pin.operation_id,
            'journal_sha256':j.digest(self.journal.encode()),'fence_proof_sha256':x.pin.fence_proof_sha256,'drain_attempt_sha256':j.digest(x.attempt),
            'source_exit_verified':True,'source_hashes_verified':True,'artifacts_verified':True,'result':{'status':'real-source-post-authenticated-backup-candidate',
                'candidate_sha256':j.digest(x.candidate),'backup_id':x.base['backup_id'],'checkpoint_sha256':checkpoint,'applications_resumed':True,
                'activation':False,'restore_verified':False,'data_rollback':False}}
        self.terminal=terminal;tr=p._canonical(terminal)
        self.args=dict(record=self.record,journal=self.journal,drain_pin=x.pin,attempt_raw=x.attempt,attempt_sha256=j.digest(x.attempt),
            candidate_raw=x.candidate,candidate_sha256=j.digest(x.candidate),completion_raw=tr,completion_sha256=j.digest(tr),
            original_pair_raw=source['paired_raw'],original_pair_sha256=source['paired_sha256'],stage_raw=sr,stage_sha256=j.digest(sr),
            replay_raw=rr,replay_sha256=j.digest(rr),paired_raw=pr,paired_sha256=j.digest(pr),gateway_reads=reads,recipient_uid=recipient,
            new_message_sha256=message,now=now)

    def run_verify(self,**changes):return v.verify(**{**self.args,**changes})

    def components(self,stage=None,replay=None,paired=None):
        s=p._canonical(stage or self.stage);r=p._canonical(replay or self.replay);doc={**(paired or self.paired),'stage_sha256':j.digest(s),'replay_sha256':j.digest(r)}
        a=p._canonical(doc);return dict(stage_raw=s,stage_sha256=j.digest(s),replay_raw=r,replay_sha256=j.digest(r),paired_raw=a,paired_sha256=j.digest(a))

    def test_exact_fresh_restore_proof_no_activation(self):
        doc=json.loads(self.run_verify());self.assertEqual(doc['kind'],'real-source-new-fresh-restore-read-only-proof')
        self.assertFalse(doc['activation']);self.assertFalse(doc['edge_opened']);self.assertEqual(doc['completion_sha256'],self.args['completion_sha256'])
        # Durable independent target observation may be older than a local API
        # scrape; local source and edge freshness are enforced by inspect().
        self.assertEqual(self.run_verify(now=self.args['now']+timedelta(minutes=10)),self.run_verify())

    def test_reject_synthetic_wrong_manifest_and_nonfresh_target(self):
        for change in (dict(stage={**self.stage,'scope':'synthetic-fixture'}),dict(stage={**self.stage,'base_manifest_sha256':'0'*64}),
                       dict(stage={**self.stage,'target_cluster_uid':self.record.cluster_uid}),
                       dict(stage={**self.stage,'active_stores':json.loads(self.source['paired_raw'])['active_stores']},paired={**self.paired,'active_stores':json.loads(self.source['paired_raw'])['active_stores']})):
            with self.subTest(change=change),self.assertRaises(Exception):self.run_verify(**self.components(**change))

    def test_provider_and_recipient_strict(self):
        for change in ({'old_provider_calls':1},{'new_provider_calls':2},{'new_mark_count':0},{'provider_http_200':False},{'scope':'synthetic-fixture'},
                       {'recipient_uid':uid(50000)},{'device_delivery':True}):
            with self.subTest(change=change),self.assertRaises(Exception):self.run_verify(**self.components(replay={**self.replay,**change}))
        with self.assertRaises(Exception):self.run_verify(recipient_uid=uid(50001))

    def test_wrong_canary_omitted_gateway_and_stale(self):
        reads=self.args['gateway_reads'];wrong=(replace(reads[0],restored_message_sha256=self.x.pin.fence_pin.source_pin.challenge['old_message_sha256']),*reads[1:])
        for chosen in (reads[:2],wrong,(reads[0],reads[0],reads[2])):
            changed={**self.paired,'gateway_evidence_sha256':j.digest(p._canonical([asdict(r) for r in chosen]))}
            with self.assertRaises(Exception):self.run_verify(**self.components(paired=changed),gateway_reads=chosen)
        with self.assertRaises(Exception):self.run_verify(now=self.args['now']+timedelta(hours=2))

    def test_candidate_only_or_fake_terminal_cannot_qualify(self):
        for change in ({'source_exit_verified':False},{'artifacts_verified':False},{'source_hashes_verified':1},
                       {'result':{**self.terminal['result'],'applications_resumed':False}}):
            raw=p._canonical({**self.terminal,**change})
            with self.assertRaises(Exception):self.run_verify(completion_raw=raw,completion_sha256=j.digest(raw))
        with self.assertRaises(Exception):self.run_verify(completion_sha256=self.args['candidate_sha256'])

    def test_source_inspect_is_read_only_and_brackets_exact_fence(self):
        x=self.x;doc=v.drain.fence.e.edge.FenceReceipt('1'*64,self.args['now'],v.m.SCOPE,self.source['edge_identity'].uid,'123','2'*64,self.source['probe_id'])
        keys=('attempt_sha256','candidate_sha256','completion_raw','completion_sha256','stage_raw','stage_sha256','replay_raw','replay_sha256','gateway_reads','recipient_uid','new_message_sha256')
        vals={k:self.args[k] for k in keys};vals.update(lock_fd=8,drain_pin=x.pin,new_paired_raw=self.args['paired_raw'],new_paired_sha256=self.args['paired_sha256'],external_raw=x.f.docs[2])
        vals.update(self.source)
        def read(root,name):return x.attempt if name==v.drain.ATTEMPT else x.candidate
        with patch.object(v.drain.locked,'_guard'),patch.object(v.private,'_read',side_effect=read),patch.object(v.private,'_write') as write, \
             patch.object(v.drain.fence,'require_fenced',return_value=doc) as fence, \
             patch.object(v.drain.runtime,'verify_paired_runtime',return_value={'activation':False,'identity_sha256':j.digest(self.record.encode())}) as live:
            result=v.inspect(**vals);self.assertFalse(result['activation']);self.assertFalse(result['edge_opened']);self.assertEqual(fence.call_count,2);live.assert_called_once();write.assert_not_called()
            with self.assertRaises(Exception):v.inspect(**{**vals,'record':replace(self.record,scope='synthetic-fixture')})
            self.assertEqual(fence.call_count,2)
