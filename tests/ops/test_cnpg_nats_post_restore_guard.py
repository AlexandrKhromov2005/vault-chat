import json,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import cnpg_nats_post_restore_guard as g,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_cnpg_nats_post_restore_pair import NewPairTests

class NewPendingGuardTests(unittest.TestCase):
    def test_exact_new_intent_and_no_old_or_active_marker(self):
        proof,stage,_=NewPairTests().fixture();doc=json.loads(proof['stage_raw']);pins={k:proof[k] for k in ('record_sha256','checkpoint_sha256','receipt_sha256','attempt_sha256')}
        p=dict(version=1,kind='post-containment-fresh-recovery-intent',scope=stage.scope,
            source_cluster_uid=doc['source_cluster_uid'],target_cluster_uid=stage.target_uid,operation_id='1'*32,
            backup_id=doc['backup_id'],**pins,activation=False,restore_verified=False)
        raw=g.canonical._canonical(p);doc['intent_sha256']=j.digest(raw);stage_raw=g.canonical._canonical(doc)
        profile=SimpleNamespace(postgres_image='pg',operator_image='operator',storage_profile='retained',nats_profile='standalone')
        pending=SimpleNamespace(**vars(profile),operation_id=p['operation_id'],phase='restore',as_dict=lambda:dict(operation_id=p['operation_id'],phase='restore'))
        with tempfile.TemporaryDirectory() as d,patch.object(g.entry,'require_lock'),patch.object(g.entry,'secure_read',return_value=raw),patch.object(g.activation,'read_transition_journal',return_value=pending):
            root=Path(d);self.assertEqual(json.loads(g._pending(root,stage,stage_raw,profile,proof))['intent_sha256'],j.digest(raw))
            for name in ('.env.cnpg','.env.cluster','.env.nats_ha',j.JOURNAL_NAME,j.ROLLBACK_INTENT_NAME,j.COMBINED_INTENT_NAME):
                f=root/name;f.symlink_to(root/'absent')
                with self.subTest(name=name),self.assertRaises(q.QuiesceError):g._pending(root,stage,stage_raw,profile,proof)
                f.unlink()
            with self.assertRaises(q.QuiesceError):g._pending(root,stage,stage_raw,profile,dict(proof,checkpoint_sha256='0'*64))
            pending.phase='operator'
            with self.assertRaises(q.QuiesceError):g._pending(root,stage,stage_raw,profile,proof)
