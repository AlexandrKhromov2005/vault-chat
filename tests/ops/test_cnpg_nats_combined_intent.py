import os,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import cnpg_nats_combined_intent as m,nats_combined_paired_receipt as pair,cnpg_nats_runtime_identity as identity,nats_cutover_journal as j,nats_quiesce as q
from tests.ops import test_nats_combined_paired_receipt as fixtures

class CombinedCommitIntentTests(unittest.TestCase):
    def setup_args(self,root):
        x=fixtures.PairedReceiptTests().fixture(gateway_count=3);raw=pair.bind(**x);digest=j.digest(raw)
        record=identity.bind(journal=x['journal'],scope=x['scope'],origin='fresh-recovery',cluster_uid=x['target_uid'],checkpoint_sha256=x['checkpoint_sha256'],recovery_receipt_sha256=digest,observation=x['storage'])
        return dict(cluster=SimpleNamespace(ROOT=root,kubectl=None),record=record,journal=x['journal'],marker_raw=b'marker',source=[],ha=[],scope=x['scope'],paired_raw=raw,paired_sha256=digest)
    def report(self,args):
        return dict(status='paired-runtime-read-only-preflight',paired_sha256=args['paired_sha256'],identity_sha256=j.digest(args['record'].encode()),scope=args['scope'],broker_count=3,retained_original=None,activation=False,restore_verified=False)
    def test_persist_only_after_live_and_fence(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);args=self.setup_args(root);p=root/j.COMBINED_INTENT_NAME
            with patch.object(m.entry,'require_lock'),patch.object(m,'_pending',return_value=b'pending') as pending,patch.object(m.fresh,'_edge_and_apps_zero') as edge,patch.object(m.runtime,'verify_paired_runtime',return_value=self.report(args)) as live:
                # Actual file write; root check simulated only for non-root developer tests.
                if os.geteuid()!=0:self.skipTest('private root-only file creator exercised in mapped root CI')
                digest=m.begin(**args);self.assertEqual(j.digest(p.read_bytes()),digest);self.assertEqual(p.stat().st_mode&0o777,0o600);self.assertEqual(edge.call_count,2);live.assert_called_once()
                bound={k:v for k,v in args.items() if k not in ('cluster','source','ha')};bound.update(root=root,expected_sha256=digest)
                self.assertFalse(m.require_bound(**bound)['activation'])
                with self.assertRaises(q.QuiesceError):m.begin(**args)
                with self.assertRaises(q.QuiesceError):m.require_bound(**dict(bound,scope='approved-real-provider'))
                with self.assertRaises(q.QuiesceError):m.require_bound(**dict(bound,expected_sha256='0'*64))
                p.chmod(0o644)
                with self.assertRaises(q.QuiesceError):m.require_bound(**bound)
                p.chmod(0o600)
                pending.return_value=b'changed'
                with self.assertRaises(q.QuiesceError):m.require_bound(**bound)
                with self.assertRaises(j.JournalError):j.require_no_pending(root)
    def test_failed_live_or_changed_pending_never_writes(self):
        if os.geteuid()!=0:self.skipTest('root-only intent guard')
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);args=self.setup_args(root)
            with patch.object(m.entry,'require_lock'),patch.object(m,'_pending',return_value=b'pending') as pending,patch.object(m.fresh,'_edge_and_apps_zero'),patch.object(m.runtime,'verify_paired_runtime',side_effect=q.QuiesceError('bad',code='bad')) as live,patch.object(m.private,'_write') as writer:
                with self.assertRaises(q.QuiesceError):m.begin(**args)
                writer.assert_not_called();live.side_effect=None;live.return_value=self.report(args);pending.side_effect=[b'pending',b'changed']
                with self.assertRaises(q.QuiesceError):m.begin(**args)
                writer.assert_not_called();self.assertFalse((root/j.COMBINED_INTENT_NAME).exists())
    def test_actual_pending_contract_binds_both_fresh_documents(self):
        from dataclasses import replace
        from scripts.vps import cnpg_activation as activation
        from tests.ops.test_cnpg_nats_runtime_identity import RuntimeIdentityTests
        record,args,journal=RuntimeIdentityTests().fixture();profile=m.active.parse_active_profile(args['marker_raw'])
        pending=activation.TransitionJournal(operation_id='a'*32,phase='restore',**profile.as_dict())
        with tempfile.TemporaryDirectory() as name,patch.object(m.entry,'require_lock'),patch.object(m.runtime,'_pending_runtime',return_value=(b'exact intent',pending)) as actual:
            root=Path(name);get=lambda:m._pending(root,record,journal,args['marker_raw']);initial=get();self.assertIsInstance(initial,bytes)
            actual.return_value=(b'changed intent',pending);self.assertNotEqual(get(),initial)
            actual.return_value=(b'exact intent',replace(pending,operation_id='b'*32));self.assertNotEqual(get(),initial)
            actual.return_value=b'not a fresh pair'
            with self.assertRaises(q.QuiesceError):get()

    def test_dangling_intent_blocks_ordinary_operations(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);(root/j.COMBINED_INTENT_NAME).symlink_to(root/'absent')
            with self.assertRaises(j.JournalError):j.require_no_pending(root)
