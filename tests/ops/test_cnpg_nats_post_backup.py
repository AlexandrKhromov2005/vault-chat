import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import cnpg_nats_post_backup as m,nats_quiesce as q
from tests.ops.test_cnpg_nats_active_profile import record

class PostBackupTests(unittest.TestCase):
    def test_refuse_real_scope_or_normal_backup_root_before_side_effects(self):
        root=Path('/opt/vault-chat');args=dict(root=root,cluster=SimpleNamespace(ROOT=root),record=record(),journal=None,
            marker_raw=b'fixture',source=[],ha=[],stage_root=Path('/root/fixture-backup'),backend=None,handle=None,
            guard=lambda:None,attempt_sha256='1'*64)
        with patch.object(m.active,'parse_active_profile') as parse:
            for changes in (dict(record=record(scope='approved-real-provider')),dict(stage_root=m.base.NORMAL_ROOT),
                            dict(stage_root=m.base.NORMAL_ROOT/'nested'),dict(stage_root=root/'nested'),dict(stage_root=root),
                            dict(attempt_sha256='not-a-hash')):
                with self.subTest(changes=changes),self.assertRaises(q.QuiesceError):m.capture(**dict(args,**changes))
            parse.assert_not_called()
    def test_reject_drain_only_attempt_before_capturing(self):
        root=Path('/opt/vault-chat');value=record();profile=SimpleNamespace(postgres_image='pg',operator_image='op',storage_profile='s',nats_profile='standalone')
        raw=m.private._canonical(dict(operation='clean-drain-proof',scope=value.scope,runtime_identity_sha256=m.j.digest(value.encode()),activation=False,data_rollback=False))
        args=dict(root=root,cluster=SimpleNamespace(ROOT=root),record=value,journal=None,marker_raw=b'fixture',source=[],ha=[],
                  stage_root=Path('/root/fixture-backup'),backend=None,handle=None,guard=lambda:None,attempt_sha256=m.j.digest(raw))
        with patch.object(m.active,'parse_active_profile',return_value=profile),patch.object(m.active,'parse_stage_only_profile'),patch.object(m.target,'TargetTransport'),patch.object(m.entry,'require_lock'),patch.object(m.base,'_private_dir'),patch.object(m.private,'_read',return_value=raw),patch.object(m.cp,'capture') as capture:
            with self.assertRaises(q.QuiesceError):m.capture(**args)
            capture.assert_not_called()
