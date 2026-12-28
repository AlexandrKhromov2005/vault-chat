import json,unittest
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import nats_combined_backup_receipt as m,nats_backup_watermark as wm,nats_backup_checkpoint as cp,nats_quiesce as q
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture


class CombinedBackupBinding(unittest.TestCase):
    def fixture(self):
        x,_,_,_,_,current=fresh_fixture();journal=x['journal'].advance('ha_clients_staged','d'*64)
        at=datetime(2026,1,1,tzinfo=timezone.utc)
        watermark=wm.Watermark('2026-01-01T00:00:00Z','2026-01-01T00:00:01Z',9,8,8,8,8,8)
        owner=m.final.FinalAuthHandle(SimpleNamespace(topology=q.expected_topology('ha')),
                                      SimpleNamespace(runtime_exit=SimpleNamespace(exit_code=0)))
        before=cp.Capture(owner,current.topology,wm.RoundEvidence(('brokers',),watermark,at,at))
        after=cp.Capture(owner,current.topology,wm.RoundEvidence(('brokers',),watermark,at+timedelta(seconds=150),at+timedelta(seconds=151)))
        args=dict(journal=journal,scope='synthetic-fixture',before=before,after=after,start=at+timedelta(seconds=121),finish=at+timedelta(seconds=149),base_directory=Path('/fixture/20260101T000201Z'),base_receipt_text='authenticated-base-receipt',operation_id='a'*32)
        return args,watermark

    def test_candidate_binds_verified_base_and_does_not_claim_restore_or_activation(self):
        x,w=self.fixture()
        with patch.object(cp,'verify_bracket',return_value=w) as bracket,patch.object(m.base,'_parse_receipt',return_value={'cnpg_active':True,'backup_id':'20260101T000201Z'}),patch.object(m.base,'verify_receipt',return_value=SimpleNamespace(archive_sha256='e'*64,archive_bytes=123)) as base:
            raw=m.bind(**x);v=json.loads(raw);bracket.assert_called_once();base.assert_called_once()
            self.assertEqual(v['watermark']['last'],8);self.assertEqual(v['base_manifest_sha256'],'e'*64)
            self.assertEqual(v['journal'],m.j.digest(x['journal'].encode()));self.assertFalse(v['activation']);self.assertFalse(v['restore_verified'])
            self.assertEqual(v['base_receipt_sha256'],m.j.digest(x['base_receipt_text'].encode()))

    def test_unacknowledged_or_non_cnpg_backup_refused(self):
        x,w=self.fixture()
        with patch.object(cp,'verify_bracket',return_value=replace(w,ack_stream=7)),patch.object(m.base,'verify_receipt') as base:
            with self.assertRaises(q.QuiesceError):m.bind(**x)
            base.assert_not_called()
        with patch.object(cp,'verify_bracket',return_value=w),patch.object(m.base,'_parse_receipt',return_value={'cnpg_active':False}),patch.object(m.base,'verify_receipt') as base:
            with self.assertRaises(q.QuiesceError):m.bind(**x)
            base.assert_not_called()

    def test_unrelated_fresh_base_backup_outside_bracket_refused(self):
        x,w=self.fixture()
        for name in ('20260101T000200Z','20260101T000230Z'):
            with self.subTest(name=name),patch.object(cp,'verify_bracket',return_value=w),patch.object(m.base,'_parse_receipt',return_value={'cnpg_active':True,'backup_id':name}),patch.object(m.base,'verify_receipt') as base:
                with self.assertRaisesRegex(q.QuiesceError,'inside HA checkpoint'):m.bind(**x)
                base.assert_not_called()

    def test_source_receipt_cannot_be_reused_even_if_timestamp_matches(self):
        x,w=self.fixture()
        x['journal']=replace(x['journal'],identity=replace(x['journal'].identity,verified_backup_receipt_sha256=m.j.digest(x['base_receipt_text'].encode())))
        with patch.object(cp,'verify_bracket',return_value=w),patch.object(m.base,'_parse_receipt',return_value={'cnpg_active':True,'backup_id':'20260101T000201Z'}),patch.object(m.base,'verify_receipt') as base:
            with self.assertRaisesRegex(q.QuiesceError,'source receipt'):m.bind(**x)
            base.assert_not_called()
