"""Contract tests with fake cluster/independent TLS observer; no live provider IO."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

from scripts.vps import (
    cnpg_nats_real_migration as m, cnpg_nats_runtime_identity as identity,
    nats_cutover_journal as j, nats_cutover_storage as storage,
    nats_combined_paired_receipt as pair, nats_quiesce as q,
)
from tests.ops.test_nats_combined_paired_receipt import PairedReceiptTests
from tests.ops.test_nats_cutover_edge_fence import EdgeFenceTests, uid


class RealMigrationTests(unittest.TestCase):
    def fixture(self, root):
        # Pure test data ONLY: no mock receipt is usable in the real executor.
        x = PairedReceiptTests().fixture(gateway_count=3)
        doc = json.loads(pair.bind(**x))
        doc['scope'] = m.SCOPE
        raw = m.private._canonical(doc)
        journal = x['journal']
        i = journal.identity
        recovered = tuple(identity._decode_store(v) for v in doc['active_stores'])
        migrated = tuple(replace(v, uid=uid(19000+n), volume_uid=uid(19100+n),
                                 volume='source-pv-'+str(n)) for n, v in enumerate(recovered))
        old = storage.RetainedClaim(storage.OLD, i.standalone_pvc_uid,
                                   i.standalone_volume, i.standalone_volume_uid)
        record = identity.RuntimeIdentity(1, identity.KIND, m.SCOPE, 'migration',
            i.cluster_uid, i.deployed_commit, i.cnpg_marker_sha256, i.standalone_render_sha256,
            i.ha_render_sha256, x['checkpoint_sha256'], j.digest(raw), migrated, old)
        _, y, _ = EdgeFenceTests().fixture()
        edge_id = replace(y['identity'], journal_sha256=j.digest(journal.encode()))
        cluster = SimpleNamespace(ROOT=root, kubectl=None, run=Mock(return_value=''))
        args = dict(cluster=cluster, record=record, journal=journal, marker_raw=b'marker',
                    source=[], ha=[], paired_raw=raw, paired_sha256=j.digest(raw),
                    edge_identity=edge_id, probe_id='b'*64,
                    outside_observer=lambda: m.OutsideFence('b'*64, datetime.now(timezone.utc), False))
        report = dict(status='paired-runtime-read-only-preflight', paired_sha256=j.digest(raw),
            identity_sha256=j.digest(record.encode()), scope=m.SCOPE, broker_count=3,
            retained_original=old.pvc, activation=False, restore_verified=False)
        return args, report, y

    def test_real_source_uses_scaled_zero_edge_not_empty_namespace(self):
        with tempfile.TemporaryDirectory() as name:
            args, report, y = self.fixture(Path(name))
            coturn = {'apiVersion':'v1','kind':'Pod','metadata':{'namespace':m.edge.EDGE,
               'name':'coturn-still-running','uid':uid(19300),'labels':{'app':'coturn'}}}
            y['pods']['items'].append(coturn)
            def get(cluster, kind, *names, **kwargs):
                if kind == 'deployment':
                    self.assertEqual(names, ('haproxy',))
                    return y['observed']
                if kind == 'services':
                    self.assertEqual(names, ('-A',))
                    return y['services']
                if kind == 'pods':
                    return y['pods']
                self.fail('unexpected live query')
            with patch.object(m.entry,'require_lock'), patch.object(m.intent,'_pending',return_value=b'pending'), \
                 patch.object(m.edge_intent,'require_bound',return_value='d'*64), \
                 patch.object(m.edge_intent,'require_attempt',return_value='e'*64), \
                 patch.object(m.runtime,'verify_paired_runtime',return_value=report) as live, \
                 patch.object(m.fresh,'_get',side_effect=get), \
                 patch.object(m.private,'_write') as writer, patch.object(m.private,'_read') as reader:
                reader.side_effect = lambda *a: writer.call_args.args[2]
                digest = m.begin(**args)
                live.assert_called_once()
                raw = writer.call_args.args[2]
                self.assertEqual(j.digest(raw), digest)
                doc = json.loads(raw)
                self.assertEqual(doc['kind'], m.KIND)
                self.assertFalse(doc['activation'])
                self.assertEqual(doc['edge_attempt_sha256'], 'e'*64)
                self.assertEqual(doc['scope'], m.SCOPE)
                self.assertEqual(m.require_bound(expected_sha256=digest, **args)['intent_sha256'], digest)
                self.assertEqual(live.call_count, 2)
                with self.assertRaises(q.QuiesceError):
                    m.require_bound(expected_sha256='0'*64, **args)
                writer.assert_called_once()

    def test_reject_wrong_scope_in_place_proof_and_rollback_before_io(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            args, _, _ = self.fixture(root)
            with patch.object(m.entry,'require_lock'),patch.object(m.intent,'_pending',return_value=b'pending'), \
                 patch.object(m,'_observe') as live,patch.object(m.private,'_write') as writer:
                with self.assertRaises(q.QuiesceError): m.begin(**dict(args,record=replace(args['record'],scope='synthetic-fixture')))
                with self.assertRaises(q.QuiesceError): m.begin(**dict(args,paired_sha256='0'*64))
                (root/j.ROLLBACK_INTENT_NAME).symlink_to(root/'missing')
                with self.assertRaises(q.QuiesceError): m.begin(**args)
                live.assert_not_called(); writer.assert_not_called()

    def test_reject_reachable_or_stale_outside_even_when_local_zero(self):
        with tempfile.TemporaryDirectory() as name:
            args, _, y = self.fixture(Path(name))
            def get(cluster, kind, *names, **kwargs):
                return {'deployment':y['observed'],'services':y['services'],'pods':y['pods']}[kind]
            with patch.object(m.entry,'require_lock'),patch.object(m.intent,'_pending',return_value=b'pending'), \
                 patch.object(m.edge_intent,'require_bound',return_value='d'*64), \
                 patch.object(m.edge_intent,'require_attempt',return_value='e'*64), \
                 patch.object(m.fresh,'_get',side_effect=get), \
                 patch.object(m.runtime,'verify_paired_runtime') as live,patch.object(m.private,'_write') as writer:
                for outside in (m.OutsideFence('b'*64,datetime.now(timezone.utc),True),
                        m.OutsideFence('b'*64,datetime.now(timezone.utc)-timedelta(minutes=1),False),
                        m.OutsideFence('c'*64,datetime.now(timezone.utc),False)):
                    with self.assertRaises(q.QuiesceError):
                        m.begin(**dict(args,outside_observer=lambda:outside))
                live.assert_not_called(); writer.assert_not_called()

    def test_unqualified_fresh_entry_rejects_migration(self):
        with tempfile.TemporaryDirectory() as name:
            args, _, _ = self.fixture(Path(name))
            keys = ('cluster','record','journal','marker_raw','source','ha','paired_raw','paired_sha256')
            with patch.object(m.intent.entry,'require_lock'),patch.object(m.intent.fresh,'_edge_and_apps_zero') as live:
                with self.assertRaises(q.QuiesceError):
                    m.intent.begin(scope=m.SCOPE, **{k:args[k] for k in keys})
                live.assert_not_called()
