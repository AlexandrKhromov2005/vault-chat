"""Real marker boot routes only to existing-only observations; no mutation."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import os
import tempfile
import unittest
from unittest.mock import patch,Mock

from scripts.vps import cnpg_nats_active_entry as e
from tests.ops.test_cnpg_nats_active_profile import record,REPLICAS

class ActiveUpTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.root=Path(d.name)
        self.value=e.active.CombinedProfile(record('approved-real-provider'),'2'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'6'*64)
        self.cluster=SimpleNamespace(ROOT=self.root,MANIFESTS=self.root/'manifests',EDGE='vault-chat-edge',compose_project=Mock(return_value='vault-chat'),
              marker_present=Mock(return_value=True),configured_preview=Mock(return_value=None),push_enabled=Mock(return_value=True),
              environment=Mock(return_value={'VAULT_IMAGE_TAG':'fixture'}),kubectl=Mock(),render=Mock(),wait_system=Mock(),ready=Mock(),
              apply=Mock(),data_layer=Mock(),application_layer=Mock(),edge_layer=Mock())
        self.mock(e,'ROOT',new=self.root);self.mock(e.entry,'require_lock');self.mock(e.entry,'verify_image_revisions');self.mock(e.active,'read',return_value=self.value)
        self.mock(e.db,'_render_layer',side_effect=lambda name,**kw:[name]);self.result={'status':'combined-operational-existing-preflight','activation_performed':False,'marker_sha256':e.j.digest(self.value.encode()),'checked':{}}
        self.mock(e.plan,'preflight_existing',return_value=self.result);self.mock(e.active,'guard',return_value={**self.result,'broker_count':3})

    def mock(self,obj,name,**kw):
        p=patch.object(obj,name,**kw);v=p.start();self.addCleanup(p.stop);return v
    def test_exact_read_only_up_waits_existing_and_dry_runs(self):
        self.assertEqual(e.verify_existing(self.cluster),self.result)
        self.cluster.wait_system.assert_called_once();self.cluster.ready.assert_called_once_with({'VAULT_IMAGE_TAG':'fixture'})
        e.plan.preflight_existing.assert_called_once_with(cluster=self.cluster,scope='approved-real-provider',data=['data'],jobs=['jobs'],source=['source'],ha=['ha'])
        e.entry.verify_image_revisions.assert_called_once_with(self.cluster,'fixture',self.value.runtime.deployed_commit)
        for call in self.cluster.kubectl.call_args_list:
            self.assertIn(call.args[0],('wait','rollout'));self.assertNotIn('restart',call.args)
        for name in ('apply','data_layer','application_layer','edge_layer'):getattr(self.cluster,name).assert_not_called()
    def test_synthetic_and_pending_fail_before_live_queries(self):
        e.active.read.return_value=replace(self.value,runtime=replace(self.value.runtime,scope='synthetic-fixture'))
        with self.assertRaises(Exception):e.verify_existing(self.cluster)
        e.active.read.side_effect=e.j.JournalError('pending')
        with self.assertRaises(e.j.JournalError):e.verify_existing(self.cluster)
        self.cluster.wait_system.assert_not_called();self.cluster.configured_preview.assert_not_called();self.cluster.kubectl.assert_not_called()
    def test_override_and_failed_wait_do_not_apply(self):
        with patch.dict(os.environ,{'VAULT_EDGE_ADDRESS':'127.0.0.1:444'}):
            with self.assertRaises(Exception):e.verify_existing(self.cluster)
        self.cluster.kubectl.side_effect=RuntimeError('missing live object')
        with self.assertRaises(RuntimeError):e.verify_existing(self.cluster)
        e.plan.preflight_existing.assert_not_called();self.cluster.apply.assert_not_called()
    def test_dryrun_or_revision_drift_never_claims_up(self):
        e.entry.verify_image_revisions.side_effect=RuntimeError('revision')
        with self.assertRaises(RuntimeError):e.verify_existing(self.cluster)
        self.cluster.kubectl.assert_not_called()
        e.entry.verify_image_revisions.side_effect=None;e.plan.preflight_existing.side_effect=RuntimeError('missing object')
        with self.assertRaises(RuntimeError):e.verify_existing(self.cluster)
        self.cluster.ready.assert_not_called();self.cluster.apply.assert_not_called()
    def test_final_guard_rejects_lost_broker(self):
        e.active.guard.return_value={**self.result,'broker_count':2}
        with self.assertRaises(Exception):e.verify_existing(self.cluster)
        self.cluster.apply.assert_not_called()

if __name__=='__main__':unittest.main()
