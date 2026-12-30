"""Coordinator contracts with isolated fake source and trusted observer; no VPS IO."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace

from scripts.vps import cnpg_nats_real_cutover as c
from tests.ops.test_cnpg_nats_real_migration import RealMigrationTests
from tests.ops.test_nats_cutover_edge_fence import uid

CONTAIN=c._contain


class RealCutoverTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.root=Path(d.name)
        self.args,_,_=RealMigrationTests().fixture(self.root)
        self.challenge=c.e.Challenge('a'*64,'b'*64,'c'*64);self.challenge_sha=c.e._challenge(self.challenge)
        self.pods=tuple(c.q.PodIdentity('gateway-new-'+str(n),uid(1000+n)) for n in range(3))
        self.intent=b'real-intent';self.attempt=b'real-start';self.retained=[];self.actual_patched=False
        self.mock(c.m.entry,'require_lock')
        self.mock(c.private,'_read',side_effect=lambda root,name:(root/name).read_bytes())
        self.mock(c.private,'_write',side_effect=self.write)
        self.mock(c.m,'begin',side_effect=self.begin)
        self.mock(c.e,'start',side_effect=self.start)
        self.mock(c.e,'accept',side_effect=self.accept)
        self.mock(c,'_inventory',return_value=('exact inventory',self.pods))
        self.mock(c.e,'_active');self.mock(c.e,'_attempt');self.contain=self.mock(c,'_contain',return_value=True)
        self.reader=Mock(side_effect=self.read)

    def mock(self,obj,name,**kwargs):
        p=patch.object(obj,name,**kwargs);v=p.start();self.addCleanup(p.stop);return v
    def write(self,root,name,raw):
        with (root/name).open('xb') as f:f.write(raw)
    def begin(self,**args):self.write(self.root,c.j.COMBINED_INTENT_NAME,self.intent);return c.j.digest(self.intent)
    def retain(self,kind,raw):
        self.retained.append((kind,raw));return c.j.digest(raw)
    def start(self,*,intent_sha256,challenge,retain_attempt,**args):
        self.assertEqual(self.retained,[('real-source-intent',self.intent)])
        self.write(self.root,c.e.START,self.attempt)
        digest=retain_attempt(self.attempt);self.actual_patched=True
        return {'attempt_sha256':digest,'activation':False}
    def accept(self,*,intent_sha256,attempt_sha256,challenge,outside_acceptance,**args):
        self.assertTrue(self.actual_patched);self.assertEqual(outside_acceptance(), 'outside')
        return c.private._canonical({'version':1,'kind':'real-source-edge-external-acceptance','scope':c.m.SCOPE,
                'cluster_uid':args['record'].cluster_uid,'intent_sha256':intent_sha256,'attempt_sha256':attempt_sha256,
                'proof':dict(probe_id=args['probe_id'],observed_at=datetime.now(timezone.utc),tls_validated=True,ready_http=200,
                             **c.asdict(challenge)), 'activation':False,'restore_verified':False})
    def read(self,pod):
        return c.pair.GatewayRead(pod.uid,datetime.now(timezone.utc),200,self.challenge.old_message_sha256,
                                         self.challenge.attachment_sha256,self.challenge.new_message_sha256)
    def run_cutover(self,**overrides):
        values=dict(challenge=self.challenge,challenge_sha256=self.challenge_sha,retain=self.retain,
            outside_acceptance=lambda:'outside',gateway_reader=self.reader,**self.args);values.update(overrides)
        return c.execute(**values)

    def test_exact_coordinator_retains_receipt_no_activation(self):
        value=self.run_cutover();self.assertEqual(value['status'],'real-source-cutover-accepted-candidate')
        self.assertEqual(c.j.digest((self.root/c.NAME).read_bytes()),value['candidate_sha256'])
        self.assertEqual([x[0] for x in self.retained],['real-source-intent','real-source-edge-start',
                                                    'real-source-external-acceptance','real-source-cutover-candidate'])
        self.assertEqual([x.args[0] for x in self.reader.call_args_list],list(self.pods))
        self.assertFalse(value['activation']);self.assertFalse(value['backup_verified']);self.contain.assert_not_called()
        self.assertEqual({x.name for x in self.root.iterdir()},{c.j.COMBINED_INTENT_NAME,c.e.START,c.NAME})
        with self.assertRaises(c.q.QuiesceError):self.run_cutover()
        c.e.start.assert_called_once()

    def test_retention_failure_before_patch_never_mutates(self):
        def fail(kind,raw):
            if kind=='real-source-edge-start':return '0'*64
            return self.retain(kind,raw)
        with self.assertRaises(c.q.QuiesceError):self.run_cutover(retain=fail)
        self.assertFalse(self.actual_patched);self.contain.assert_not_called();c.e.accept.assert_not_called()

    def test_ambiguous_start_after_retention_contains(self):
        def uncertain(**args):self.start(**args);raise TimeoutError()
        c.e.start.side_effect=uncertain
        with self.assertRaises(c.CutoverError) as err:self.run_cutover()
        self.assertTrue(err.exception.contained);self.contain.assert_called_once();c.e.accept.assert_not_called()
        self.assertEqual(self.contain.call_args.args[2],c.j.digest(self.attempt))

    def test_failed_or_mismatched_gateway_read_contains(self):
        self.reader.side_effect=lambda pod:c.pair.GatewayRead(pod.uid,datetime.now(timezone.utc),200,'0'*64,
                                                              self.challenge.attachment_sha256,self.challenge.new_message_sha256)
        with self.assertRaises(c.CutoverError) as err:self.run_cutover()
        self.assertTrue(err.exception.contained);self.contain.assert_called_once();self.assertFalse((self.root/c.NAME).exists())

    def test_stale_read_and_failed_containment_need_reconciliation(self):
        self.reader.side_effect=lambda pod:c.pair.GatewayRead(pod.uid,datetime.now(timezone.utc)-timedelta(minutes=1),200,
                  self.challenge.old_message_sha256,self.challenge.attachment_sha256,self.challenge.new_message_sha256)
        self.contain.side_effect=TimeoutError()
        with self.assertRaises(c.CutoverError) as err:self.run_cutover()
        self.assertFalse(err.exception.contained);self.contain.assert_called_once();self.assertFalse((self.root/c.NAME).exists())

    def test_inventory_changed_never_publishes_candidate(self):
        c._inventory.side_effect=[('before',self.pods),('changed',self.pods)]
        with self.assertRaises(c.CutoverError):self.run_cutover()
        self.contain.assert_called_once();self.assertFalse((self.root/c.NAME).exists())

    def test_containment_observes_zero_without_repeating_patch(self):
        with patch.object(c.m.fresh,'_get',return_value={'spec':{'replicas':0}}), \
             patch.object(c.e,'_deployment') as deployment,patch.object(c.e,'_wait_local_fence') as wait, \
             patch.object(c.m,'_observe') as fence,patch.object(c.e,'contain') as stop:
            self.assertTrue(CONTAIN(self.args,'d'*64,'e'*64,self.challenge))
            deployment.assert_called_once_with(self.args,0);wait.assert_called_once();fence.assert_called_once();stop.assert_not_called()

    def test_containment_one_exact_active_compare_and_swap(self):
        with patch.object(c.m.fresh,'_get',return_value={'spec':{'replicas':1}}), \
             patch.object(c.e,'_deployment') as deployment,patch.object(c.e,'contain',return_value={
                 'status':'real-source-edge-contained','data_rollback':False,'activation':False}) as stop:
            self.assertTrue(CONTAIN(self.args,'d'*64,'e'*64,self.challenge))
            deployment.assert_called_once_with(self.args,1);stop.assert_called_once()

    def test_pending_marker_blocks_ordinary_operations(self):
        self.write(self.root,c.NAME,b'candidate')
        with self.assertRaises(c.j.JournalError):c.j.require_no_pending(self.root)
        with self.assertRaises(c.q.QuiesceError):self.run_cutover()
        c.m.begin.assert_not_called()


if __name__=='__main__':unittest.main()
