"""Final exact source exposure contracts in pure fixtures, no VPS or provider IO."""
from dataclasses import replace
from datetime import datetime,timezone
import json
from pathlib import Path
import unittest
from unittest.mock import patch,Mock

from scripts.vps import cnpg_nats_real_final_exposure as x
from tests.ops.test_cnpg_nats_real_post_restore_verify import VerifyRealRestore
from tests.ops.test_nats_cutover_edge_fence import uid

p,j,q=x.private,x.j,x.q
CONTAIN=x._contain


class FinalExposureTests(unittest.TestCase):
    def setUp(self):
        fx=VerifyRealRestore();fx.setUp();self.addCleanup(fx.doCleanups);self.fx=fx;self.args=fx.source
        self.root=Path(self.args['cluster'].ROOT);self.proof=fx.run_verify();self.retained=[];self.patch_seen=False
        keys=('drain_pin','attempt_sha256','candidate_sha256','completion_raw','completion_sha256','stage_raw','stage_sha256',
              'replay_raw','replay_sha256','gateway_reads','recipient_uid','new_message_sha256')
        self.restore={k:fx.args[k] for k in keys};self.restore.update(new_paired_raw=fx.args['paired_raw'],new_paired_sha256=fx.args['paired_sha256'],external_raw=fx.x.f.docs[2])
        sp=self.restore['drain_pin'].fence_pin.source_pin;self.challenge=x.e.Challenge(**sp.challenge)
        edge=self.args['edge_identity'];self.spec=dict(edge.spec,replicas=0)
        self.mock(x.d.locked,'_guard');self.mock(x.v,'inspect',return_value={'activation':False,'edge_opened':False,'proof_sha256':j.digest(self.proof),'proof':self.proof})
        self.mock(x,'_proven',return_value=self.proof);self.mock(x,'_fenced',return_value=x.e.edge.FenceReceipt('1'*64,datetime.now(timezone.utc),x.m.SCOPE,edge.uid,'123','2'*64,self.args['probe_id']))
        self.mock(x.e,'_deployment',return_value=({},edge.uid,'123',self.spec));self.mock(x.e,'_patch',side_effect=self.patch);self.args['cluster'].kubectl=Mock()
        self.mock(x.e,'_active',return_value=('edge','456',dict(self.spec,replicas=1)));self.mock(x,'_live',return_value={'activation':False})
        self.pods=tuple(q.PodIdentity('gateway-test-'+str(n),uid(1000+n)) for n in range(3));self.mock(x.c,'_inventory',return_value=('exact inventory',self.pods))
        self.mock(p,'_read',side_effect=lambda root,name:(root/name).read_bytes());self.mock(p,'_write',side_effect=self.write)
        self.contain=self.mock(x,'_contain',return_value=True)
        self.outside=Mock(side_effect=lambda:x.e.ExternalAcceptance(self.args['probe_id'],datetime.now(timezone.utc),True,200,*x.asdict(self.challenge).values()))
        self.reader=Mock(side_effect=lambda pod:x.c.pair.GatewayRead(pod.uid,datetime.now(timezone.utc),200,*x.asdict(self.challenge).values()))

    def mock(self,obj,name,**kw):
        p=patch.object(obj,name,**kw);v=p.start();self.addCleanup(p.stop);return v
    def write(self,root,name,raw):
        with (root/name).open('xb') as f:f.write(raw)
    def retain(self,kind,raw):self.retained.append((kind,raw));return j.digest(raw)
    def patch(self,*args):
        self.assertTrue((self.root/x.START).exists());self.assertEqual(self.retained[-1][0],'real-final-exposure-start');self.patch_seen=True
        return {}
    def run_expose(self,**changes):
        vals=dict(lock_fd=8,restore=self.restore,retain=self.retain,outside_confirm_accepted=self.outside,gateway_reader=self.reader,**self.args);vals.update(changes)
        return x.expose(**vals)

    def test_exact_restore_then_single_start_and_read_all_gateways(self):
        result=self.run_expose();self.assertTrue(self.patch_seen);self.assertFalse(result['activation']);self.assertFalse(result['data_rollback'])
        self.assertEqual(j.digest((self.root/x.NAME).read_bytes()),result['candidate_sha256'])
        self.assertEqual([k for k,_ in self.retained],['real-final-restored-source-proof','real-final-exposure-intent','real-final-exposure-start','real-final-exposure-external-read','real-final-exposure-candidate'])
        self.assertEqual(self.reader.call_count,3);self.contain.assert_not_called();self.outside.assert_called_once()
        with self.assertRaises(Exception):self.run_expose()
        x.e._patch.assert_called_once()

    def test_synthetic_and_restore_rejection_never_mutate(self):
        with self.assertRaises(q.QuiesceError):self.run_expose(record=replace(self.args['record'],scope='synthetic-fixture'))
        x.v.inspect.side_effect=RuntimeError('proof rejected')
        with self.assertRaises(RuntimeError):self.run_expose()
        x.e._patch.assert_not_called();self.assertEqual(self.retained,[])

    def test_independent_retention_failure_never_start(self):
        def fail(kind,raw):return '0'*64 if kind=='real-final-exposure-start' else self.retain(kind,raw)
        with self.assertRaises(q.QuiesceError):self.run_expose(retain=fail)
        self.assertTrue((self.root/x.START).is_file());x.e._patch.assert_not_called();self.contain.assert_not_called()

    def test_failed_outside_or_gateway_contains_without_candidate(self):
        self.reader.side_effect=lambda pod:x.c.pair.GatewayRead(pod.uid,datetime.now(timezone.utc),200,'0'*64,self.challenge.attachment_sha256,self.challenge.new_message_sha256)
        with self.assertRaises(x.c.CutoverError) as err:self.run_expose()
        self.assertTrue(err.exception.contained);self.contain.assert_called_once();self.assertFalse((self.root/x.NAME).exists())

    def test_ambiguous_patch_contains_and_never_retries(self):
        x.e._patch.side_effect=TimeoutError()
        with self.assertRaises(x.c.CutoverError):self.run_expose()
        x.e._patch.assert_called_once();self.contain.assert_called_once();self.outside.assert_not_called()

    def test_containment_on_exact_zero_does_not_repeat_patch(self):
        with patch.object(x,'_contain_bound') as bound,patch.object(x.m.fresh,'_get',return_value={'spec':{'replicas':0}}), \
             patch.object(x.e,'_wait_local_fence') as wait,patch.object(x.m,'_observe') as observe:
            self.assertTrue(CONTAIN(self.root,self.restore,self.args,self.proof,b'intent',b'start'))
            bound.assert_called();wait.assert_called_once();observe.assert_called_once();x.e._patch.assert_not_called()

    def test_containment_exact_active_patch_and_no_rollback(self):
        def stop_patch(cluster,request,replicas):
            self.assertEqual(replicas,0);self.assertTrue((self.root/x.STOP).is_file());self.assertEqual(request.body[-1]['value'],0)
            return {'metadata':{'generation':10}}
        x.e._patch.side_effect=stop_patch;x.e._deployment.return_value=({},self.args['edge_identity'].uid,'124',dict(self.spec,replicas=1))
        with patch.object(x,'_contain_bound'),patch.object(x.m.fresh,'_get',return_value={'spec':{'replicas':1}}), \
             patch.object(x.e.stop,'_wait_stopped'),patch.object(x.e,'_wait_local_fence'),patch.object(x.m,'_observe'):
            self.assertTrue(CONTAIN(self.root,self.restore,self.args,self.proof,b'intent',b'start'))
            x.e._patch.assert_called_once()
            self.assertFalse(json.loads((self.root/x.STOP).read_bytes())['data_rollback'])
            with self.assertRaises(q.QuiesceError):CONTAIN(self.root,self.restore,self.args,self.proof,b'intent',b'start')
            x.e._patch.assert_called_once()

    def test_all_new_markers_block_ordinary_operation(self):
        for name in (x.INTENT,x.START,x.STOP,x.NAME):
            target=self.root/name;target.symlink_to('absent')
            with self.assertRaises(j.JournalError):j.require_no_pending(self.root)
            target.unlink()
