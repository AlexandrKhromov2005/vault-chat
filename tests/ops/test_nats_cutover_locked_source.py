import copy
from dataclasses import replace
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import unittest
from unittest.mock import patch, Mock

from scripts.vps import nats_cutover_locked_source as locked, nats_cutover_journal as j
from scripts.vps import nats_cutover_operations as op, nats_quiesce as q
from tests.ops.test_nats_cutover_operations import fixture, stopped, kwargs
from tests.ops.test_nats_backup_watermark import phases, observe


class Tests(unittest.TestCase):
    def setUp(self):
        self.o,self.p,self.ev,old,self.states=fixture()
        self.now=datetime.now(timezone.utc)-timedelta(seconds=5)
        check=observe(self.now)
        self.checkpoint=locked.QuiescedCheckpoint(old.identity.verified_backup_receipt_sha256,
            'f'*64,check.identity,check.watermark)
        self.journal=j.Journal(old.identity).advance('applications_quiesced',self.checkpoint.digest())
        self.root=Path('/not-a-real-cluster')
        self.guard=self.enterContext(patch.object(locked,'_guard'))
        self.write=self.enterContext(patch.object(j,'write_at'))
        self.transport=self.enterContext(patch.object(locked,'SourceTransport')).return_value
        self.sleep=self.enterContext(patch.object(locked.time,'sleep'))
        self.inventory=self.enterContext(patch.object(locked,'_inventory'))
        self.transport.read_broker.side_effect=phases(self.now)

    def invoke(self, journal=None, checkpoint=None):
        return locked.run_source_step(root=self.root,lock_fd=8,
            expected=journal or self.journal,checkpoint=checkpoint or self.checkpoint)

    def data(self,o):
        return self.states,kwargs(o,self.p)

    def test_scale_real_builder_and_postcondition(self):
        self.inventory.side_effect=[self.data(self.o),self.data(self.o),self.data(stopped(self.o))]
        result=self.invoke()
        self.assertEqual(result.phase,'standalone_stopped')
        self.assertEqual(self.transport.read_broker.call_count,3)
        self.assertEqual([x.args for x in self.sleep.call_args_list],[(1.1,),(1.1,)])
        req=self.transport.apply_source.call_args.args[0]
        self.assertEqual(req.body[-1],{'op':'replace','path':'/spec/replicas','value':0})
        self.write.assert_called_once_with(self.root,self.journal,result,lock_fd=8)

    def test_known_terminating_source_pod_is_polled_without_resend(self):
        pod=copy.deepcopy(self.o['pods'][0])
        pod['metadata']['deletionTimestamp']='2026-12-27T00:00:00Z'
        self.transport.read_list.return_value=json.dumps({'apiVersion':'v1','kind':'PodList','items':[pod]})
        error=q.QuiesceError('Pod is terminating',code='invalid_inventory')
        self.inventory.side_effect=[self.data(self.o),self.data(self.o),error,self.data(stopped(self.o))]
        result=self.invoke()
        self.assertEqual(result.phase,'standalone_stopped')
        self.transport.apply_source.assert_called_once();self.write.assert_called_once()

    def test_unrelated_terminating_pod_rejected_after_scale(self):
        pod=copy.deepcopy(self.o['pods'][0])
        pod['metadata']['deletionTimestamp']='2026-12-27T00:00:00Z'
        pod['metadata']['uid']='00000000-0000-0000-0000-000000000999'
        self.transport.read_list.return_value=json.dumps({'apiVersion':'v1','kind':'PodList','items':[pod]})
        self.inventory.side_effect=[self.data(self.o),self.data(self.o),q.QuiesceError('Pod is terminating',code='invalid_inventory')]
        with self.assertRaises(q.QuiesceError):self.invoke()
        self.transport.apply_source.assert_called_once();self.write.assert_not_called()

    def test_exact_delete_order(self):
        old=stopped(self.o);current=self.journal.advance('standalone_stopped','1'*64)
        for key,name,phase in [('statefulsets','nats','standalone_controller_removed'),
                               ('services','nats-metrics','standalone_metrics_removed'),
                               ('services','nats','standalone_resources_removed')]:
            new=copy.deepcopy(old)
            new[key]=[x for x in new[key] if x['metadata']['name']!=name]
            if key=='services':
                new['slices']=[sl for sl in new['slices']
                    if sl['metadata']['labels']['kubernetes.io/service-name']!=name]
            self.inventory.side_effect=[self.data(old),self.data(new)]
            current=self.invoke(current)
            self.assertEqual(current.phase,phase)
            self.assertEqual(self.transport.apply_source.call_args.args[0].method,'DELETE')
            old=new
        self.assertEqual(self.transport.apply_source.call_count,3)

    def test_untrusted_checkpoint_never_reads_or_mutates(self):
        with self.assertRaises(q.QuiesceError):
            self.invoke(checkpoint=replace(self.checkpoint,shutdown_sha256='0'*64))
        self.inventory.assert_not_called();self.transport.apply_source.assert_not_called()
        self.write.assert_not_called()

    def test_changed_watermark_is_rejected(self):
        self.inventory.side_effect=[self.data(self.o)]
        self.transport.read_broker.side_effect=phases(self.now,seq=9)
        with self.assertRaises(q.QuiesceError):self.invoke()
        self.transport.apply_source.assert_not_called();self.write.assert_not_called()

    def test_too_fast_server_observations_rejected_without_mutation(self):
        self.inventory.side_effect=[self.data(self.o)]
        self.transport.read_broker.side_effect=[phases(self.now)[0]]*3
        with self.assertRaises(q.QuiesceError) as caught:self.invoke()
        self.assertEqual(caught.exception.code,'invalid_nats_observation')
        self.transport.apply_source.assert_not_called();self.write.assert_not_called()

    def test_lost_mutation_response_never_retries_or_commits(self):
        self.inventory.side_effect=[self.data(self.o),self.data(self.o)]
        self.transport.apply_source.side_effect=q.QuiesceError('uncertain',code='transport_failed')
        with self.assertRaises(q.QuiesceError):self.invoke()
        self.transport.apply_source.assert_called_once();self.write.assert_not_called()

    def test_interrupted_journal_after_mutation_never_advances(self):
        self.inventory.side_effect=[self.data(self.o),self.data(self.o),self.data(stopped(self.o))]
        self.guard.side_effect=[None,None,q.QuiesceError('journal changed',code='invalid_cutover_action')]
        with self.assertRaises(q.QuiesceError):self.invoke()
        self.transport.apply_source.assert_called_once();self.write.assert_not_called()


class TransportTests(unittest.TestCase):
    def test_allowed_cas_and_delete_do_not_use_generic_apply(self):
        o,p,ev,journal,states=fixture()
        req=op.scale_standalone_to_zero(journal,states,o['statefulsets'][0],**kwargs(o,p))
        with patch.object(locked.SourceTransport,'_cluster'),patch.object(locked.k,'bounded_output') as run:
            t=locked.SourceTransport(journal.identity.cluster_uid)
            t.apply_source(req,timeout=10)
            args=run.call_args.args[0]
            self.assertEqual(args[2:6],['-n','vault-chat','patch','statefulset'])
            self.assertEqual(json.loads(run.call_args.kwargs['data']),req.body)
            for bad in (replace(req,path='/api/v1/namespaces/vault-chat/persistentvolumeclaims/data-nats-0'),
                        replace(req,method='DELETE'),replace(req,body=req.body[:-1])):
                run.reset_mock()
                with self.assertRaises(q.QuiesceError):t.apply_source(bad,timeout=10)
                run.assert_not_called()

    def test_delete_uses_preconditions_and_rejects_storage_path(self):
        o,p,ev,journal,states=fixture();o=stopped(o)
        journal=journal.advance('standalone_stopped','f'*64)
        req=op.delete_standalone_resource(journal,states,kind='StatefulSet',name='nats',
                    observed=o['statefulsets'][0],**kwargs(o,p))
        with patch.object(locked.SourceTransport,'_cluster'),patch.object(locked.k,'bounded_output') as run:
            t=locked.SourceTransport(journal.identity.cluster_uid);t.apply_source(req,timeout=10)
            self.assertIn('--raw='+req.path,run.call_args.args[0])
            self.assertEqual(json.loads(run.call_args.kwargs['data']),req.body)
            run.reset_mock()
            with self.assertRaises(q.QuiesceError):
                t.apply_source(replace(req,path='/api/v1/namespaces/vault-chat/persistentvolumeclaims/data-nats-0'),timeout=10)
            run.assert_not_called()


if __name__=='__main__':unittest.main()
