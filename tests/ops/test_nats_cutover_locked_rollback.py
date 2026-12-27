"""Empty-target reverse executor keeps all claims and never restarts clients."""
import copy,json,os,tempfile,unittest,uuid
from dataclasses import replace
from unittest.mock import patch,Mock
from pathlib import Path

from scripts.vps import nats_cutover_locked_rollback as reverse,nats_cutover_operations as op
from scripts.vps import nats_cutover_locked_source as locked,nats_cutover_journal as j
from scripts.vps import nats_quiesce as q
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture
from tests.ops.test_nats_cutover_target_create import listing


class Transport(unittest.TestCase):
    def test_scale_and_delete_cas_only_exact_target(self):
        uid=str(uuid.UUID(int=42));path='/apis/apps/v1/namespaces/vault-chat/statefulsets/nats-ha-a'
        req=op.Request('PATCH',path,[{'op':'test','path':'/metadata/uid','value':uid},
         {'op':'test','path':'/metadata/resourceVersion','value':'21'},
         {'op':'test','path':'/spec/replicas','value':1},{'op':'replace','path':'/spec/replicas','value':0}])
        with patch.object(reverse.ReverseTransport,'_cluster'),patch.object(reverse.k,'bounded_output') as run:
            t=reverse.ReverseTransport(str(uuid.UUID(int=2)));run.return_value=b'{}'
            t.scale_zero(req,timeout=10);self.assertEqual(json.loads(run.call_args.kwargs['data']),req.body)
            for bad in (replace(req,path=path.removesuffix('nats-ha-a')+'nats'),replace(req,body=req.body[:-1])):
                run.reset_mock()
                with self.assertRaises(q.QuiesceError):t.scale_zero(bad,timeout=10)
                run.assert_not_called()
            delete=op.Request('DELETE',path,{'apiVersion':'v1','kind':'DeleteOptions',
                'preconditions':{'uid':uid,'resourceVersion':'21'},'propagationPolicy':'Foreground'})
            t.delete_target(('StatefulSet','nats-ha-a',q.NAMESPACE),delete,timeout=10)
            run.reset_mock()
            with self.assertRaises(q.QuiesceError):
                t.delete_target(('PersistentVolumeClaim','data-nats-ha-a-0',q.NAMESPACE),delete,timeout=10)
            run.assert_not_called()

    def test_reset_requires_exact_last_replica_env_and_zero(self):
        uid=str(uuid.UUID(int=42));env=[{'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'}]
        req=op.Request('PATCH',reverse.auth.AUTH_PATH,[
            {'op':'test','path':'/metadata/uid','value':uid},{'op':'test','path':'/metadata/resourceVersion','value':'21'},
            {'op':'test','path':'/spec/replicas','value':0},{'op':'test','path':'/spec/template/spec/containers/0/name','value':'auth'},
            {'op':'test','path':'/spec/template/spec/containers/0/env','value':env},
            {'op':'remove','path':'/spec/template/spec/containers/0/env/0'}])
        with patch.object(reverse.ReverseTransport,'_cluster'),patch.object(reverse.k,'bounded_output') as run:
            t=reverse.ReverseTransport(str(uuid.UUID(int=2)));run.return_value=b'{}'
            t.reset_auth(req,timeout=10)
            bad=copy.deepcopy(req.body);bad[2]['value']=1;run.reset_mock()
            with self.assertRaises(q.QuiesceError):t.reset_auth(replace(req,body=bad),timeout=10)
            run.assert_not_called()


class Execution(unittest.TestCase):
    def execute(self, lost=False):
        x,raw,rounds,now,fresh,current=fresh_fixture();prev=x['journal']
        journal=prev.advance('ha_clients_staged','d'*64)
        old=x['observed'];staged=copy.deepcopy(old);reverse.render.env(staged).append({'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'})
        evidence={'auth_uid':staged['metadata']['uid'],'auth_spec':j.digest(locked.canonical(staged['spec']))}
        plan=op._reviewed_combined_plan(journal.identity,cluster_uid=x['cluster_uid'],deployed_commit=x['deployed_commit'],
                       cnpg_marker_raw=x['cnpg_marker_raw'],profile=x['profile'],data=x['data'],source=x['source'],target=x['target'],jobs=x['jobs'])
        planned=reverse.auth._planned(reverse.render.objects(plan['app']['items']))
        created={key:str(uuid.UUID(int=500+i)) for i,key in enumerate(planned)}
        objs={key:copy.deepcopy(req.body) for key,req in planned.items()}
        for key,obj in objs.items():obj['metadata'].update(uid=created[key],resourceVersion='21')
        # The real target receipt binds controller UIDs; fake transport is
        # intentionally only testing orchestration order and no-resend.
        pods={b.pod:({}, {}, b.pod_uid) for b in current.topology.brokers}
        t=Mock();t.dryrun_declared.side_effect=lambda body,**kw:copy.deepcopy(body)
        t.auth.side_effect=[staged,staged,old]
        t.reset_auth.return_value=old
        counts=[]
        def scale(req,**kw):
            name=req.path.rsplit('/',1)[1];counts.append(name);pods.pop(name+'-0',None)
            if lost:raise q.QuiesceError('uncertain scale',code='transport_failed')
            return {'metadata':{'uid':req.body[0]['value']},'spec':{'replicas':0}}
        t.scale_zero.side_effect=scale
        def delete(key,request,**kw):objs.pop(key)
        t.delete_target.side_effect=delete;t.get_target.return_value=None
        def snapshot(*a,**kw):return x['states'],{**raw,'slices':listing()},objs,pods
        counter=iter(range(27));t.monitor.side_effect=lambda identity,endpoint,**kw:rounds[next(counter)//9][identity.pod][endpoint]
        with tempfile.TemporaryFile() as output:
            fd=os.dup(output.fileno())
            with patch.object(reverse.locked,'_guard'),patch.object(reverse.os.path,'lexists',return_value=False),patch.object(reverse.entry,'secure_read',return_value=x['cnpg_marker_raw']),patch.object(reverse.auth,'_target_intent',return_value=('f'*64,created,x['target_ready_receipt'],(('name','uid','1'),))),patch.object(reverse,'_auth_receipt',return_value=('a'*64,evidence)),patch.object(reverse,'ReverseTransport',return_value=t),patch.object(reverse.target,'_tls_material',return_value={}),patch.object(reverse.target,'_secret_receipt',return_value=(('name','uid','1'),)),patch.object(reverse.auth,'_actual',return_value=(x['states'],raw,current)),patch.object(reverse,'_rollback_base',side_effect=snapshot),patch.object(reverse,'_await_scale'),patch.object(reverse,'_root_intent',return_value=fd),patch.object(reverse.j,'write_at') as write,patch.object(reverse.time,'sleep'),patch.object(reverse,'datetime') as clock:
                clock.now.return_value=now
                args={key:x[key] for key in ('profile','data','source','jobs')}
                if lost:
                    with self.assertRaises(q.QuiesceError):reverse.reverse_empty_target(root=Path('/not-real'),lock_fd=8,expected=journal,target_render=x['target'],**args)
                    self.assertEqual(len(counts),1);t.delete_target.assert_not_called()
                else:
                    pending,receipt=reverse.reverse_empty_target(root=Path('/not-real'),lock_fd=8,expected=journal,target_render=x['target'],**args)
                    self.assertEqual(pending.phase,'rollback_pending');self.assertEqual(len(receipt),64)
                    self.assertEqual(len(counts),3);self.assertEqual(t.delete_target.call_count,10)
                write.assert_called_once();self.assertEqual(write.call_args.args[2].phase,'rollback_pending')
            output.seek(0)
            records=[json.loads(line) for line in output.read().splitlines()]
        self.assertEqual(records[0]['attempt'],'restore-auth-source-spec')
        if lost:self.assertEqual(records[-1]['attempt'][0],'scale')
        else:self.assertIn('target_removed',records[-1])

    def test_complete_target_teardown_preserves_pending_checkpoint(self):self.execute()
    def test_uncertain_scale_never_resent(self):self.execute(lost=True)


if __name__=='__main__':unittest.main()
