"""Locked internal resume: exact durable scope, no retries after unknown CAS."""
import copy,os,tempfile,unittest,uuid
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock,patch
from scripts.vps import nats_cutover_locked_resume as r,nats_cutover_resume_plan as p,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_nats_cutover_resume_plan import ResumePlan
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture


class Transport(unittest.TestCase):
    def test_exact_internal_patch_only(self):
        jr,reviewed,defaults,observed,states=ResumePlan().fixture()
        req=p.next_internal_request(journal=jr,reviewed=reviewed,defaults=defaults,observed=observed,states=states,resumed=())
        identity=next(x for x in jr.identity.deployments if x.name=='auth')
        with patch.object(r.ResumeTransport,'_cluster'),patch.object(r.k,'bounded_output') as run:
            t=r.ResumeTransport(jr.identity.cluster_uid);run.return_value=b'{}'
            t.resume_internal(req,identity,timeout=10);self.assertEqual(run.call_count,1)
            for bad in (replace(req,path=p.PATH+'gateway'),replace(req,body=req.body[:-1]),replace(req,body=[*req.body[:-1],{'op':'replace','path':'/spec/replicas','value':99}])):
                run.reset_mock()
                with self.assertRaises(q.QuiesceError):t.resume_internal(bad,identity,timeout=10)
                run.assert_not_called()


class Run(unittest.TestCase):
    def execute(self,lost=False):
        x,raw,rounds,now,fresh,current=fresh_fixture();jr,reviewed,defaults,observed,states=ResumePlan().fixture()
        cp=Mock();cp.digest.return_value='b'*64
        combined=r.op._reviewed_combined_plan(jr.identity,cluster_uid=jr.identity.cluster_uid,deployed_commit=jr.identity.deployed_commit,
                       cnpg_marker_raw=x['cnpg_marker_raw'],profile=x['profile'],data=x['data'],source=x['source'],target=x['target'],jobs=x['jobs'])
        planned=r.auth._planned(r.render.objects(combined['app']['items']));created={k:str(uuid.UUID(int=800+n)) for n,k in enumerate(planned)}
        auth_evidence={'auth_spec':j.digest(r.locked.canonical(defaults['auth']))}
        t=Mock();t.dryrun_declared.side_effect=lambda body,**kw:copy.deepcopy(body);t.dryrun_app.side_effect=lambda body,**kw:copy.deepcopy(defaults[body['metadata']['name']]);t.monitor.side_effect=[None]*27
        mutated=[]
        def resume(req,identity,**kw):
            mutated.append(identity.name)
            if lost:raise q.QuiesceError('uncertain CAS',code='transport_failed')
            name=identity.name;observed[name]['spec']['replicas']=identity.replicas
            states[:]=[replace(s,replicas=identity.replicas,pods=tuple(q.PodIdentity(f'{name}-new-{i}',str(uuid.UUID(int=2000+100*len(mutated)+i))) for i in range(identity.replicas))) if s.name==name else s for s in states]
            return copy.deepcopy(observed[name])
        t.resume_internal.side_effect=resume
        with tempfile.TemporaryFile() as output,ExitStack() as stack:
            patches=((r.locked,'_guard',None),(r.os.path,'lexists',False),(r.checkpoint,'read',cp),(r.entry,'secure_read',x['cnpg_marker_raw']),
                     (r.auth,'_target_intent',('e'*64,created,x['target_ready_receipt'],(('name','uid','1'),))),
                     (r.reverse,'_auth_receipt',('f'*64,auth_evidence)),(r,'ResumeTransport',t),(r.target,'_tls_material',{'rpc-nats':{'ca.pem':b'ca'}}),
                     (r.target,'_rpc_material',{'ca.pem':b'ca'}),(r.target,'_secret_receipt',(('name','uid','1'),)),(r,'_rpc_receipts',(('rpc-auth','id','1'),)),
                     (r,'_provider_receipt',('id','1','c'*64)),(r.ready,'verify_target_ready',fresh),(r.ready,'require_revalidated_staging_receipt',None),
                     (r.target,'_broker_raw',raw),(r.auth,'_actual',(states,raw,current)),(r,'_ha_snapshot',current),(r.time,'sleep',None))
            for obj,name,value in patches:stack.enter_context(patch.object(obj,name,return_value=value))
            stack.enter_context(patch.object(r,'_live',side_effect=lambda *a,**kw:(list(states),copy.deepcopy(observed))))
            def intent(root,header):fd=os.dup(output.fileno());r.target._record(fd,header);return fd
            stack.enter_context(patch.object(r,'_intent',side_effect=intent))
            args=dict(root=Path('/not-real'),lock_fd=8,expected=jr,provider_sha256='c'*64,target_render=x['target'],**{n:x[n] for n in ('profile','data','source','jobs')})
            if lost:
                with self.assertRaises(q.QuiesceError):r.run_internal_resume(**args)
                self.assertEqual(mutated,['auth'])
            else:
                result=r.run_internal_resume(**args);self.assertEqual(len(result),64);self.assertEqual(mutated,list(p.ORDER))
            output.seek(0);records=[r.k.strict_json(line) for line in output.read().splitlines()]
        self.assertEqual(records[0]['order'],list(p.ORDER));self.assertEqual(records[1]['attempt'],'auth')
        if lost:self.assertEqual(len(records),2)
        else:
            self.assertEqual(len(records),10);self.assertTrue(records[-1]['gateway_zero']);self.assertFalse(records[-1]['provider_verified'])
            self.assertEqual(observed['gateway']['spec']['replicas'],0)

    def test_internal_resume_gateway_zero(self):self.execute()
    def test_uncertain_scale_never_resent(self):self.execute(lost=True)


if __name__=='__main__':unittest.main()
