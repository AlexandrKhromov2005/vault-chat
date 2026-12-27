"""Draft internal resume planning; never applies a request."""
import copy,unittest,uuid
from dataclasses import replace
from scripts.vps import nats_cutover_resume_plan as p,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture


class ResumePlan(unittest.TestCase):
    def fixture(self):
        x,_,_,_,_,_=fresh_fixture();journal=x['journal'].advance('ha_clients_staged','d'*64)
        # Fixture replica counts arise from the actual reviewed manifest, so
        # use its exact identity counts for pure planning rather than changing specs.
        try:reviewed=p.reviewed_zero_apps(journal=journal,marker=x['cnpg_marker_raw'],profile=x['profile'],data=x['data'],source=x['source'],target=x['target'],jobs=x['jobs'])
        except q.QuiesceError as error:
            # Older inventory fixture intentionally used one replica per app;
            # this standalone pure fixture supplies the reviewed exact counts.
            if str(error)!='reviewed replica count differs from original identity':raise
            from scripts.vps import nats_cutover_operations as op,cnpg_nats_stage_render as render
            i=journal.identity;plan=op._reviewed_combined_plan(i,cluster_uid=i.cluster_uid,deployed_commit=i.deployed_commit,cnpg_marker_raw=x['cnpg_marker_raw'],profile=x['profile'],data=x['data'],source=x['source'],target=x['target'],jobs=x['jobs'])
            apps=render.objects(plan['app']['items']);identities=[]
            for k,identity in enumerate(i.deployments):
                count=apps[('Deployment',identity.name,q.NAMESPACE)]['spec']['replicas']
                identities.append(replace(identity,replicas=count,pods=tuple((f'{identity.name}-old-{n}',str(uuid.UUID(int=1000+100*k+n))) for n in range(count))))
            journal=replace(journal,identity=replace(i,deployments=tuple(identities)))
            reviewed=p.reviewed_zero_apps(journal=journal,marker=x['cnpg_marker_raw'],profile=x['profile'],data=x['data'],source=x['source'],target=x['target'],jobs=x['jobs'])
        defaults={n:copy.deepcopy(o['spec']) for n,o in reviewed.items()};observed=copy.deepcopy(reviewed);states=[]
        for identity in journal.identity.deployments:
            observed[identity.name]['metadata'].update(uid=identity.uid,resourceVersion='21')
            states.append(q.DeploymentState(q.NAMESPACE,identity.name,identity.uid,0,(),True))
        return journal,reviewed,defaults,observed,states

    def test_unready_or_old_pod_or_unexpected_replica_refuses_next(self):
        jr,reviewed,defaults,observed,states=self.fixture();old=next(d for d in jr.identity.deployments if d.name=='auth')
        observed['auth']['spec']['replicas']=old.replicas
        for pods,ready in ((tuple(q.PodIdentity(name,uid) for name,uid in old.pods),True),
                           (tuple(q.PodIdentity('auth-new-'+str(n),str(uuid.UUID(int=3010+n))) for n in range(old.replicas)),False)):
            mutated=[replace(s,replicas=old.replicas,pods=pods,ready=ready) if s.name=='auth' else s for s in states]
            with self.assertRaises(q.QuiesceError):p.next_internal_request(journal=jr,reviewed=reviewed,defaults=defaults,observed=observed,states=mutated,resumed=('auth',))

    def test_exact_internal_order_and_gateway_never_selected(self):
        jr,reviewed,defaults,observed,states=self.fixture();resumed=()
        for i,name in enumerate(p.ORDER):
            req=p.next_internal_request(journal=jr,reviewed=reviewed,defaults=defaults,observed=observed,states=states,resumed=resumed)
            item=next(x for x in jr.identity.deployments if x.name==name)
            self.assertEqual(req.path,p.PATH+name);self.assertEqual(req.body[-1],{'op':'replace','path':'/spec/replicas','value':item.replicas})
            self.assertEqual(req.body[-2],{'op':'test','path':'/spec','value':defaults[name]})
            observed[name]['spec']['replicas']=item.replicas
            states=[replace(s,replicas=item.replicas,pods=tuple(q.PodIdentity(f'{name}-new-{n}',str(uuid.UUID(int=2000+i*100+n))) for n in range(item.replicas))) if s.name==name else s for s in states]
            resumed+=name,
        with self.assertRaises(q.QuiesceError):p.next_internal_request(journal=jr,reviewed=reviewed,defaults=defaults,observed=observed,states=states,resumed=resumed)
        self.assertEqual(observed['gateway']['spec']['replicas'],0)

    def test_reject_drift_replacement_and_nonprefix(self):
        jr,reviewed,defaults,observed,states=self.fixture()
        for mutate,resumed in ((lambda x:x['gateway']['spec'].update(replicas=1),()),(lambda x:x['auth']['metadata'].update(uid=str(uuid.UUID(int=99))),()),(lambda x:x['chat']['spec']['template']['spec']['containers'][0].update(image='foreign'),()),(lambda x:None,('chat',))):
            live=copy.deepcopy(observed);mutate(live)
            with self.assertRaises(q.QuiesceError):p.next_internal_request(journal=jr,reviewed=reviewed,defaults=defaults,observed=live,states=states,resumed=resumed)


if __name__=='__main__':unittest.main()
