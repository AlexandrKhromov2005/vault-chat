import copy
from dataclasses import replace
import json
import unittest
import uuid
from scripts.vps import nats_cutover_operations as op,nats_cutover_journal as j,nats_cutover_storage as s,nats_quiesce as q
from tests.ops.test_nats_cutover_storage import data,run
from tests.ops.test_nats_quiesce_broker import wrapped


def fixture():
    o,p=data('standalone')
    seq=iter(range(100,300));ids={}
    for items in (*o.values(),p):
        for item in items:
            uid=item['metadata']['uid']; ids[uid]=str(uuid.UUID(int=next(seq)));item['metadata']['resourceVersion']='10'
    def rewrite(x):
        if isinstance(x,dict):return {k:rewrite(v) for k,v in x.items()}
        if isinstance(x,list):return [rewrite(v) for v in x]
        if isinstance(x,str):return ids.get(x,x)
        return x
    o,p=rewrite(o),rewrite(p)
    st=o['statefulsets'][0];st['metadata']['generation']=1;st['status']['observedGeneration']=1
    ev=run('prepare',o,p)
    deployments=tuple(j.DeploymentIdentity(name,str(uuid.UUID(int=10+i)),1,((name+'-fixture',str(uuid.UUID(int=20+i))),)) for i,name in enumerate(j.DEPLOYMENTS))
    identity=j.CutoverIdentity(str(uuid.UUID(int=1)),'a'*40,'b'*64,ev.original.uid,ev.original.volume,ev.original.volume_uid,'c'*64,'d'*64,'e'*64,ev.topology.brokers[0].statefulset_uid,ev.topology.services,deployments)
    journal=j.Journal(identity).advance('applications_quiesced','a'*64)
    states=[q.DeploymentState(q.NAMESPACE,x.name,x.uid,0,(),True) for x in deployments]
    return o,p,ev,journal,states


def stopped(o):
    x=copy.deepcopy(o);st=x['statefulsets'][0];st['spec']['replicas']=0;st['status']['readyReplicas']=0;st['metadata']['resourceVersion']='11';st['metadata']['generation']=2;st['status']['observedGeneration']=2
    x['pods']=[]
    for sl in x['slices']:sl['endpoints']=[]
    return x


def kwargs(o,p):return {'pvs':json.dumps({'apiVersion':'v1','kind':'List','items':p}),**wrapped(o)}


class Tests(unittest.TestCase):
    def test_scale_requires_original_and_quiesced(self):
        o,p,ev,journal,states=fixture();req=op.scale_standalone_to_zero(journal,states,o['statefulsets'][0],**kwargs(o,p))
        self.assertEqual(req.method,'PATCH');self.assertEqual(req.body[1]['value'],'10');self.assertEqual(req.body[2]['value'],1)
        self.assertEqual(req.body[-1],{'op':'replace','path':'/spec/replicas','value':0})
        with self.assertRaises(q.QuiesceError):op.scale_standalone_to_zero(j.Journal(journal.identity),states,o['statefulsets'][0],**kwargs(o,p))
        with self.assertRaises(q.QuiesceError):op.scale_standalone_to_zero(journal,[replace(states[0],replicas=1),*states[1:]],o['statefulsets'][0],**kwargs(o,p))
        o['statefulsets'][0]['metadata']['uid']='replacement'
        with self.assertRaises(q.QuiesceError):op.scale_standalone_to_zero(journal,states,o['statefulsets'][0],**kwargs(o,p))

    def test_explicit_delete_sequence_and_cas(self):
        o,p,ev,journal,states=fixture();o=stopped(o);journal=journal.advance('standalone_stopped','f'*64)
        steps=(('StatefulSet','nats','statefulsets','standalone_controller_removed'),('Service','nats-metrics','services','standalone_metrics_removed'),('Service','nats','services','standalone_resources_removed'))
        for kind,name,key,phase in steps:
            observed=next(x for x in o[key] if x['metadata']['name']==name)
            before=copy.deepcopy(observed);before['metadata']['resourceVersion']='99'
            with self.assertRaises(q.QuiesceError):op.delete_standalone_resource(journal,states,kind=kind,name=name,observed=before,**kwargs(o,p))
            with self.assertRaises(q.QuiesceError):op.delete_standalone_resource(journal,states,kind='PersistentVolumeClaim',name=s.OLD,observed=o['claims'][0],**kwargs(o,p))
            req=op.delete_standalone_resource(journal,states,kind=kind,name=name,observed=observed,**kwargs(o,p))
            self.assertEqual(req.method,'DELETE');self.assertEqual(req.body['preconditions'],{k:observed['metadata'][k] for k in ('uid','resourceVersion')})
            o[key].remove(observed)
            if kind=='Service':o['slices']=[sl for sl in o['slices'] if sl['metadata']['labels']['kubernetes.io/service-name']!=name]
            journal=journal.advance(phase,'1'*64)
        s.verify_standalone_inactive(original=ev.original,controller_uid=journal.identity.standalone_controller_uid,service_uids=journal.identity.standalone_services,removed_resources=('statefulset/nats','service/nats-metrics','service/nats'),**kwargs(o,p))

    def test_refuse_nonempty_endpoint_and_changed_pv(self):
        o,p,ev,journal,states=fixture();off=stopped(o);journal=journal.advance('standalone_stopped','f'*64)
        off['slices'][0]['endpoints']=copy.deepcopy(o['slices'][0]['endpoints'])
        with self.assertRaises(q.QuiesceError):op.delete_standalone_resource(journal,states,kind='StatefulSet',name='nats',observed=off['statefulsets'][0],**kwargs(off,p))
        off=stopped(o);p[0]['metadata']['uid']='replaced'
        with self.assertRaises(q.QuiesceError):op.delete_standalone_resource(journal,states,kind='StatefulSet',name='nats',observed=off['statefulsets'][0],**kwargs(off,p))

if __name__=='__main__':unittest.main()
