import copy
from datetime import datetime,timezone
import json
import unittest
from scripts.vps import nats_quiesce as q,nats_quiesce_broker as b
from tests.ops.test_nats_ha_migration import raw_payload


def obj(kind,name,api='v1',labels=None,**kwargs):
    m={'namespace':'vault-chat','name':name,'uid':kind+'-'+name}
    if labels is not None:m['labels']=labels
    return {'apiVersion':api,'kind':kind,'metadata':m,**kwargs}


def fixture(kind):
    t=q.expected_topology(kind); out={n:[] for n in ('services','statefulsets','pods','claims','slices')}
    selector={'app':'nats'} if kind=='standalone' else {'app':'nats','broker':'nats-ha'}
    for i,(sts,pod,pvc) in enumerate(zip(t.statefulsets,t.broker_pods,t.pvcs,strict=True)):
        labels=dict(selector,peer=sts) if kind=='ha' else selector
        out['statefulsets'].append(obj('StatefulSet',sts,'apps/v1',spec={'replicas':1,'selector':{'matchLabels':labels},'template':{'metadata':{'labels':labels}}},status={'readyReplicas':1}))
        p=obj('Pod',pod,labels=labels,spec={'containers':[{'name':'nats','image':b.NATS_IMAGE,'volumeMounts':[{'name':'data','mountPath':'/data'}]}],'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':pvc}}]},status={'phase':'Running','conditions':[{'type':'Ready','status':'True'}],'containerStatuses':[{'name':'nats','ready':True,'state':{'running':{}},'containerID':'containerd://'+str(i+1)*64,'restartCount':0}]})
        p['metadata']['ownerReferences']=[{'kind':'StatefulSet','apiVersion':'apps/v1','controller':True,'name':sts,'uid':'StatefulSet-'+sts}];out['pods'].append(p)
        out['claims'].append(obj('PersistentVolumeClaim',pvc,spec={'storageClassName':'vault-retain','accessModes':['ReadWriteOnce'],'volumeName':'pv-'+pvc},status={'phase':'Bound'}))
    names=[t.client_service,t.metrics_service]+([t.peer_service] if t.peer_service else [])
    for name in names:
        ports=[4222] if name==t.client_service else [7777] if name==t.metrics_service else [4222,6222]
        out['services'].append(obj('Service',name,spec={'selector':selector,'type':'ClusterIP','ports':[{'port':port} for port in ports]}))
        e=obj('EndpointSlice',name+'-abcd','discovery.k8s.io/v1',{'kubernetes.io/service-name':name},endpoints=[{'targetRef':{'name':pod,'kind':'Pod','namespace':'vault-chat','uid':'Pod-'+pod},'conditions':{'ready':True}} for pod in t.broker_pods]);e['metadata']['ownerReferences']=[{'kind':'Service','apiVersion':'v1','name':name,'uid':'Service-'+name}];out['slices'].append(e)
    return t,out


def wrapped(out):return {k:json.dumps({'apiVersion':'v1','kind':'List','items':v}) for k,v in out.items()}


class Tests(unittest.TestCase):
    def test_exact_standalone_and_ha(self):
        for kind,n in [('standalone',1),('ha',3)]:
            t,o=fixture(kind);i=b.parse_inventory(t,**wrapped(o));self.assertEqual(n,len(i.brokers))
    def test_retained_stopped_alternate(self):
        t,o=fixture('ha');o['statefulsets'].append(obj('StatefulSet','nats','apps/v1',spec={'replicas':0},status={'replicas':0}));self.assertEqual(3,len(b.parse_inventory(t,**wrapped(o)).brokers))
        o['statefulsets'][-1]['spec']['replicas']=1
        with self.assertRaises(q.QuiesceError):b.parse_inventory(t,**wrapped(o))
    def test_reject_broker_substitution_exposure_and_store_overlap(self):
        mutations=[lambda o:o['pods'][0]['metadata']['ownerReferences'][0].update(uid='wrong'),lambda o:o['pods'][0]['spec']['containers'][0].update(image='wrong'),lambda o:o['pods'][0]['spec']['volumes'][0]['persistentVolumeClaim'].update(claimName='wrong'),lambda o:o['claims'][1]['spec'].update(volumeName=o['claims'][0]['spec']['volumeName']),lambda o:o['slices'][0]['endpoints'][0]['targetRef'].update(uid='wrong'),lambda o:o['services'][0]['spec'].update(type='NodePort'),lambda o:o['services'][0]['spec'].update(externalIPs=['192.0.2.1']),lambda o:o['services'][0]['spec']['ports'].append({'port':8222}),lambda o:o['services'].append(obj('Service','unexpected',spec={'selector':{'app':'nats'}})),lambda o:o['pods'][0]['status']['containerStatuses'][0].update(restartCount=True),lambda o:o['statefulsets'][0]['spec'].update(replicas=True)]
        for mutate in mutations:
            t,o=fixture('ha');mutate(o)
            with self.assertRaises(q.QuiesceError):b.parse_inventory(t,**wrapped(o))
    def test_direct_observation_and_identity_change(self):
        t,o=fixture('standalone'); mapping={'services':'services','statefulsets':'statefulsets','pods':'pods','persistentvolumeclaims':'claims','endpointslices':'slices'}
        class Transport:
            change=False;queried=[]
            def read_list(self,kind,namespace,*,timeout):
                assert namespace=='vault-chat';return wrapped(o)[mapping[kind]]
            def read_broker(self,broker,*,timeout):
                self.queried.append(broker.pod)
                if self.change:o['pods'][0]['status']['containerStatuses'][0]['containerID']='containerd://'+'f'*64
                raw=raw_payload();raw['now']=datetime.now(timezone.utc).isoformat().replace('+00:00','Z');return json.dumps(raw)
        transport=Transport(); now=datetime.now(timezone.utc);p=b.observe(transport,t,timeout=30,now=lambda:now);self.assertEqual(['nats-0'],transport.queried);self.assertTrue(p.authenticated)
        transport.change=True
        with self.assertRaises(q.QuiesceError):b.observe(transport,t,timeout=30,now=lambda:now)

if __name__=='__main__':unittest.main()
