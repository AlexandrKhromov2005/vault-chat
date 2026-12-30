import copy
import unittest
import uuid
from datetime import datetime, timedelta, timezone

from scripts.vps import nats_cutover_edge_fence as m, nats_quiesce as q
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture


def uid(n): return str(uuid.UUID(int=n))


class EdgeFenceTests(unittest.TestCase):
    def fixture(self):
        x,*_=fresh_fixture();journal=x['journal'].advance('ha_clients_staged','d'*64)
        spec={'replicas':1,'selector':{'matchLabels':{'app':'haproxy'}},
              'template':{'metadata':{'labels':{'app':'haproxy'}},'spec':{'hostNetwork':True,
                'containers':[{'name':'haproxy','ports':[{'containerPort':443}]}]}}}
        reviewed={'apiVersion':'apps/v1','kind':'Deployment',
                  'metadata':{'namespace':m.EDGE,'name':'haproxy'},'spec':copy.deepcopy(spec)}
        observed=copy.deepcopy(reviewed);observed['metadata'].update(uid=uid(90),resourceVersion='10',generation=1)
        service={'apiVersion':'v1','kind':'Service','metadata':{'namespace':q.NAMESPACE,'name':'gateway','uid':uid(91),'resourceVersion':'11'},
                 'spec':{'type':'ClusterIP','clusterIP':'None','selector':{'app':'gateway'},
                         'ports':[{'port':8080,'targetPort':8080,'protocol':'TCP'}]}}
        services={'apiVersion':'v1','kind':'List','items':[service]}
        x=dict(journal=journal,reviewed=reviewed,defaulted=spec,observed=observed,services=services)
        identity,req=m.prepare(**x)
        stopped=copy.deepcopy(observed);stopped['spec']['replicas']=0
        stopped['metadata'].update(resourceVersion='12',generation=2);stopped['status']={'observedGeneration':2}
        now=datetime(2026,1,1,tzinfo=timezone.utc)
        y=dict(identity=identity,journal=journal,observed=stopped,services=services,
               pods={'apiVersion':'v1','kind':'List','items':[]},host_listener_output='',
               outside_tls_reachable=False,probe_id='b'*64,scope='synthetic-fixture',observed_at=now,now=now)
        return x,y,req

    def test_exact_fence_plan_and_observation(self):
        x,y,req=self.fixture()
        self.assertEqual(req.path,m.PATH)
        self.assertEqual(req.body,[{'op':'test','path':'/metadata/uid','value':uid(90)},
            {'op':'test','path':'/metadata/resourceVersion','value':'10'},
            {'op':'test','path':'/spec','value':x['defaulted']},
            {'op':'replace','path':'/spec/replicas','value':0}])
        receipt=m.verify(**y)
        self.assertEqual(receipt.scope,'synthetic-fixture');self.assertEqual(receipt.edge_rv,'12')
        req.body[2]['value']['replicas']=7
        self.assertEqual(y['identity'].spec['replicas'],1)

    def test_receipt_haproxy_uid_is_not_overwritten_by_other_edge_pods(self):
        _,y,_=self.fixture()
        pods=[{'apiVersion':'v1','kind':'Pod','metadata':{'namespace':m.EDGE,
               'name':'coturn-'+str(n),'uid':uid(n),'labels':{'app':'coturn'}}}
              for n in (103,104)]
        receipt=m.verify(**dict(y,pods={'apiVersion':'v1','kind':'List','items':pods}))
        self.assertEqual(receipt.edge_uid,y['identity'].uid)
        self.assertEqual(receipt.edge_rv,y['observed']['metadata']['resourceVersion'])
        self.assertEqual(receipt.identity_sha256,m.identity_digest(y['identity']))

    def test_refuse_demo_nodeport_and_other_external_routes(self):
        x,_,_=self.fixture()
        for mutate in (lambda s:s.update(type='NodePort'),lambda s:s.update(externalIPs=['192.0.2.1']),
            lambda s:s['ports'][0].update(nodePort=30080),lambda s:s.update(clusterIP='10.1.1.1')):
            services=copy.deepcopy(x['services']);mutate(services['items'][0]['spec'])
            with self.assertRaises(q.QuiesceError):m.prepare(**dict(x,services=services))
        services=copy.deepcopy(x['services']);other=copy.deepcopy(services['items'][0]);other['metadata'].update(name='other',uid=uid(92));other['spec']['type']='LoadBalancer';services['items'].append(other)
        with self.assertRaises(q.QuiesceError):m.prepare(**dict(x,services=services))

    def test_refuse_stale_reachable_and_missing_edge_proof(self):
        _,y,_=self.fixture()
        for delta in (dict(outside_tls_reachable=None),dict(outside_tls_reachable=True),
                      dict(host_listener_output='LISTEN 0 128 0.0.0.0:443'),dict(host_listener_output=None),
                      dict(now=y['now']+timedelta(seconds=31)),dict(scope='not-permitted')):
            with self.assertRaises(q.QuiesceError):m.verify(**dict(y,**delta))
        pod={'apiVersion':'v1','kind':'Pod','metadata':{'namespace':m.EDGE,'name':'haproxy-old','uid':uid(93),'labels':{'app':'haproxy'}}}
        with self.assertRaises(q.QuiesceError):m.verify(**dict(y,pods={'apiVersion':'v1','kind':'List','items':[pod]}))
        for mutate in (lambda o:o['metadata'].update(uid=uid(99)),lambda o:o['spec'].update(replicas=1),
                       lambda o:o['status'].update(observedGeneration=1),lambda o:o['status'].update(replicas=1)):
            observed=copy.deepcopy(y['observed']);mutate(observed)
            with self.assertRaises(q.QuiesceError):m.verify(**dict(y,observed=observed))
        partial=copy.deepcopy(y['services']);partial['metadata']={'continue':'next'}
        with self.assertRaises(q.QuiesceError):m.verify(**dict(y,services=partial))
        services=copy.deepcopy(y['services']);services['items'][0]['metadata']['uid']=uid(94)
        with self.assertRaises(q.QuiesceError):m.verify(**dict(y,services=services))


if __name__=='__main__':unittest.main()
