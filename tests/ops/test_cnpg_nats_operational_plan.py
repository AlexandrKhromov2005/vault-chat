import copy,json,unittest
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import cnpg_nats_operational_plan as m,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_cnpg_nats_combined_plan import CombinedPlanTests
from tests.ops.test_cnpg_nats_active_profile import REPLICAS

class OperationalPlanTests(unittest.TestCase):
    def fixture(self):
        x=CombinedPlanTests().fixture()
        value=m.profile.CombinedProfile(x.pop('record'),'2'*64,'3'*64,'4'*64,REPLICAS,x.pop('data_sha256'),x.pop('jobs_sha256'))
        x.pop('journal');return dict(x,value=value)
    def test_exact_runtime_streams_not_activation_or_jobs(self):
        x=self.fixture();original=copy.deepcopy(x);result=m.build(**x)
        self.assertEqual(x,original);self.assertEqual(result,m.build(**x));self.assertFalse(result['activation_performed'])
        self.assertEqual(set(result['apply']),{'app','data'});self.assertEqual(len(result['omitted_public_ca_configmaps']),4)
        items=[i for stream in result['apply'].values() for i in json.loads(stream)['items']]
        self.assertFalse(any(i['kind'] in {'Cluster','Job','Secret'} for i in items))
        self.assertEqual({i['metadata']['name']:i['spec']['replicas'] for i in items if i['kind']=='Deployment' and i['metadata']['name'] in dict(REPLICAS)},dict(REPLICAS))
        self.assertEqual({i['metadata']['name'] for i in items if i['kind']=='StatefulSet' and i['metadata']['name'].startswith('nats')},{'nats-ha-a','nats-ha-b','nats-ha-c'})
    def test_refuses_all_render_drift(self):
        for field in ('data','jobs','source','ha'):
            x=self.fixture();x[field][0]['metadata']['labels']={'unreviewed':'mutation'}
            with self.subTest(field=field),self.assertRaises((q.QuiesceError,m.render.RenderError)):m.build(**x)
        x=self.fixture();x['marker_raw']+=b' '
        with self.assertRaises(q.QuiesceError):m.build(**x)
    def test_two_live_observations_and_marker_race(self):
        x=self.fixture();value=x.pop('value');raw=x.pop('marker_raw')
        args=dict(x,cluster=SimpleNamespace(ROOT='/synthetic',kubectl=None),scope=value.runtime.scope)
        live={'marker_sha256':j.digest(value.encode())}
        with patch.object(m.profile,'guard',return_value=live) as guard,patch.object(m.profile,'read',return_value=value),patch.object(m.profile.private,'_read',return_value=raw):
            self.assertFalse(m.prepare(**args)['activation_performed']);self.assertEqual(guard.call_count,2)
            guard.side_effect=[live,{'marker_sha256':'0'*64}]
            with self.assertRaises(q.QuiesceError):m.prepare(**args)

    def test_existing_api_preflight_only_dryrun_and_no_change(self):
        x=self.fixture();candidate=m.build(**x);calls=[];mutate=False;drop=False
        def kubectl(*args,**kwargs):
            calls.append(args);out=[]
            for i,item in enumerate(json.loads(kwargs['stdin'])['items']):
                item=copy.deepcopy(item);item['metadata']['uid']='00000000-0000-0000-0000-%012d'%i
                item['metadata']['resourceVersion']='10' if args[0]=='get' else '11'
                if args[0]=='apply' and mutate:item['metadata']['labels']={'unexpected':'change'}
                if not (drop and i==0):out.append(item)
            return json.dumps({'apiVersion':'v1','kind':'List','items':out})
        cluster=SimpleNamespace(kubectl=kubectl)
        with patch.object(m,'prepare',return_value=candidate) as prepare:
            result=m.preflight_existing(cluster=cluster)
            self.assertFalse(result['activation_performed']);self.assertEqual(prepare.call_count,2)
            self.assertEqual(len(calls),6);self.assertEqual(set(result['checked']),{'data','app'})
            self.assertTrue(all('--dry-run=server' in c and '--force-conflicts' not in c for c in calls if c[0]=='apply'))
            mutate=True
            with self.assertRaisesRegex(q.QuiesceError,'would change'):m.preflight_existing(cluster=cluster)
            mutate=False;drop=True
            with self.assertRaisesRegex(q.QuiesceError,'missing or unexpected'):m.preflight_existing(cluster=cluster)
            drop=False;prepare.side_effect=[candidate,dict(candidate,marker_sha256='0'*64)]
            with self.assertRaisesRegex(q.QuiesceError,'changed during API'):m.preflight_existing(cluster=cluster)
