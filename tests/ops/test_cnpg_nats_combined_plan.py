import json,unittest
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import cnpg_nats_combined_plan as m,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture
from tests.ops.test_cnpg_nats_runtime_identity import RuntimeIdentityTests

class CombinedPlanTests(unittest.TestCase):
    def fixture(self):
        x,*_=fresh_fixture();record,args,journal=RuntimeIdentityTests().fixture();data=x['data'];jobs=x['jobs']
        return dict(record=record,journal=journal,marker_raw=args['marker_raw'],source=args['source'],ha=args['ha'],data=data,jobs=jobs,
            data_sha256=m.render.digest(data),jobs_sha256=m.render.digest(jobs))
    def test_exact_plan_with_no_placeholder_ca_or_secrets(self):
        x=self.fixture();result=m.build(**x);self.assertFalse(result['activation']);self.assertTrue(result['stage_only'])
        self.assertEqual(len(result['omitted_public_ca_configmaps']),4)
        plan={k:json.loads(v)['items'] for k,v in result['apply'].items()};apps=plan['app'];self.assertEqual({i['metadata']['name'] for i in apps if i['kind']=='StatefulSet' and i['metadata']['name'].startswith('nats')},{'nats-ha-a','nats-ha-b','nats-ha-c'})
        self.assertEqual({i['metadata']['name'] for i in plan['cnpg'] if i['kind']=='Cluster'},{'auth-postgres-ha','chat-postgres-ha','media-postgres-ha','calls-postgres-ha'})
        self.assertFalse(any(i['kind']=='Secret' for layer in plan.values() for i in layer));self.assertEqual(result,m.build(**x))
        for field in ('data_sha256','jobs_sha256'):
            with self.assertRaises(q.QuiesceError):m.build(**dict(x,**{field:'0'*64}))
        with self.assertRaises(q.QuiesceError):m.build(**dict(x,marker_raw=x['marker_raw']+b' '))
    def test_refuse_runtime_or_intent_drift(self):
        x=self.fixture();args=dict(x,cluster=SimpleNamespace(ROOT='/synthetic',kubectl=None),scope=x['record'].scope,paired_raw=b'fixture',paired_sha256=x['record'].recovery_receipt_sha256,expected_intent_sha256='e'*64)
        live=dict(identity_sha256=j.digest(x['record'].encode()),scope=x['record'].scope,activation=False,restore_verified=False)
        with patch.object(m.intent,'require_bound',return_value={'activation':False}) as bound,patch.object(m.fresh,'_edge_and_apps_zero'),patch.object(m.runtime,'verify_paired_runtime',return_value=live) as verify:
            self.assertFalse(m.prepare(**args)['activation']);self.assertEqual(verify.call_count,2);self.assertEqual(bound.call_count,2)
            verify.side_effect=[live,dict(live,identity_sha256='0'*64)]
            with self.assertRaises(q.QuiesceError):m.prepare(**args)
    def test_api_dryrun_preserves_live_replicas_and_rejects_mutation(self):
        from copy import deepcopy
        x=self.fixture();candidate=m.build(**x);candidate['plan_sha256']='a'*64
        journal=x['journal'];calls=[];mutate=False
        def kubectl(*args,**kwargs):
            calls.append(args);out=[]
            for i,item in enumerate(json.loads(kwargs['stdin'])['items']):
                item=deepcopy(item);item['metadata']['uid']='00000000-0000-0000-0000-%012d'%i
                item['metadata']['resourceVersion']='10' if args[0]=='get' else '11'
                if args[0]=='apply' and mutate:item['metadata']['labels']={'unexpected':'change'}
                out.append(item)
            return json.dumps({'apiVersion':'v1','kind':'List','items':out})
        cluster=SimpleNamespace(kubectl=kubectl)
        with patch.object(m,'prepare',return_value=candidate):
            result=m.preflight_existing(cluster=cluster,expected_plan_sha256='a'*64,journal=journal)
            self.assertFalse(result['activation']);self.assertEqual(len(calls),6)
            self.assertTrue(all('--dry-run=server' in c for c in calls if c[0]=='apply'))
            for obj in json.loads(result['apply']['app'])['items']:
                if obj['kind']=='Deployment' and obj['metadata']['name'] in j.DEPLOYMENTS:
                    self.assertEqual(obj['spec']['replicas'],next(i.replicas for i in journal.identity.deployments if i.name==obj['metadata']['name']))
            mutate=True
            with self.assertRaisesRegex(q.QuiesceError,'would change'):m.preflight_existing(cluster=cluster,expected_plan_sha256='a'*64,journal=journal)
            with self.assertRaises(q.QuiesceError):m.preflight_existing(cluster=cluster,expected_plan_sha256='b'*64,journal=journal)
