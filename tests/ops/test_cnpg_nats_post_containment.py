import copy,json,unittest
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import cnpg_nats_post_containment as m,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_cnpg_nats_fresh_edge import FreshEdgeTests
from tests.ops.test_cnpg_nats_active_profile import record

class PostContainmentTests(unittest.TestCase):
    def fixture(self):
        rows,digest=FreshEdgeTests().fixture();value=record();zero=m.edge.reviewed_zero(rows,digest);canonical=m.edge.private._canonical
        ids={x['metadata']['name']:'00000000-0000-0000-0000-%012d'%(i+1) for i,x in enumerate(zero)}
        specs={x['metadata']['name']:x['spec'] for x in zero if x['kind']=='Deployment'}
        stage=canonical(dict(version=1,kind='combined-fresh-edge-stage',scope=value.scope,cluster_uid=value.cluster_uid,
            plan_sha256='1'*64,intent_sha256='2'*64,edge_sha256=digest,zero_sha256=j.digest(canonical(zero)),services_sha256='3'*64,activation=False))
        def request(name,replicas):
            spec=copy.deepcopy(specs[name]);spec['replicas']=1-replicas
            return dict(method='PATCH',path='/apis/apps/v1/namespaces/'+m.edge.EDGE+'/deployments/'+name,body=[
                dict(op='test',path='/metadata/uid',value=ids[name]),dict(op='test',path='/metadata/resourceVersion',value='123'),
                dict(op='test',path='/spec',value=spec),dict(op='replace',path='/spec/replicas',value=replicas)])
        start=canonical(dict(version=1,kind='combined-fresh-edge-start-attempt',scope=value.scope,stage_sha256=j.digest(stage),
                             probe_sha256='4'*64,requests=[request(n,1) for n in ('coturn','haproxy')],activation=False))
        stop=canonical(dict(version=1,kind='combined-fresh-edge-stop-attempt',scope=value.scope,stage_sha256=j.digest(stage),
                             start_sha256=j.digest(start),requests=[request(n,0) for n in ('haproxy','coturn')],activation=False,data_rollback=False))
        result=dict(record=value,edge_render=rows,edge_sha256=digest,stage_raw=stage,stage_sha256=j.digest(stage),start_raw=start,
                    start_sha256=j.digest(start),stop_raw=stop,stop_sha256=j.digest(stop),expected_ids=ids,scope=value.scope)
        return result,specs
    def test_exact_durable_chain(self):
        x,specs=self.fixture();original=copy.deepcopy(x);_,actual,service=m.bind(**x)
        self.assertEqual(actual,specs);self.assertEqual(x,original);self.assertEqual(service,'3'*64)
    def test_refuse_tampering_even_recomputed_caller_digest(self):
        for mode in ('rollback','extra','spec','uid','order','parent','scope'):
            x,_=self.fixture();doc=json.loads(x['stop_raw'])
            if mode=='rollback':doc['data_rollback']=True
            elif mode=='extra':doc['unexpected']=True
            elif mode=='spec':doc['requests'][0]['body'][2]['value']['template']['spec']['hostNetwork']=False
            elif mode=='uid':doc['requests'][1]['body'][0]['value']='00000000-0000-0000-0000-000000000098'
            elif mode=='order':doc['requests'].reverse()
            elif mode=='parent':doc['start_sha256']='0'*64
            else:doc['scope']='approved-real-provider'
            x['stop_raw']=m.edge.private._canonical(doc);x['stop_sha256']=j.digest(x['stop_raw'])
            with self.subTest(mode=mode),self.assertRaises(q.QuiesceError):m.bind(**x)
        x,_=self.fixture();x['stop_sha256']='0'*64
        with self.assertRaises(q.QuiesceError):m.bind(**x)
    def test_real_scope_cannot_reuse_fixture(self):
        x,_=self.fixture();x['scope']='approved-real-provider';x['record']=record(scope=x['scope'])
        with self.assertRaises(q.QuiesceError):m.bind(**x)
    def test_double_live_and_records_guard(self):
        x,specs=self.fixture();raw={m.edge.INTENT:x.pop('stage_raw'),j.COMBINED_EDGE_START_ATTEMPT_NAME:x.pop('start_raw'),j.COMBINED_EDGE_STOP_ATTEMPT_NAME:x.pop('stop_raw')}
        live={name:(x['expected_ids'][name],'123',spec,None) for name,spec in specs.items()}
        checked=dict(scope=x['scope'],activation=False,identity_sha256=j.digest(x['record'].encode()))
        cluster=SimpleNamespace(ROOT='/synthetic',kubectl=None)
        args=dict(x,cluster=cluster,journal=None,marker_raw=None,source=[],ha=[],paired_raw=None,paired_sha256=None)
        with patch.object(m.entry,'require_lock'),patch.object(m.edge.private,'_read',side_effect=lambda r,n:raw[n]),patch.object(m.start,'_observe',return_value=live) as observe,patch.object(m.runtime,'verify_paired_runtime',return_value=checked) as verify:
            result=m.verify(**args);self.assertFalse(result['activation']);self.assertFalse(result['external_fence_verified']);self.assertFalse(result['backup_verified']);self.assertEqual(observe.call_count,2);verify.assert_called_once()
            changed=copy.deepcopy(live);changed['haproxy']=(changed['haproxy'][0],'124',changed['haproxy'][2],None);observe.side_effect=[live,changed]
            with self.assertRaises(q.QuiesceError):m.verify(**args)
            observe.side_effect=None;verify.side_effect=lambda **kw:(raw.update({j.COMBINED_EDGE_STOP_ATTEMPT_NAME:b'changed'}) or checked)
            with self.assertRaises(q.QuiesceError):m.verify(**args)
