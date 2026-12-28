import copy,json,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import cnpg_nats_fresh_edge as m,nats_quiesce as q,nats_cutover_journal as j

class FreshEdgeTests(unittest.TestCase):
    def fixture(self):
        rows=[]
        for name,repo in [('haproxy','haproxy'),('coturn','coturn/coturn')]:
            config=name+'-a123456789';rows.append({'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':config,'namespace':m.EDGE},'data':{'config':'fixture'}})
            rows.append({'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':name,'namespace':m.EDGE},'spec':{'replicas':1,'selector':{'matchLabels':{'app':name}},'template':{'spec':{'hostNetwork':True,'automountServiceAccountToken':False,'containers':[{'name':name,'image':repo+':1@sha256:'+'1'*64}],'volumes':[{'configMap':{'name':config}}]}}}})
        digest=j.digest(m.private._canonical(sorted(rows,key=lambda x:(x['kind'],x['metadata']['name']))));return rows,digest
    def test_exact_zero_no_source_mutation(self):
        edge,digest=self.fixture();original=copy.deepcopy(edge);zero=m.reviewed_zero(edge,digest)
        self.assertEqual(original,edge);self.assertEqual([x['spec']['replicas'] for x in zero if x['kind']=='Deployment'],[0,0]);self.assertEqual([x['kind'] for x in zero],['ConfigMap','ConfigMap','Deployment','Deployment'])
        with self.assertRaises(q.QuiesceError):m.reviewed_zero(edge,'0'*64)
        edge[1]['spec']['replicas']=2
        with self.assertRaises(q.QuiesceError):m.reviewed_zero(edge,digest)
    def test_exclusive_create_no_edge_exposure_or_retry(self):
        edge,digest=self.fixture();live={};written={};actual=[];checked={'data':{'objects':8},'app':{'objects':37}}
        def execute(*args,**kwargs):
            if args[0]=='get':
                value=live.get((args[1],args[2]));return json.dumps(value) if value else ''
            item=json.loads(kwargs['stdin']);key=item['kind'],item['metadata']['name'];value=copy.deepcopy(item);value['metadata']['uid']='00000000-0000-0000-0000-%012d'%(len(live)+1)
            if '--dry-run=server' not in args:actual.append(item);live[key]=value
            return json.dumps(value)
        def write(root,name,raw):
            written[name]=raw;(root/name).touch()
        with tempfile.TemporaryDirectory() as d:
            record=SimpleNamespace(origin='fresh-recovery',scope='synthetic-fixture',cluster_uid='fixture');cluster=SimpleNamespace(ROOT=Path(d),kubectl=execute,host_ports_free=lambda:True,private_edge_ports_free=lambda:True)
            args=dict(record=record,journal=None,marker_raw=None,source=None,ha=None,scope=record.scope,paired_raw=None,paired_sha256=None,expected_intent_sha256='1'*64)
            with patch.object(m.plan,'preflight_existing',return_value={'activation':False,'checked':checked}),patch.object(m.fresh,'_edge_and_apps_zero'),patch.object(m.fresh,'_get',return_value={'items':[]}),patch.object(m.fence,'service_digest',return_value='2'*64),patch.object(m.private,'_write',side_effect=write),patch.object(m.private,'_read',side_effect=lambda r,n:written[n]),patch.object(m.runtime,'verify_paired_runtime'):
                result=m.stage(cluster=cluster,edge=edge,edge_sha256=digest,expected_plan_sha256='a'*64,expected_checked=checked,**args)
                self.assertFalse(result['activation']);self.assertTrue(result['edge_fenced']);self.assertEqual(len(actual),4);self.assertEqual({x['spec']['replicas'] for x in actual if x['kind']=='Deployment'},{0})
                with self.assertRaisesRegex(q.QuiesceError,'already attempted'):m.stage(cluster=cluster,edge=edge,edge_sha256=digest,expected_plan_sha256='a'*64,expected_checked=checked,**args)
                self.assertEqual(len(actual),4)
