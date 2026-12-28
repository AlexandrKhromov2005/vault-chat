import copy,json,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import cnpg_nats_fresh_edge_stop as m,nats_cutover_journal as j,nats_quiesce as q

class StopTests(unittest.TestCase):
    def exercise(self,mode='ok'):
        uid='00000000-0000-0000-0000-000000000001';scope='synthetic-fixture'
        start=[]
        for name in ('coturn','haproxy'):
            start.append({'method':'PATCH','path':'/apis/apps/v1/namespaces/'+m.edge.EDGE+'/deployments/'+name,
                          'body':[{'op':'test','path':'/metadata/uid','value':uid},
                                  {'op':'test','path':'/metadata/resourceVersion','value':'123'},
                                  {'op':'test','path':'/spec','value':{'replicas':0}},
                                  {'op':'replace','path':'/spec/replicas','value':1}]})
        stage=m.edge.private._canonical({'scope':scope,'cluster_uid':uid,'activation':False,'services_sha256':'c'*64})
        attempt=m.edge.private._canonical({'scope':scope,'stage_sha256':j.digest(stage),'activation':False,'requests':start})
        writes={m.edge.INTENT:stage,j.COMBINED_EDGE_START_ATTEMPT_NAME:attempt}
        obs={name:{'apiVersion':'apps/v1','kind':'Deployment','metadata':{'uid':uid,'resourceVersion':'124','generation':2,'name':name,'namespace':m.edge.EDGE},'spec':{'replicas':1}} for name in ('haproxy','coturn')}
        actions=[]
        def kubectl(*a,**kw):
            if a[0]=='patch':
                self.assertIn(j.COMBINED_EDGE_STOP_ATTEMPT_NAME,writes);actions.append(a[2])
                if mode=='uncertain':raise RuntimeError('uncertain patch')
                o=obs[a[2]];o['spec']['replicas']=0;o['metadata']['generation']=3;o['status']={'observedGeneration':3}
                return json.dumps(o)
            self.assertEqual(a[:2],('rollout','status'));return ''
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            def write(root,name,raw):
                writes[name]=raw;(root/name).touch()
            cluster=SimpleNamespace(ROOT=root,kubectl=kubectl,host_ports_free=lambda:True,private_edge_ports_free=lambda:True)
            record=SimpleNamespace(scope=scope,origin='fresh-recovery',cluster_uid=uid)
            args=dict(cluster=cluster,scope=scope,stage_sha256=j.digest(stage),start_sha256=j.digest(attempt),record=record,journal=None,marker_raw=None,source=None,ha=None,paired_raw=None,paired_sha256=None)
            if mode=='drift':obs['haproxy']['metadata']['uid']='00000000-0000-0000-0000-000000000099'
            if mode=='bad-digest':args['start_sha256']='0'*64
            if mode=='real':args['scope']='approved-real-provider'
            with patch('os.geteuid',return_value=0),patch('socket.gethostname',return_value='vault-k3s-restore-test'),patch.object(Path,'is_file',return_value=True),patch('subprocess.check_output',return_value='kvm\n'),patch.object(m.entry,'require_lock'),patch.object(m.edge.private,'_read',side_effect=lambda r,n:writes[n]),patch.object(m.edge.private,'_write',side_effect=write),patch.object(m.edge,'_get',side_effect=lambda c,k,n:copy.deepcopy(obs[n])),patch.object(m.fence,'service_digest',return_value='c'*64),patch.object(m.fresh,'_get',return_value={'apiVersion':'v1','kind':'List','items':[]}),patch.object(m.runtime,'verify_paired_runtime',return_value={'scope':scope,'activation':False}):
                if mode in ('drift','bad-digest','real'):
                    with self.assertRaises(q.QuiesceError):m.execute_synthetic(**args)
                    self.assertEqual(actions,[])
                elif mode=='uncertain':
                    with self.assertRaises(RuntimeError):m.execute_synthetic(**args)
                    self.assertEqual(actions,['haproxy'])
                    with self.assertRaises(q.QuiesceError):m.execute_synthetic(**args)
                    self.assertEqual(actions,['haproxy'])
                else:
                    value=m.execute_synthetic(**args)
                    self.assertEqual(actions,['haproxy','coturn'])
                    self.assertFalse(value['data_rollback']);self.assertFalse(value['activation'])
    def test_containment_order_and_no_data_rollback(self):self.exercise()
    def test_refuses_wrong_scope_digest_or_uid(self):
        for mode in ('drift','bad-digest','real'):
            with self.subTest(mode=mode):self.exercise(mode)
    def test_uncertain_patch_cannot_retry(self):self.exercise('uncertain')

class ConvergenceTests(unittest.TestCase):
    def test_waits_for_status_without_second_patch(self):
        uid='00000000-0000-0000-0000-000000000001';spec={'replicas':0}
        zero={'metadata':{'uid':uid,'generation':3},'spec':spec,'status':{'observedGeneration':3}}
        busy=copy.deepcopy(zero);busy['status'].update(observedGeneration=2,replicas=1,terminatingReplicas=1)
        with patch.object(m.edge,'_get',side_effect=[busy,zero]) as get,patch.object(m.time,'sleep') as sleep:
            m._wait_stopped(None,'haproxy',uid,spec,3)
            self.assertEqual(get.call_count,2);sleep.assert_called_once()
    def test_generation_or_spec_drift_fails_immediately(self):
        uid='00000000-0000-0000-0000-000000000001'
        obj={'metadata':{'uid':uid,'generation':4},'spec':{'replicas':0},'status':{'observedGeneration':4}}
        with patch.object(m.edge,'_get',return_value=obj),patch.object(m.time,'sleep') as sleep:
            with self.assertRaises(q.QuiesceError):m._wait_stopped(None,'haproxy',uid,{'replicas':0},3)
            sleep.assert_not_called()
