import copy,json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from scripts.vps import cnpg_nats_fresh_edge_start as m,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_cnpg_nats_fresh_edge import FreshEdgeTests

class StartPlanTests(unittest.TestCase):
    def run_plan(self, mutation=None):
        rows,digest=FreshEdgeTests().fixture();zero=m.edge.reviewed_zero(rows,digest)
        ids={x['metadata']['name']:'00000000-0000-0000-0000-%012d'%(i+1) for i,x in enumerate(zero)}
        objs={}
        for x in zero:
            y=copy.deepcopy(x);name=y['metadata']['name']
            y['metadata'].update(uid=ids[name],resourceVersion='123',generation=1)
            if y['kind']=='Deployment':y['status']={'observedGeneration':1}
            objs[name]=y
        rec=SimpleNamespace(origin='fresh-recovery',scope='synthetic-fixture',cluster_uid='fixture')
        def dry_run(*args,**kwargs):
            self.assertEqual(args,('replace','--dry-run=server','-f','-','-o','json'))
            return json.dumps(json.loads(kwargs['stdin']))
        cluster=SimpleNamespace(ROOT=Path('/not-written'),kubectl=dry_run,host_ports_free=lambda:True,private_edge_ports_free=lambda:True)
        doc=m.edge.private._canonical({'version':1,'kind':'combined-fresh-edge-stage','scope':rec.scope,'cluster_uid':rec.cluster_uid,'plan_sha256':'a'*64,'intent_sha256':'b'*64,'edge_sha256':digest,'zero_sha256':j.digest(m.edge.private._canonical(zero)),'services_sha256':'c'*64,'activation':False})
        args=dict(cluster=cluster,edge_render=rows,edge_sha256=digest,stage_sha256=j.digest(doc),expected_ids=ids,
                  expected_plan_sha256='a'*64,expected_intent_sha256='b'*64,record=rec,journal=None,marker_raw=None,source=None,ha=None,scope=rec.scope,paired_raw=None,paired_sha256=None)
        if mutation:mutation(objs,args)
        with patch.object(m.combined,'require_bound',return_value={'activation':False}),patch.object(m.runtime,'verify_paired_runtime',return_value={'scope':rec.scope,'activation':False}),patch.object(m.edge.private,'_read',return_value=doc),patch.object(m.fence,'service_digest',return_value='c'*64),patch.object(m.fresh,'_get',return_value={'kind':'List','apiVersion':'v1','items':[]}),patch.object(m.edge,'_get',side_effect=lambda cluster,kind,name:objs[name]):
            return m.prepare(**args)
    def test_exact_cas(self):
        requests=self.run_plan()
        self.assertEqual([x.path.rsplit('/',1)[1] for x in requests],['coturn','haproxy'])
        for req in requests:
            self.assertEqual(req.method,'PATCH')
            self.assertEqual([i['path'] for i in req.body],['/metadata/uid','/metadata/resourceVersion','/spec','/spec/replicas'])
            self.assertEqual(req.body[2]['value']['replicas'],0)
            self.assertEqual(req.body[-1],{'op':'replace','path':'/spec/replicas','value':1})
    def test_refuse_drift(self):
        changes=[
            lambda d,a:d['haproxy']['metadata'].update(uid='00000000-0000-0000-0000-000000000099'),
            lambda d,a:d['coturn']['spec'].update(replicas=1),
            lambda d,a:d['coturn']['spec']['template']['spec'].update(nodeName='unexpected'),
            lambda d,a:d['haproxy-a123456789']['data'].update(extra='unreviewed'),
            lambda d,a:d['coturn']['status'].update(observedGeneration=0),
            lambda d,a:d['haproxy']['status'].update(terminatingReplicas=1),
            lambda d,a:a.update(stage_sha256='0'*64),
            lambda d,a:a.update(scope='approved-real-provider'),
            lambda d,a:d['haproxy']['metadata'].update(resourceVersion='not-a-version'),
        ]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(q.QuiesceError):self.run_plan(change)

class ExecuteTests(unittest.TestCase):
    def exercise(self, *, changed_scope=False, already=False, fail_first=False, stale=False):
        import tempfile
        from datetime import datetime,timezone,timedelta
        uid='00000000-0000-0000-0000-000000000001'
        requests=[]
        for name in ('coturn','haproxy'):
            requests.append(m.op.Request('PATCH','/apis/apps/v1/namespaces/'+m.edge.EDGE+'/deployments/'+name,[
                {'op':'test','path':'/metadata/uid','value':uid},
                {'op':'test','path':'/metadata/resourceVersion','value':'123'},
                {'op':'test','path':'/spec','value':{'replicas':0}},
                {'op':'replace','path':'/spec/replicas','value':1}]))
        stage_raw=b'stage';stage=j.digest(stage_raw);rec=SimpleNamespace(origin='fresh-recovery',scope='synthetic-fixture',cluster_uid=uid)
        stamp=datetime.now(timezone.utc)-timedelta(seconds=80 if stale else 0)
        proof=m.edge.private._canonical({'version':1,'scope':'synthetic-fixture','cluster_uid':uid,'stage_sha256':stage,'observed_at':stamp.isoformat(),'endpoint':'synthetic-loopback:24443','tls_reachable':False,'probe_id':'a'*64})
        state={'metadata':{'uid':uid,'generation':2,'name':'coturn','namespace':m.edge.EDGE},
               'apiVersion':'apps/v1','kind':'Deployment','spec':{'replicas':1},'status':{'observedGeneration':2,'replicas':1,'readyReplicas':1,'availableReplicas':1,'updatedReplicas':1}}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);marker=j.COMBINED_EDGE_START_ATTEMPT_NAME
            if already:(root/marker).touch()
            mutations=[];written={m.edge.INTENT:stage_raw}
            def write(root,name,raw):
                written[name]=raw;(root/name).touch()
            def kubectl(*a,**kw):
                if a[0]=='patch':
                    self.assertIn(marker,written);mutations.append(a[2])
                    if fail_first:raise RuntimeError('uncertain patch')
                    result=copy.deepcopy(state);result['metadata']['name']=a[2]
                    return json.dumps(result)
                self.assertEqual(a[:2],('rollout','status'));return ''
            cluster=SimpleNamespace(ROOT=root,kubectl=kubectl)
            with patch('os.geteuid',return_value=0),patch('socket.gethostname',return_value='vault-k3s-restore-test'),patch.object(Path,'is_file',return_value=True),patch('subprocess.check_output',return_value='kvm\n'),patch('scripts.vps.cnpg_activation_entry.require_lock'),patch.object(m,'prepare',return_value=tuple(requests)),patch.object(m.edge.private,'_read',side_effect=lambda r,n:written[n]),patch.object(m.edge.private,'_write',side_effect=write),patch.object(m.edge,'_get',return_value=state):
                args=dict(cluster=cluster,record=rec,scope='approved-real-provider' if changed_scope else rec.scope,stage_sha256=stage,negative_probe_raw=proof,negative_probe_sha256=j.digest(proof))
                if changed_scope or already or stale:
                    with self.assertRaises(q.QuiesceError):m.execute_synthetic(**args)
                    self.assertEqual(mutations,[])
                elif fail_first:
                    with self.assertRaises(RuntimeError):m.execute_synthetic(**args)
                    self.assertEqual(mutations,['coturn'])
                    with self.assertRaises(q.QuiesceError):m.execute_synthetic(**args)
                    self.assertEqual(mutations,['coturn'])
                else:
                    value=m.execute_synthetic(**args)
                    self.assertFalse(value['activation'])
                    self.assertEqual(mutations,['coturn','haproxy'])
                    self.assertIn(marker,written)
    def test_patch_attempt_is_durable_and_ordered(self):self.exercise()
    def test_rejects_nonfixture_prior_attempt_stale_proof(self):
        for key in ('changed_scope','already','stale'):
            with self.subTest(key=key):self.exercise(**{key:True})
    def test_uncertain_patch_cannot_retry(self):self.exercise(fail_first=True)
