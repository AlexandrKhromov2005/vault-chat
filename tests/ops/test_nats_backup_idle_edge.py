from dataclasses import replace
from datetime import datetime,timezone,timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
import copy,json,unittest
from scripts.vps import nats_backup_idle_edge as e
from tests.ops.test_nats_backup_idle_journal import Tests as JournalTests
from tests.ops.test_nats_cutover_edge_fence import EdgeFenceTests

class Tests(unittest.TestCase):
    def setUp(self):
        f=JournalTests();f.setUp();self.now=f.now; x,y,_=EdgeFenceTests().fixture();self.spec=x['defaulted'];self.raw=e.private._canonical(self.spec)
        self.intent=replace(f.i,edge_spec_sha256=e.j.digest(self.raw));self.base=e.Baseline(e.j.digest(self.intent.encode()),self.raw,e.edge.service_digest(x['services']),'a'*64,self.now-timedelta(seconds=1))
        self.positive=e.real.m.OutsideFence(self.base.probe_id,self.base.observed_at,True);self.negative=e.real.m.OutsideFence(self.base.probe_id,self.now,False)
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.stage=Path(self.tmp.name);self.cluster=SimpleNamespace(ROOT=e.ledger.ROOT,kubectl=lambda *a,**kw:None)
        self.count=0;self.sha=e.j.digest(self.intent.encode());self.events=[];self.replica=1;self.fail=False
        def snap(cluster,intent,base,replicas):
            self.assertEqual(self.replica,replicas);return intent.edge_uid,intent.edge_resource_version if replicas else '19',dict(self.spec,replicas=replicas)
        def mutate(cluster,request,replicas):
            self.assertEqual(request.body,e.real._request(self.intent.edge_uid,self.intent.edge_resource_version,self.spec,0).body)
            self.assertTrue((self.stage/'edge-fence-attempt.json').is_file());self.assertEqual(self.events,['retain','retain']);self.replica=0;self.events.append('patch')
            if self.fail:raise OSError('lost response')
        def advance(intent,*,phase,expected_previous_sha256,proof_sha256,observed_at):
            self.assertEqual(phase,'edge_fenced');self.assertEqual(expected_previous_sha256,self.sha);self.count=1;self.sha='b'*64;self.events.append('advance');return self.sha
        for obj,n,kw in ((e.ledger,'_guard',{}),(e.ledger,'_directory',{}),(e.media,'_stage',{'return_value':self.stage}),(e.ledger,'read_chain',{'side_effect':lambda *a:(self.count,self.sha,self.now,frozenset())}),
            (e.ledger,'advance',{'side_effect':advance}),(e.private,'_read',{'side_effect':lambda d,n:(d/n).read_bytes()}),
            (e.private,'_write',{'side_effect':lambda d,n,r:(d/n).write_bytes(r)}),(e,'_snapshot',{'side_effect':snap}),(e.real,'_patch',{'side_effect':mutate})):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
    def retain(self,raw):self.events.append('retain');return e.j.digest(raw)
    def fence(self,**changes):return e.fence(**dict(cluster=self.cluster,intent=self.intent,baseline=self.base,positive=self.positive,outside_observer=lambda:self.negative,retain=self.retain,expected_previous_sha256=self.sha,**changes))
    def test_exact_persist_before_only_patch_and_advance_after_negative(self):
        self.assertEqual(self.fence(),'b'*64);self.assertEqual(self.events,['retain','retain','patch','retain','advance']);self.assertEqual(self.replica,0)
    def test_wrong_probe_or_intent_fails_before_mutation(self):
        self.positive=replace(self.positive,probe_id='b'*64)
        with self.assertRaises(e.q.QuiesceError):self.fence()
        self.assertEqual(self.events,[])
    def test_positive_without_negative_stays_pending(self):
        self.negative=replace(self.negative,reachable=True)
        with self.assertRaises(e.q.QuiesceError):self.fence()
        self.assertEqual(self.events,['retain','retain','patch']);self.assertEqual(self.count,0)
        with self.assertRaises(e.q.QuiesceError):self.fence()
    def test_lost_response_not_retried(self):
        self.fail=True
        with self.assertRaises(OSError):self.fence()
        self.assertEqual(self.count,0)
        with self.assertRaises(e.q.QuiesceError):self.fence()
        self.assertEqual(self.events.count('patch'),1)
    def test_baseline_canonical_and_original_spec_hash(self):
        self.base=replace(self.base,spec_raw=self.raw+b' ')
        with self.assertRaises(e.q.QuiesceError):self.fence()
        self.assertEqual(self.events,[])
    def test_retained_fence_must_keep_exact_phase_and_fresh_negative(self):
        self.fence();raw=(self.stage/'edge-fenced.json').read_bytes();sha=e.j.digest(raw)
        (self.stage/e.ledger._phase_name(0)).write_bytes(e.private._canonical({'proof_sha256':sha}))
        with patch.object(e.ledger,'_path',return_value=self.stage):
            args=dict(cluster=self.cluster,intent=self.intent,baseline=self.base,outside_observer=lambda:self.negative,proof_sha256=sha)
            result=e.observe_fenced(**args);self.assertFalse(result.backup_authorized);self.assertEqual(result.edge_rv,'19')
            self.negative=replace(self.negative,reachable=True)
            with self.assertRaises(e.q.QuiesceError):e.observe_fenced(**args)
            (self.stage/'edge-fenced.json').write_bytes(raw+b' ')
            with self.assertRaises(e.q.QuiesceError):e.observe_fenced(**args)

class SnapshotTests(unittest.TestCase):
    def test_live_zero_spec_listener_and_services_are_checked(self):
        f=JournalTests();f.setUp();x,y,_=EdgeFenceTests().fixture();spec=x['defaulted'];raw=e.private._canonical(spec)
        stopped=y['observed'];intent=replace(f.i,edge_uid=stopped['metadata']['uid'],edge_spec_sha256=e.j.digest(raw))
        base=e.Baseline(e.j.digest(intent.encode()),raw,e.edge.service_digest(x['services']),'a'*64,f.now-timedelta(seconds=1))
        cluster=SimpleNamespace(ROOT=e.ledger.ROOT,run=lambda *a,**kw:'')
        def get(c,kind,*a,**kw):return {'deployment':stopped,'services':y['services'],'pods':y['pods']}[kind]
        with patch.object(e.fresh,'_uid',return_value=intent.cluster_uid),patch.object(e.fresh,'_get',side_effect=get):
            self.assertEqual(e._snapshot(cluster,intent,base,0)[:2],(intent.edge_uid,'12'))
            stopped['metadata']['generation']=99
            with self.assertRaises(e.q.QuiesceError):e._snapshot(cluster,intent,base,0)
            stopped['metadata']['generation']=2;cluster.run=lambda *a,**kw:'LISTEN'
            with self.assertRaises(e.q.QuiesceError):e._snapshot(cluster,intent,base,0)
            cluster.run=lambda *a,**kw:'';y['services']['items'][0]['spec']['type']='NodePort'
            with self.assertRaises(e.q.QuiesceError):e._snapshot(cluster,intent,base,0)

class ContainmentSnapshotTests(unittest.TestCase):
    def setUp(self):
        f=JournalTests();f.setUp();self.addCleanup(f.doCleanups);x,_,_=EdgeFenceTests().fixture();self.spec=x['defaulted'];raw=e.private._canonical(self.spec)
        self.deployment=x['observed'];self.deployment['metadata'].update(generation=2,resourceVersion='20');self.deployment['status']={'observedGeneration':1,'readyReplicas':0}
        self.intent=replace(f.i,edge_uid=self.deployment['metadata']['uid'],edge_spec_sha256=e.j.digest(raw));self.base=e.Baseline(e.j.digest(self.intent.encode()),raw,e.edge.service_digest(x['services']),'a'*64,f.now-timedelta(seconds=1))
        self.namespace={'apiVersion':'v1','kind':'Namespace','metadata':{'name':'kube-system','uid':self.intent.cluster_uid,'resourceVersion':'5'}}
        self.services=x['services'];self.calls=[];self.failures=0;self.always=False
        def get(*args,**kw):
            self.calls.append(args[1]);self.assertEqual(args[0],'get');self.assertEqual(kw['timeout'],20)
            if args[1]=='deployment' and (self.failures or self.always):
                self.failures=max(0,self.failures-1);raise OSError('fixture transport read')
            return json.dumps({'namespace':self.namespace,'deployment':self.deployment,'services':self.services}[args[1]])
        self.cluster=SimpleNamespace(ROOT=e.ledger.ROOT,kubectl=get)
    def snapshot(self):return e._containment_snapshot(self.cluster,self.intent,self.base)
    def test_exact_desired_spec_is_fenceable_even_if_rollout_not_converged(self):
        self.assertEqual(self.snapshot(),(self.intent.edge_uid,'20',self.spec));self.assertEqual(self.calls,['namespace','deployment','services','namespace'])
        def get(c,kind,*a,**kw):return {'deployment':self.deployment,'services':self.services}[kind]
        with patch.object(e.fresh,'_uid',return_value=self.intent.cluster_uid),patch.object(e.fresh,'_get',side_effect=get):
            with self.assertRaises(e.q.QuiesceError):e._snapshot(self.cluster,self.intent,self.base,1)
    def test_transport_read_retries_bounded_before_any_mutation(self):
        self.failures=2;self.assertEqual(self.snapshot()[:2],(self.intent.edge_uid,'20'));self.assertEqual(self.calls.count('deployment'),3)
        self.calls.clear();self.always=True
        with self.assertRaises(OSError):self.snapshot()
        self.assertEqual(self.calls,['namespace','deployment']*e.CONTAINMENT_READ_ATTEMPTS)
    def test_wrong_cluster_original_uid_spec_or_services_never_retried(self):
        original=copy.deepcopy(self.deployment);namespace=copy.deepcopy(self.namespace);services=copy.deepcopy(self.services)
        for mutate in (lambda:self.namespace['metadata'].update(uid=self.intent.edge_uid),
            lambda:self.deployment['metadata'].update(uid=self.intent.cluster_uid),lambda:self.deployment['metadata'].update(resourceVersion='bad version'),
            lambda:self.deployment['spec'].update(replicas=2),lambda:self.deployment['spec']['template']['spec'].update(hostNetwork=False),
            lambda:self.services['items'][0]['spec'].update(type='NodePort')):
            self.deployment=copy.deepcopy(original);self.namespace=copy.deepcopy(namespace);self.services=copy.deepcopy(services);self.calls.clear();mutate()
            with self.assertRaises(e.q.QuiesceError):self.snapshot()
            self.assertLessEqual(self.calls.count('deployment'),1)

if __name__=='__main__':unittest.main()
