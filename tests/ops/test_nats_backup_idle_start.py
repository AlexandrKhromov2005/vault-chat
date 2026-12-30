from dataclasses import replace
from datetime import datetime,timezone
from types import SimpleNamespace
from unittest.mock import patch
import copy,json,unittest
from scripts.vps import nats_backup_idle_start as s
from tests.ops.test_nats_quiesce_idle_producers import Tests as ProducerTests
from tests.ops.test_nats_quiesce_idle_final_auth import Tests as FinalTests
from tests.ops.test_nats_backup_idle_media import Tests as MediaTests
from tests.ops.test_cnpg_nats_active_profile import record,REPLICAS
from tests.ops.test_cnpg_nats_fresh_edge import FreshEdgeTests
from tests.ops.test_nats_cutover_edge_fence import EdgeFenceTests,uid

class MutationGuardTests(unittest.TestCase):
    def test_exact_original_targets_and_guard_before_first_stop(self):
        f=ProducerTests();f.setUp();self.addCleanup(f.doCleanups);original=tuple(s.q._target_from_state(f.t.states[n]) for n in s.q.FIXED_DEPLOYMENTS)
        with self.assertRaises(s.q.QuiesceError):s.producers.quiesce(f.b,cluster_uid=f.t.cluster_uid,timeout=150,expected_targets=original[:-1],before_mutation=lambda:None)
        self.assertEqual(f.t.patches,[])
        def deny():raise s.q.QuiesceError('fixture guard',code='fixture')
        with self.assertRaises(s.q.QuiesceError):s.producers.quiesce(f.b,cluster_uid=f.t.cluster_uid,timeout=150,expected_targets=original,before_mutation=deny)
        self.assertEqual(f.t.patches,[])
    def test_guard_after_watches_prevents_auth_scale_and_recovers(self):
        f=FinalTests();f.setUp();self.addCleanup(f.doCleanups)
        def deny():raise s.q.QuiesceError('fixture guard',code='fixture')
        with self.assertRaises(s.q.QuiesceError):s.final.stop_final_auth(f.h,timeout=120,before_mutation=deny)
        self.assertNotIn(('auth',0),f.t.patches);self.assertEqual(f.t.states['gateway'].replicas,3)

class ReviewedTests(unittest.TestCase):
    def test_exclusively_existing_server_dry_run_no_force(self):
        wanted,_=FreshEdgeTests().fixture();seen=copy.deepcopy(wanted)
        for i,row in enumerate(seen):row['metadata'].update(uid=uid(i+100),resourceVersion='10')
        calls=[]
        def ctl(*args,**kw):calls.append(args);return json.dumps({'apiVersion':'v1','kind':'List','items':seen})
        cluster=SimpleNamespace(MANIFESTS=s.Path('/fixture'),render=lambda *a:None,kubectl=ctl)
        with patch.object(s.db,'_render_layer',return_value=wanted):
            value=s._reviewed_edge(cluster,{});self.assertEqual(value['metadata']['name'],'haproxy');self.assertEqual(len(calls),3)
            self.assertIn('--dry-run=server',calls[1]);self.assertNotIn('--force-conflicts',calls[1]);self.assertEqual(calls[0][0],calls[2][0])

class StartTests(unittest.TestCase):
    def setUp(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.now=datetime.now(timezone.utc);self.marker=b'fixture';self.ha_raw=b'fixture-ha';self.events=[];f.phase=0;f.digest='0'*64
        r=replace(record('approved-real-provider',marker=s.j.digest(self.marker)),cluster_uid=f.intent.cluster_uid,deployed_commit=f.intent.deployed_commit)
        self.value=s.ledger.active.CombinedProfile(r,'7'*64,'8'*64,'9'*64,REPLICAS,'5'*64,'6'*64);self.cluster=SimpleNamespace(ROOT=f.root,MANIFESTS=f.root,environment=lambda *a:{},render=lambda *a:None,kubectl=lambda *a,**kw:None)
        self.original=f.h._producer.evidence.original_targets;self.rows=f.intent.deployments;self.x,self.y,_=EdgeFenceTests().fixture();self.observed=self.x['observed'];self.observed['metadata']['uid']=uid(9999)
        def begin(intent):self.events.append('begin');f.digest=s.j.digest(intent.encode());return f.digest
        def fence(**kw):
            self.events.append('fence');intent=kw['intent'];stage=s.media._stage(intent);(stage/'edge-fenced.json').write_bytes(b'fence');f.phase=1;f.digest='a'*64;return f.digest
        def snap(cluster,intent,baseline,replicas):return intent.edge_uid,intent.edge_resource_version if replicas else '20',dict(self.observed['spec'],replicas=replicas)
        def stop(b,*,cluster_uid,timeout,expected_targets,before_mutation):
            self.assertEqual(expected_targets,self.original);before_mutation();self.events.append('producers');return f.h._producer
        def auth(h,*,timeout,before_mutation):before_mutation();self.events.append('auth');return f.h
        def read(root,name,*args):return self.marker if name==s.ledger.cnpg.MARKER_NAME else self.ha_raw if name==s.ledger.nats_profile.NATS_HA_MARKER_NAME else (root/name).read_bytes()
        for obj,n,kw in ((s.ledger,'ROOT',{'new':f.root}),(s.ledger.entry,'require_lock',{}),(s.ledger.active,'read',{'side_effect':lambda *a,**kw:self.value}),
            (s.ledger,'_guard',{'side_effect':lambda *a,**kw:self.value}),(s.active_entry,'verify_existing',{'side_effect':lambda *a:{'marker_sha256':s.j.digest(self.value.encode()),'activation_performed':False}}),
            (s.db,'_render_layer',{'return_value':[]}),(s.target,'TargetTransport',{'return_value':f.f.t}),(s.backend,'Backend',{'return_value':f.f.b}),
            (s,'_original',{'return_value':(self.original,self.rows)}),(s.collect,'collect',{'return_value':f.h._producer.evidence.anchor}),(s,'_reviewed_edge',{'return_value':self.observed}),
            (s.edge.fresh,'_get',{'return_value':self.x['services']}),(s.private,'_read',{'side_effect':read}),(s.ledger,'begin',{'side_effect':begin}),
            (s.edge,'fence',{'side_effect':fence}),(s.edge,'observe_fenced',{'side_effect':lambda **kw:s.edge.Observation(kw['intent'].edge_uid,'20',s.j.digest(b'fence'),object())}),
            (s.edge,'_snapshot',{'side_effect':snap}),(s.producers,'quiesce',{'side_effect':stop}),(s.final,'stop_final_auth',{'side_effect':auth})):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
    def positive(self):return s.edge.real.m.OutsideFence('f'*64,self.now,True)
    def start(self):return s.start(cluster=self.cluster,positive_observer=self.positive,outside_observer=lambda:None,retain=s.j.digest)
    def test_preflight_edge_then_exact_producers_auth_and_stopped_phase(self):
        result=self.start();self.assertEqual(self.events,['begin','fence','producers','auth']);self.assertEqual(self.f.phase,2);self.assertFalse(result.backup_authorized)
        self.assertTrue((s.media._stage(result.intent)/'applications-stopped.json').is_file())
    def test_synthetic_profile_refused_before_any_mutation(self):
        self.value=replace(self.value,runtime=replace(self.value.runtime,scope='synthetic-fixture'))
        with self.assertRaises(s.q.QuiesceError):self.start()
        self.assertEqual(self.events,[])
if __name__=='__main__':unittest.main()
