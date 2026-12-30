from dataclasses import asdict,replace
from datetime import datetime,timezone,timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from scripts.vps import nats_backup_idle_abort_store as a
from tests.ops.test_nats_backup_idle_store import Tests as StoreTests

class Tests(unittest.TestCase):
    def setUp(self):
        s=StoreTests();s.setUp();self.addCleanup(s.doCleanups);s.prefix(stop=7);self.s=s;self.intent=s.intent
        self.pin=a.AbortPin(a.history.RecoveryPin.capture(s.store),5,'a'*64,'b'*64);tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.store=a.Store(Path(tmp.name),self.pin,s.root)
        self.observed=[asdict(a.q.DeploymentState(a.q.NAMESPACE,x.name,x.uid,0,(),False)) for x in self.intent.deployments]
        self.order=('auth',*reversed(a.q.STOP_ORDER));self.ready=s.ready
    def doc(self,kind,version=1,**kw):return a.private._canonical({'version':version,'kind':kind,'intent_sha256':a.j.digest(self.intent.encode()),'activation':False,**kw})
    def retain(self,raw):return self.store.retain(raw,negative=a.edge.real.m.OutsideFence(self.s.pin.probe_id,datetime.now(timezone.utc),False))
    def attempt(self):return self.retain(self.doc(a.ATTEMPT,phase_sha256=self.pin.phase_sha256,fence_sha256=dict(self.pin.original.prefix)[a.store.KINDS[3]],reviewed_apps_sha256='1'*64,observed=self.observed,backup_authenticated=False))
    def app(self,name,**changes):
        t=a.recovery._targets(self.intent)[name];v=a.read.DeploymentVersion(name,t.uid,'22',0);ops=(a.stop.build_final_auth_scale_patch if name=='auth' else a.stop.build_scale_patch)(t,v,action='resume')
        values=dict(recovery_sha256=self.store.digests[a.ATTEMPT],name=name,reviewed_apps_sha256='2'*64,patch=ops);values.update(changes);return self.retain(self.doc(a.APP,**values))
    def recovered(self,**changes):
        values=dict(attempt_sha256=self.store.digests[a.ATTEMPT],phase_sha256=self.pin.phase_sha256,fence_sha256=dict(self.pin.original.prefix)[a.store.KINDS[3]],storage_sha256='3'*64,applications=[asdict(x) for x in self.ready],backup_authenticated=False,edge_reopened=False);values.update(changes);return self.retain(self.doc(a.RECOVERED,version=2,**values))
    def test_exact_abort_sequence_and_never_completes_backup(self):
        self.attempt()
        for n in self.order:self.app(n)
        h=self.recovered();self.assertEqual(self.store.verify_recovered(),h)
        with self.assertRaises(a.q.QuiesceError):self.store.verify_complete()
        with self.assertRaises(a.q.QuiesceError):self.recovered()
    def test_wrong_order_cas_and_missing_recovery_refused(self):
        self.attempt()
        with self.assertRaises(a.q.QuiesceError):self.app(self.order[1])
        with self.assertRaises(a.q.QuiesceError):self.app('auth',patch=[])
        with self.assertRaises(a.q.QuiesceError):self.recovered()
        self.assertEqual(list(self.store.digests),[a.ATTEMPT])
    def test_recovered_cannot_claim_backup_or_reuse_stopped_pod(self):
        self.attempt()
        for n in self.order:self.app(n)
        with self.assertRaises(a.q.QuiesceError):self.recovered(backup_authenticated=True)
        with self.assertRaises(a.q.QuiesceError):self.recovered(applications=[asdict(x) for x in self.intent.deployments])
    def test_inconsistent_phase_and_stale_negative_refused(self):
        with self.assertRaises(a.q.QuiesceError):a.AbortPin(self.pin.original,1,'a'*64)
        raw=self.doc(a.ATTEMPT,phase_sha256=self.pin.phase_sha256,fence_sha256=dict(self.pin.original.prefix)[a.store.KINDS[3]],reviewed_apps_sha256='1'*64,observed=self.observed,backup_authenticated=False)
        with self.assertRaises(a.q.QuiesceError):self.store.retain(raw,negative=a.edge.real.m.OutsideFence(self.s.pin.probe_id,datetime.now(timezone.utc)-timedelta(seconds=40),False))
        self.assertEqual(self.store.digests,{})
    def test_original_prefix_tampering_refused(self):
        self.attempt();f=self.s.root/(a.store.KINDS[1]+'.json');f.write_bytes(f.read_bytes()+b' ')
        with self.assertRaises(a.q.QuiesceError):self.app('auth')
    def test_original_running_app_is_not_restarted_or_replaced(self):
        original=self.intent.deployments[0];self.observed[0]=asdict(a.q.DeploymentState(a.q.NAMESPACE,original.name,original.uid,original.replicas,tuple(a.q.PodIdentity(n,u) for n,u in original.pods),True))
        self.attempt()
        for n in self.order:
            if n!=original.name:self.app(n)
        with self.assertRaises(a.q.QuiesceError):self.recovered()
        self.ready=tuple(original if x.name==original.name else x for x in self.ready);self.recovered()
class PhaseThreeTests(unittest.TestCase):
    def setUp(self):
        f=StoreTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f
        original=f.retain
        class Stop(Exception):pass
        def until6(raw,**kw):
            if len(f.store.digests)==6:raise Stop
            return original(raw,**kw)
        f.retain=until6
        try:f.prefix()
        except Stop:pass
        self.assertEqual(len(f.store.digests),6);self.pin=a.AbortPin(a.history.RecoveryPin.capture(f.store),3,'a'*64,'b'*64)
        td=TemporaryDirectory();self.addCleanup(td.cleanup);self.store=a.Store(Path(td.name),self.pin,f.root);self.i=f.intent;self.fence=dict(self.pin.original.prefix)[a.store.KINDS[3]];self.order=('auth',*reversed(a.q.STOP_ORDER))
        self.observed=[asdict(a.q.DeploymentState(a.q.NAMESPACE,x.name,x.uid,0,(),False)) for x in self.i.deployments]
        self.attempt=self.retain(self.doc(a.ATTEMPT,phase_sha256=self.pin.phase_sha256,fence_sha256=self.fence,reviewed_apps_sha256='1'*64,observed=self.observed,backup_authenticated=False))
    def doc(self,kind,version=1,**kw):return a.private._canonical({'version':version,'kind':kind,'intent_sha256':a.j.digest(self.i.encode()),'activation':False,**kw})
    def retain(self,raw,observation=None):return self.store.retain(raw,negative=a.edge.real.m.OutsideFence(self.f.pin.probe_id,datetime.now(timezone.utc),False),media_observation=observation)
    def observe(self,raw,**changes):
        expected=self.store.media_requirement(raw);values=dict(requirement=expected,identity=expected.identity,status=expected.status,observed_at=datetime.now(timezone.utc));values.update(changes);return a.abort_media.Observation(**values)
    def app(self,name):
        t=a.recovery._targets(self.i)[name];v=a.read.DeploymentVersion(name,t.uid,'22',0);ops=(a.stop.build_final_auth_scale_patch if name=='auth' else a.stop.build_scale_patch)(t,v,action='resume')
        return self.doc(a.APP,recovery_sha256=self.attempt,name=name,reviewed_apps_sha256=str(self.order.index(name)+2)*64,patch=ops)
    def media(self):return self.doc(a.MEDIA,pause_sha256=self.pin.media_pause_sha256,identity=a.k.strict_json(self.store.original_docs[a.store.KINDS[4]])['media_identity'])
    def recovered(self):return self.doc(a.RECOVERED,version=2,attempt_sha256=self.attempt,phase_sha256=self.pin.phase_sha256,fence_sha256=self.fence,storage_sha256='3'*64,applications=[asdict(x) for x in self.f.ready],backup_authenticated=False,edge_reopened=False)
    def test_running_without_resume_requires_fresh_each_app_and_recovered(self):
        first=self.app(self.order[0]);self.assertEqual(self.store.media_requirement(first).status,'RUNNING')
        with self.assertRaisesRegex(a.q.QuiesceError,'independent exact phase-three MinIO'):self.retain(first)
        old=self.observe(first);self.retain(first,old)
        second=self.app(self.order[1])
        with self.assertRaises(a.q.QuiesceError):self.retain(second,old)
        self.retain(second,self.observe(second))
        for name in self.order[2:]:
            raw=self.app(name);self.retain(raw,self.observe(raw))
        raw=self.recovered()
        with self.assertRaises(a.q.QuiesceError):self.retain(raw)
        h=self.retain(raw,self.observe(raw));self.assertEqual(self.store.verify_recovered(),h);self.assertNotIn(a.MEDIA,self.store.digests)
        self.assertEqual(len({self.store.docs[a.APP+'-'+n]['reviewed_apps_sha256'] for n in self.order}),5)
    def test_paused_resume_attempt_requires_paused_then_apps_require_running(self):
        raw=self.media();expected=self.store.media_requirement(raw);self.assertEqual(expected.status,'PAUSED')
        for obs in (None,self.observe(raw,status='RUNNING'),self.observe(raw,identity=replace(expected.identity,claim_uid=self.i.edge_uid))):
            with self.assertRaises(a.q.QuiesceError):self.retain(raw,obs)
        self.retain(raw,self.observe(raw));first=self.app(self.order[0]);running=self.observe(first)
        for obs in (None,replace(running,status='PAUSED'),replace(running,identity=replace(running.identity,container_id='containerd://'+'f'*64)),replace(running,observed_at=datetime.now(timezone.utc)-timedelta(seconds=40))):
            with self.assertRaises(a.q.QuiesceError):self.retain(first,obs)
        self.retain(first,running);self.assertIn(a.MEDIA,self.store.digests)
    def test_wrong_cluster_pause_phase_or_receipt_binding_rejected(self):
        raw=self.app(self.order[0]);obs=self.observe(raw);expected=obs.requirement
        for req in (replace(expected,cluster_uid=self.i.edge_uid),replace(expected,pause_sha256='c'*64),replace(expected,phase_sha256='d'*64),replace(expected,receipt_sha256='e'*64)):
            with self.assertRaises(a.q.QuiesceError):self.retain(raw,replace(obs,requirement=req))
        self.assertEqual(list(self.store.digests),[a.ATTEMPT])
    def test_freshness_expiring_during_retention_no_ack(self):
        raw=self.app(self.order[0]);obs=self.observe(raw);now=obs.observed_at
        with patch.object(a.private,'_now',side_effect=[now,now,now+timedelta(seconds=40)]),self.assertRaisesRegex(a.q.QuiesceError,'freshness bound'):self.retain(raw,obs)
        self.assertIn(a.APP+'-'+self.order[0],self.store.digests) # retained but failure, never authorizes source CAS

if __name__=='__main__':unittest.main()
