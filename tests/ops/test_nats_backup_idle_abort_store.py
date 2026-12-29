from dataclasses import asdict,replace
from datetime import datetime,timezone,timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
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
if __name__=='__main__':unittest.main()
