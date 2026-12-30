from dataclasses import asdict,replace
from types import SimpleNamespace
from unittest.mock import patch
import unittest
from scripts.vps import nats_backup_idle_abort_recover as a,nats_cutover_storage as storage
from tests.ops.test_nats_backup_idle_media import Tests as MediaTests
from tests.ops.test_cnpg_nats_active_profile import record,REPLICAS
from tests.ops.test_nats_cutover_edge_fence import uid

class Tests(unittest.TestCase):
    def setUp(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.intent=f.intent;self.cluster=SimpleNamespace(ROOT=a.ledger.ROOT,kubectl=lambda *a,**kw:None);self.events=[];self.fail=False
        r=replace(record('approved-real-provider'),cluster_uid=f.intent.cluster_uid,deployed_commit=f.intent.deployed_commit)
        self.value=a.ledger.active.CombinedProfile(r,'7'*64,'8'*64,'9'*64,REPLICAS,'5'*64,'6'*64);self.marker=b'fixture'
        raw=a.private._canonical({'version':1,'kind':'real-idle-applications-stop-attempt','intent_sha256':a.j.digest(self.intent.encode()),'media_identity':asdict(f.identity)})
        (f.stage/'applications-stop-attempt.json').write_bytes(raw)
        tr=f.f.t;scale=tr.scale_patch
        def changed(namespace,name,ops,*,timeout):
            self.assertTrue((f.stage/'abort-recovery-attempt.json').is_file());self.assertTrue((f.stage/('abort-resume-'+name+'.json')).is_file());scale(namespace,name,ops,timeout=timeout)
            if ops[-1]['value']>0:
                state=tr.states[name];pods=tuple(replace(p,uid=uid(5000+a.j.DEPLOYMENTS.index(name)*10+i)) for i,p in enumerate(state.pods));tr.states[name]=replace(state,pods=pods)
                tr.containers[name]=[replace(x,pod_uid=p.uid) for x,p in zip(tr.containers[name],pods)]
        tr.scale_patch=changed
        def read(root,name,*args):return self.marker if name==a.ledger.cnpg.MARKER_NAME else (root/name).read_bytes()
        for obj,n,kw in ((a.ledger,'_guard',{'return_value':self.value}),(a.ledger,'_path',{'return_value':f.stage}),(a.private,'_read',{'side_effect':read}),
            (a.ledger.cnpg,'parse_active_profile',{'return_value':'profile'}),(a.target,'TargetTransport',{'return_value':tr}),(a.backend,'Backend',{'return_value':f.f.b}),
            (a.operational,'build',{'return_value':{}}),(a,'_reviewed_apps',{'return_value':'a'*64}),(a.edge,'observe_fenced',{'return_value':a.edge.Observation(f.intent.edge_uid,'20','b'*64,object())}),
            (a.edge,'_snapshot',{'return_value':(f.intent.edge_uid,'20',{'replicas':0})}),(a.data,'_live_storage',{'return_value':({},storage.FreshStorageEvidence(None,()),f.identity,{},())})):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
    def retain(self,raw):self.events.append(raw);return a.j.digest(raw)
    def recover(self):return a.recover(cluster=self.cluster,intent=self.intent,baseline=object(),outside_observer=lambda:None,fence_sha256='b'*64,source=[],ha=[],data_render=[],jobs=[],expected_phase_sha256=self.f.digest,retain=self.retain)
    def observe(self,digest):return a.observe_recovered(cluster=self.cluster,intent=self.intent,baseline=object(),outside_observer=lambda:None,fence_sha256='b'*64,source=[],ha=[],data_render=[],jobs=[],expected_recovery_sha256=digest)
    def test_recovered_receipt_independently_reopened_without_scale(self):
        r=self.recover();patches=list(self.f.f.t.patches);events=list(self.events)
        self.assertEqual(self.observe(r.proof_sha256),r)
        self.assertEqual(self.f.f.t.patches,patches);self.assertEqual(self.events,events);self.assertFalse(r.edge_reopened)
        with self.assertRaises(a.q.QuiesceError):self.observe('e'*64)
    def test_recovered_receipt_rejects_replaced_pod_and_storage(self):
        r=self.recover();tr=self.f.f.t;old=tr.states['auth'];tr.states['auth']=replace(old,pods=(replace(old.pods[0],uid=uid(9998)),))
        with self.assertRaises(a.q.QuiesceError):self.observe(r.proof_sha256)
        tr.states['auth']=old
        with patch.object(a.data,'_live_storage',return_value=({'changed':True},storage.FreshStorageEvidence(None,()),self.f.identity,{},())):
            with self.assertRaises(a.q.QuiesceError):self.observe(r.proof_sha256)
        self.assertEqual(len(tr.patches),10)
    def test_tampered_receipt_refused_even_when_local_hash_supplied(self):
        r=self.recover();path=self.f.stage/'abort-applications-recovered.json';doc=a.k.strict_json(path.read_bytes());doc['backup_authenticated']=True
        raw=a.private._canonical(doc);path.write_bytes(raw)
        with self.assertRaises(a.q.QuiesceError):self.observe(r.proof_sha256)
        with self.assertRaises(a.q.QuiesceError):self.observe(a.j.digest(raw))
    def test_explicit_recovery_exact_auth_first_no_edge_or_backup_claim(self):
        r=self.recover();self.assertEqual(len(r.applications),5);self.assertFalse(r.backup_authenticated);self.assertFalse(r.edge_reopened);self.assertEqual(self.f.phase,2)
        self.assertEqual(self.f.f.t.patches[5:],[(n,3 if n=='gateway' else 1) for n in ('auth',*reversed(a.q.STOP_ORDER))]);self.assertTrue((self.f.stage/'abort-applications-recovered.json').is_file())
        with self.assertRaises(a.q.QuiesceError):self.recover()
    def test_replaced_controller_refused_before_any_mutation(self):
        state=self.f.f.t.states['auth'];self.f.f.t.states['auth']=replace(state,uid=uid(9999))
        with self.assertRaises(a.q.QuiesceError):self.recover()
        self.assertEqual(len(self.f.f.t.patches),5);self.assertEqual(self.events,[])
    def test_exact_paused_minio_resumed_before_apps(self):
        self.f.phase=3;self.f.state='PAUSED';raw=a.private._canonical({'kind':'idle-media-pause-intent','operation_id':self.intent.operation_id,'identity':asdict(self.f.identity),'activation':False})
        (self.f.stage/'media-pause-intent.json').write_bytes(raw);(self.f.stage/a.ledger._phase_name(2)).write_bytes(a.private._canonical({'proof_sha256':a.j.digest(raw)}))
        result=self.recover();self.assertEqual(self.f.state,'RUNNING');self.assertIn('resume',self.f.events);self.assertFalse(result.backup_authenticated)
    def test_replaced_minio_never_resumed_even_if_running(self):
        self.f.identity=replace(self.f.identity,container_id='containerd://'+'f'*64)
        with self.assertRaises(a.q.QuiesceError):self.recover()
        self.assertEqual(len(self.f.f.t.patches),5);self.assertFalse((self.f.stage/'abort-applications-recovered.json').exists())
    def phase_three(self,status='RUNNING'):
        self.f.phase=3;self.f.state=status;raw=a.private._canonical({'kind':'idle-media-pause-intent','operation_id':self.intent.operation_id,'identity':asdict(self.f.identity),'activation':False})
        (self.f.stage/'media-pause-intent.json').write_bytes(raw);(self.f.stage/a.ledger._phase_name(2)).write_bytes(a.private._canonical({'proof_sha256':a.j.digest(raw)}))
    def test_phase_three_already_running_never_fabricates_media_resume(self):
        self.phase_three();result=self.recover();self.assertEqual(self.f.state,'RUNNING');self.assertNotIn('resume',self.f.events);self.assertFalse((self.f.stage/'abort-media-resume-attempt.json').exists());self.assertFalse(result.backup_authenticated)
    def test_phase_three_minio_paused_after_app_ack_no_app_cas(self):
        self.phase_three();retain=self.retain
        def changed(raw):
            value=retain(raw)
            if a.k.strict_json(raw)['kind']=='real-idle-abort-app-resume-attempt':self.f.state='PAUSED'
            return value
        with patch.object(self,'retain',side_effect=changed),self.assertRaisesRegex(a.q.QuiesceError,'MinIO task/PVC changed'):self.recover()
        self.assertEqual(len(self.f.f.t.patches),5);self.assertFalse((self.f.stage/'abort-applications-recovered.json').exists())
if __name__=='__main__':unittest.main()
