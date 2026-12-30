from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch
import unittest
from scripts.vps import nats_backup_idle_resume as r
from tests.ops.test_nats_backup_idle_media import Tests as MediaTests
from tests.ops.test_nats_cutover_edge_fence import uid
from tests.ops.test_cnpg_nats_active_profile import record,REPLICAS

class Tests(unittest.TestCase):
    def setUp(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.h=f.h;self.intent=f.intent;self.cluster=SimpleNamespace(ROOT=r.ledger.ROOT,kubectl=lambda *a,**kw:None)
        f.phase=5;f.digest='a'*64;self.candidate=r.base.Candidate('20261229T000000Z','1'*64,'2'*64,'3'*64,f.digest)
        self.db={'status':'healthy'};self.tls=(('rpc','uid','rv'),);self.drift=False;self.fence='b'*64;self.proof='c'*64;self.events=[]
        rr=replace(record('approved-real-provider'),cluster_uid=f.intent.cluster_uid,deployed_commit=f.intent.deployed_commit)
        self.value=r.ledger.active.CombinedProfile(rr,'7'*64,'8'*64,'9'*64,REPLICAS,'5'*64,'6'*64)
        def digest(x):return r.j.digest(r.private._canonical(x))
        def stopped(**kw):
            c=r.data.cp.capture(self.h,timeout=30);return r.data.Observation(c,digest(self.db),f.identity,r.j.digest(rr.encode()),digest(self.tls),f.digest)
        def live(*args):return ({'status':'changed'} if self.drift else self.db,None,f.identity,{},self.tls)
        def read(root,name,*args):return b'fixture' if name==r.ledger.cnpg.MARKER_NAME else (root/name).read_bytes()
        def patcher(obj,n,**kw):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
        patcher(r.ledger,'_guard',return_value=self.value);patcher(r.private,'_read',side_effect=read);patcher(r.ledger.cnpg,'parse_active_profile',return_value='profile');patcher(r.data,'capture',side_effect=stopped)
        patcher(r.edge,'observe_fenced',return_value=r.edge.Observation(self.intent.edge_uid,'20',self.fence,object()));patcher(r.data,'_live_storage',side_effect=live);patcher(r,'_candidate',return_value=b'fixture')
        # The generic transport fixture uses shorthand UIDs for recreated Pods;
        # preserve the actual handle's scale/recovery behavior but assign valid UUIDs.
        tr=f.f.t;scale=tr.scale_patch
        def changed(namespace,name,ops,*,timeout):
            scale(namespace,name,ops,timeout=timeout)
            if ops[-1]['value']>0:
                state=tr.states[name];pods=tuple(replace(p,uid=uid(5000+r.j.DEPLOYMENTS.index(name)*10+i)) for i,p in enumerate(state.pods));tr.states[name]=replace(state,pods=pods)
                tr.containers[name]=[replace(x,pod_uid=p.uid) for x,p in zip(tr.containers[name],pods)]
        tr.scale_patch=changed
    def retain(self,raw):self.events.append('retain');return r.j.digest(raw)
    def resume(self):return r.resume(cluster=self.cluster,intent=self.intent,handle=self.h,candidate=self.candidate,expected_candidate_sha256=self.proof,baseline=object(),outside_observer=lambda:None,fence_sha256=self.fence,source=[],ha=[],retain=self.retain)
    def test_exact_application_resume_auth_first_new_pods_still_fenced(self):
        result=self.resume();self.assertEqual(self.f.phase,6);self.assertEqual(self.events,['retain','retain']);self.assertFalse(result.backup_verified)
        self.assertEqual(self.f.f.t.patches[5:],[(n,3 if n=='gateway' else 1) for n in ('auth',*reversed(r.q.STOP_ORDER))]);self.assertEqual(len(result.applications),5)
    def test_changed_candidate_before_resume_blocks(self):
        with patch.object(r,'_candidate',side_effect=r.q.QuiesceError('changed',code='fixture')),self.assertRaises(r.q.QuiesceError):self.resume()
        self.assertEqual(len(self.f.f.t.patches),5);self.assertEqual(self.f.phase,5)
    def test_data_drift_after_resume_stays_pending_no_repeat(self):
        self.drift=True
        with self.assertRaises(r.q.QuiesceError):self.resume()
        self.assertEqual(self.f.phase,5);self.assertEqual(len(self.f.f.t.patches),10);self.assertTrue((self.f.stage/'applications-resume-attempt.json').is_file());self.assertFalse((self.f.stage/'applications-resumed.json').exists())
        with self.assertRaises(r.q.QuiesceError):self.resume()
        self.assertEqual(len(self.f.f.t.patches),10)
if __name__=='__main__':unittest.main()
