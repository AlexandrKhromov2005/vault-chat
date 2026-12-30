from dataclasses import asdict,replace
from datetime import datetime,timezone,timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from scripts.vps import nats_backup_idle_store as s
from tests.ops.test_nats_backup_idle_journal import Tests as JournalTests
from tests.ops.test_nats_cutover_edge_fence import EdgeFenceTests,uid
from tests.ops.test_nats_ha_media_capture import fixture as media_fixture,check as media_check

class Tests(unittest.TestCase):
    def setUp(self):
        td=TemporaryDirectory();self.addCleanup(td.cleanup);self.root=Path(td.name);f=JournalTests();f.setUp();x,_,_=EdgeFenceTests().fixture();self.spec=x['defaulted'];self.services=x['services'];rows=tuple(replace(d,replicas=3,pods=tuple(('gateway-fixture-'+str(i),uid(8000+i)) for i in range(3))) if d.name=='gateway' else d for d in f.i.deployments);self.intent=replace(f.i,edge_spec_sha256=s.j.digest(s.private._canonical(self.spec)),deployments=rows)
        self.pin=s.Pin('1'*64,'2'*64,self.intent.cluster_uid,self.intent.deployed_commit,self.intent.combined_sha256,'7'*64,{'old_message_sha256':'8'*64,'attachment_sha256':'9'*64,'new_message_sha256':'a'*64});self.store=s.Store(self.root,self.pin)
        self.positive=s.edge.real.m.OutsideFence(self.pin.probe_id,self.intent.created_at-timedelta(seconds=1),True);self.negative=s.edge.real.m.OutsideFence(self.pin.probe_id,self.intent.created_at,False)
        self.ready=tuple(replace(d,pods=tuple((name+'-new',uid(5000+i*10+k)) for k,(name,_) in enumerate(d.pods))) for i,d in enumerate(self.intent.deployments));gw=self.ready[0]
        self.direct=[asdict(s.observer.Read(self.pin.probe_id,self.intent.created_at,pu,200,True,self.pin.challenge['old_message_sha256'],self.pin.challenge['attachment_sha256'])) for _,pu in gw.pods]
        self.outside=asdict(s.observer.Read(self.pin.probe_id,self.intent.created_at,None,200,True,self.pin.challenge['old_message_sha256'],self.pin.challenge['attachment_sha256']));self.authenticated=None
    def retain(self,raw,**changes):
        return self.store.retain(raw,**{**dict(positive=self.positive,negative=self.negative,direct_reads=self.direct,outside=self.outside,authenticated=self.authenticated),**changes})
    def doc(self,idx,**kw):return s.private._canonical({'version':1,'kind':s.KINDS[idx],'intent_sha256':s.j.digest(self.intent.encode()),'activation':False,**kw})
    def prefix(self,stop=13):
        d=self.store.digests;k=s.KINDS;self.retain(self.intent.encode());i=self.intent
        if stop<=1:return
        self.retain(self.doc(1,spec=self.spec,services_sha256=s.edge.edge.service_digest(self.services),probe_id=self.pin.probe_id,observed_at=self.positive.observed_at))
        self.retain(self.doc(2,baseline_sha256=d[k[1]],request=asdict(s.edge.real._request(i.edge_uid,i.edge_resource_version,self.spec,0))))
        self.retain(self.doc(3,attempt_sha256=d[k[2]],edge_uid=i.edge_uid,edge_rv='19',outside=asdict(self.negative)))
        self.retain(self.doc(4,fence_sha256=d[k[3]],originals=[asdict(x) for x in i.deployments],media_identity=asdict(media_check(media_fixture()))))
        producer={'backup_authorized':False,'provider_ready_verified':False,'original_targets':[{'name':x.name,'uid':x.uid,'replicas':x.replicas,'original_pods':[{'name':n,'uid':u} for n,u in x.pods]} for x in i.deployments]}
        final={'backup_authorized':False,'provider_ready_verified':False,'runtime_exit':{'exit_code':0}}
        self.retain(self.doc(5,attempt_sha256=d[k[4]],fence_sha256=d[k[3]],backup_verified=False,producer_evidence=producer,final_auth_evidence=final,checkpoint={}))
        self.retain(self.doc(6,base_backup_id='20261229T000000Z',base_manifest_sha256='a'*64,checkpoint_sha256='b'*64,checkpoint_ciphertext_sha256='c'*64,backup_verified=False))
        if stop<=7:return
        checks=dict(database_sha256='1'*64,runtime_identity_sha256='2'*64,tls_identity_sha256='3'*64,broker_inventory_sha256='4'*64,media_identity={'fixture':True})
        self.retain(self.doc(7,candidate_sha256=d[k[6]],fence_sha256=d[k[3]],phase_sha256='a'*64,**checks))
        self.retain(self.doc(8,candidate_sha256=d[k[6]],attempt_sha256=d[k[7]],backup_verified=False,applications=[asdict(x) for x in self.ready],**checks))
        req=asdict(s.edge.real._request(i.edge_uid,'19',dict(self.spec,replicas=0),1))
        self.retain(self.doc(9,resume_sha256=d[k[8]],fence_sha256=d[k[3]],challenge_sha256=s.j.digest(s.private._canonical(self.pin.challenge)),direct_reads=self.direct,request=req))
        if stop<=10:return
        self.retain(self.doc(10,attempt_sha256=d[k[9]],resume_sha256=d[k[8]],edge_uid=i.edge_uid,edge_rv='20',backup_verified=False,outside=self.outside))
        self.authenticated=s.auth.Authenticated(d[k[0]],d[k[6]],'b'*64,'c'*64,{},1)
        self.retain(self.doc(11,candidate_sha256=d[k[6]],edge_resumed_sha256=d[k[10]],offhost_receipt_sha256=s.j.digest(s.private._canonical(asdict(self.authenticated))),receipt=asdict(self.authenticated),restore_verified=False))
        self.retain(self.doc(12,candidate_sha256=d[k[6]],base_backup_id='20261229T000000Z',offhost_authenticated_sha256=d[k[11]],phase8_sha256='a'*64,backup_authenticated=True,restore_verified=False,outside=self.outside))
    def test_exact_idle_chain_and_readback(self):
        self.prefix();self.assertEqual(self.store.verify_complete(),self.store.digests[s.KINDS[-1]])
        (self.root/(s.KINDS[0]+'.json')).write_bytes(b'tampered')
        with self.assertRaises(s.ledger.q.QuiesceError):self.store.verify_complete()
    def test_never_accept_unbound_runtime_or_out_of_order(self):
        with self.assertRaises(s.ledger.q.QuiesceError):self.retain(self.doc(6))
        wrong=replace(self.intent,cluster_uid=uid(9000))
        with self.assertRaises(s.ledger.q.QuiesceError):self.retain(wrong.encode())
        self.assertEqual(self.store.digests,{})
    def test_no_false_negative_tls_or_fake_external(self):
        self.prefix(stop=10);d=self.store.digests;k=s.KINDS
        with self.assertRaises(s.ledger.q.QuiesceError):self.retain(self.doc(10,attempt_sha256=d[k[9]],resume_sha256=d[k[8]],edge_uid=self.intent.edge_uid,edge_rv='20',backup_verified=False,outside=dict(self.outside,ready_http=500)))
        self.assertNotIn(k[10],self.store.digests)
    def test_explicit_containment_never_finishes(self):
        self.prefix(stop=10);d=self.store.digests;k=s.KINDS
        attempt=s.private._canonical({'version':1,'kind':s.CONTAIN[0],'reopen_sha256':d[k[9]],'request':asdict(s.edge.real._request(self.intent.edge_uid,'20',self.spec,0)),'activation':False})
        h=self.retain(attempt);self.retain(s.private._canonical({'version':1,'kind':s.CONTAIN[1],'attempt_sha256':h,'outside':asdict(self.negative),'activation':False}))
        with self.assertRaises(s.ledger.q.QuiesceError):self.store.verify_complete()
if __name__=='__main__':unittest.main()
