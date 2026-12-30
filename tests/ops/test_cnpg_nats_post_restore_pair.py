import json,unittest,uuid
from dataclasses import replace
from datetime import datetime,timezone,timedelta
from unittest.mock import patch
from scripts.vps import cnpg_nats_post_restore_pair as m,nats_cutover_journal as j,nats_quiesce as q
from tests.ops.test_cnpg_nats_post_recovery_replay import NewReplayTests

class NewPairTests(unittest.TestCase):
    def fixture(self):
        x,doc,pins=NewReplayTests().fixture();stage=x['stage'];rv=m.typed.accept(**x);app=m.canonical._canonical(dict(kind='post-containment-new-restored-application-proof',scope=stage.scope,
            stage_sha256=stage.sha256,replay_sha256=j.digest(rv),cluster_uid=stage.target_uid,gateway_count=3,gateway_evidence_sha256='a'*64,
            external_accepted_message_sha256='b'*64,restored_attachment_sha256='c'*64,new_message_sha256='d'*64,edge_fenced=True,activation=False))
        proof=dict(stage_raw=m.canonical._canonical(doc),stage_sha256=stage.sha256,**pins,replay_raw=rv,replay_sha256=j.digest(rv),app_raw=app,app_sha256=j.digest(app),external_message_sha256='b'*64,attachment_sha256='c'*64)
        states=[]
        for state in x['positive'].capture.apps:
            if state.name=='gateway':state=replace(state,replicas=3,ready=True,pods=tuple(q.PodIdentity('gateway-'+str(i),str(uuid.UUID(int=22000+i))) for i in range(3)))
            states.append(state)
        return proof,stage,tuple(states)
    def test_exact_independent_receipts_and_live_internal_identity(self):
        proof,stage,states=self.fixture();actual,replay,app=m.receipts(**proof);self.assertEqual(stage,actual);self.assertEqual(len(m.live_apps(stage,states,replay)),5)
        source=proof.pop('record');now=datetime.now(timezone.utc);gateway=next(x for x in states if x.name=='gateway');reads=tuple(m.LiveGatewayRead(x.uid,now,200,'b'*64,'c'*64,'d'*64) for x in gateway.pods)
        with patch.object(m.identity,'_evidence',return_value=(stage.stores,None)):
            value=json.loads(m.bind_live(source_record=source,storage=object(),states=states,pending_sha256='e'*64,edge_fenced=True,gateway_reads=reads,now=now,**proof))
            self.assertEqual(value['target_cluster_uid'],stage.target_uid);self.assertEqual(len(value['ready_gateway_uids']),3);self.assertFalse(value['activation']);self.assertFalse(value['restore_verified'])
        for bad in (reads[:-1],(replace(reads[0],observed_at=now-timedelta(hours=1)),*reads[1:]),(replace(reads[0],external_accepted_message_sha256='0'*64),*reads[1:])):
            with self.assertRaises(q.QuiesceError):m.verify_gateway_reads(stage,states,app,bad,now=now)
        with patch.object(m.identity,'_evidence',return_value=(source.active_stores,None)):
            with self.assertRaises(q.QuiesceError):m.bind_live(source_record=source,storage=object(),states=states,pending_sha256='e'*64,edge_fenced=True,gateway_reads=reads,now=now,**proof)
    def test_no_altered_proof_even_with_recomputed_hash(self):
        proof,stage,states=self.fixture()
        for field,value in (('scope','approved-real-provider'),('gateway_count',2),('external_accepted_message_sha256','0'*64),('restored_attachment_sha256','0'*64),('replay_sha256','0'*64),('edge_fenced',False)):
            obj=json.loads(proof['app_raw']);obj[field]=value;raw=m.canonical._canonical(obj)
            with self.subTest(field=field),self.assertRaises(q.QuiesceError):m.receipts(**dict(proof,app_raw=raw,app_sha256=j.digest(raw)))
        for field,value in (('old_provider_calls',1),('new_provider_calls',2),('new_ack',0),('device_delivery',True)):
            obj=json.loads(proof['replay_raw']);obj[field]=value;raw=m.canonical._canonical(obj);ap=json.loads(proof['app_raw']);ap['replay_sha256']=j.digest(raw);ab=m.canonical._canonical(ap)
            with self.subTest(field=field),self.assertRaises(q.QuiesceError):m.receipts(**dict(proof,replay_raw=raw,replay_sha256=j.digest(raw),app_raw=ab,app_sha256=j.digest(ab)))
        _,rv,_=m.receipts(**proof)
        for name in ('auth','chat'):
            bad=tuple(replace(x,uid=str(uuid.UUID(int=24000))) if x.name==name else x for x in states)
            with self.subTest(name=name),self.assertRaises(q.QuiesceError):m.live_apps(stage,bad,rv)
