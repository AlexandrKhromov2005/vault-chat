import json,unittest,uuid
from dataclasses import replace
from datetime import timedelta
from scripts.vps import nats_combined_paired_receipt as m,nats_combined_stage_receipt as stage,nats_combined_recovery_replay as replay,nats_cutover_journal as j,nats_quiesce as q
from tests.ops.test_nats_combined_stage_receipt import StageReceiptTests
from tests.ops.test_nats_combined_recovery_replay import RecoveryReplayTests

class PairedReceiptTests(unittest.TestCase):
    def fixture(self,gateway_count=2):
        x=StageReceiptTests().fixture();r=RecoveryReplayTests().fixture();journal=r['journal']
        rows=tuple(replace(d,replicas=gateway_count,pods=tuple(sorted((*d.pods,*((f'gateway-old-{n}',str(uuid.UUID(int=7788+n))) for n in range(1,gateway_count)))))) if d.name=='gateway' else d for d in journal.identity.deployments)
        journal=replace(journal,identity=replace(journal.identity,deployments=rows));r['journal']=journal
        # Both fixtures share the source journal schema; bind the stage and
        # replay to the same actual source record and independently held digest.
        x['journal']=journal;x['target_uid']=r['baseline'].cluster_uid
        x['handoff'].update(journal_sha256=j.digest(journal.encode()),source_commit=journal.identity.deployed_commit,source_cluster_uid=journal.identity.cluster_uid,checkpoint_sha256=r['checkpoint_sha256'])
        s=stage.bind(**x);v=replay.accept(**r);states=list(r['positive'].capture.apps)
        idx=next(i for i,app in enumerate(states) if app.name=='gateway');old=next(d for d in journal.identity.deployments if d.name=='gateway')
        gateway=replace(states[idx],replicas=old.replicas,pods=tuple(q.PodIdentity('gateway-fresh-'+str(n),str(uuid.UUID(int=9000+n))) for n in range(old.replicas)),ready=True)
        states[idx]=gateway;at=r['positive'].capture.observed_at+timedelta(seconds=5)
        reads=tuple(m.GatewayRead(p.uid,at,200,'a'*64,'b'*64,'c'*64) for p in gateway.pods)
        return dict(journal=journal,scope=r['scope'],target_uid=x['target_uid'],checkpoint_sha256=r['checkpoint_sha256'],stage_raw=s,stage_sha256=j.digest(s),replay_raw=v,replay_sha256=j.digest(v),storage=x['storage'],states=states,gateway_reads=reads,expected_message_sha256='a'*64,expected_attachment_sha256='b'*64,new_message_sha256='c'*64,observed_at=at,now=at,edge_fenced=True)
    def test_exact_paired_candidate(self):
        x=self.fixture();result=json.loads(m.bind(**x));self.assertFalse(result['activation']);self.assertFalse(result['restore_verified']);self.assertEqual(result['replay_sha256'],x['replay_sha256']);self.assertEqual(len(result['active_stores']),3)
    def test_reject_missing_or_stale_tls_and_internal_restart(self):
        x=self.fixture();reads=x['gateway_reads'];self.assertGreaterEqual(len(reads),2)
        for change in (dict(gateway_reads=reads[:1]),dict(gateway_reads=(replace(reads[0],ready_http=500),*reads[1:])),dict(gateway_reads=(replace(reads[0],restored_attachment_sha256='0'*64),*reads[1:])),dict(gateway_reads=(replace(reads[0],observed_at=x['observed_at']-timedelta(hours=1)),*reads[1:])),dict(edge_fenced=False),dict(scope='approved-real-provider')):
            with self.assertRaises(q.QuiesceError):m.bind(**dict(x,**change))
        states=x['states'];idx=next(i for i,a in enumerate(states) if a.name=='auth');bad=list(states);bad[idx]=replace(bad[idx],pods=(replace(bad[idx].pods[0],uid=str(uuid.UUID(int=10001))),))
        with self.assertRaises(q.QuiesceError):m.bind(**dict(x,states=bad))
    def test_every_gateway_in_dynamic_source_replica_count(self):
        for count in (3,4):
            with self.subTest(count=count):
                x=self.fixture(gateway_count=count);reads=x['gateway_reads'];self.assertEqual(len(reads),count)
                self.assertFalse(json.loads(m.bind(**x))['activation'])
                with self.assertRaises(q.QuiesceError):m.bind(**dict(x,gateway_reads=reads[:-1]))
                with self.assertRaises(q.QuiesceError):m.bind(**dict(x,gateway_reads=(*reads[:-1],reads[0])))
                states=x['states'];idx=next(i for i,app in enumerate(states) if app.name=='gateway');bad=list(states)
                bad[idx]=replace(bad[idx],replicas=count-1,pods=bad[idx].pods[:-1])
                with self.assertRaises(q.QuiesceError):m.bind(**dict(x,states=bad,gateway_reads=reads[:-1]))

    def test_refuse_arbitrary_digest_and_replay_tamper(self):
        x=self.fixture()
        for change in (dict(stage_sha256='0'*64),dict(replay_sha256='0'*64),dict(stage_raw=x['stage_raw']+b' ')):
            with self.assertRaises(q.QuiesceError):m.bind(**dict(x,**change))
        v=json.loads(x['replay_raw']);v['old_provider_calls']=1;raw=m.canonical._canonical(v)
        with self.assertRaises(q.QuiesceError):m.bind(**dict(x,replay_raw=raw,replay_sha256=j.digest(raw)))

    def test_bind_runtime_to_exact_paired_candidate(self):
        from scripts.vps import cnpg_nats_runtime_identity as identity
        x=self.fixture();raw=m.bind(**x);digest=j.digest(raw)
        record=identity.bind(journal=x['journal'],scope=x['scope'],origin='fresh-recovery',cluster_uid=x['target_uid'],checkpoint_sha256=x['checkpoint_sha256'],recovery_receipt_sha256=digest,observation=x['storage'])
        args=dict(raw=raw,expected_sha256=digest,record=record,journal=x['journal'],scope=x['scope'])
        self.assertFalse(m.verify_runtime_pair(**args)['activation'])
        for change in (dict(expected_sha256='0'*64),dict(scope='approved-real-provider'),dict(record=replace(record,cluster_uid=str(uuid.UUID(int=30121)))),dict(record=replace(record,checkpoint_sha256='f'*64))):
            with self.assertRaises(q.QuiesceError):m.verify_runtime_pair(**dict(args,**change))

    def test_paired_runtime_gate_refuses_to_call_live_without_exact_proof(self):
        from unittest.mock import patch
        from scripts.vps import cnpg_nats_runtime_identity as identity
        x=self.fixture();raw=m.bind(**x);digest=j.digest(raw)
        record=identity.bind(journal=x['journal'],scope=x['scope'],origin='fresh-recovery',cluster_uid=x['target_uid'],checkpoint_sha256=x['checkpoint_sha256'],recovery_receipt_sha256=digest,observation=x['storage'])
        args=dict(root='/synthetic',record=record,journal=x['journal'],marker_raw=b'marker',source=[],ha=[],kubectl=None,scope=x['scope'],paired_raw=raw,paired_sha256=digest)
        result=dict(identity_sha256=j.digest(record.encode()),scope=x['scope'],activation=False,broker_count=3,retained_original=None)
        with patch.object(m.runtime,'read_runtime_candidate',return_value=result) as live:
            with self.assertRaises(q.QuiesceError):m.runtime.verify_paired_runtime(**dict(args,paired_sha256='0'*64))
            live.assert_not_called();self.assertEqual(m.runtime.verify_paired_runtime(**args)['broker_count'],3)
            live.return_value=dict(result,identity_sha256='0'*64)
            with self.assertRaises(q.QuiesceError):m.runtime.verify_paired_runtime(**args)
