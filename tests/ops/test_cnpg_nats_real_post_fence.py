"""Planned real-source fence contracts; fake source, never a VPS operation."""
from dataclasses import asdict,replace
from datetime import datetime,timedelta,timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.vps import cnpg_nats_real_post_fence as f
from tests.ops.test_cnpg_nats_real_migration import RealMigrationTests
from tests.ops.test_nats_cutover_edge_fence import uid


class RealPostFenceTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.root=Path(d.name)
        self.args,_,_=RealMigrationTests().fixture(self.root)
        self.challenge=f.e.Challenge('a'*64,'b'*64,'c'*64);self.intent='1'*64;self.start='2'*64
        self.pods=tuple(f.q.PodIdentity('gateway-new-'+str(n),uid(1000+n)) for n in range(3))
        self.now=datetime.now(timezone.utc);self.old=self.now-timedelta(seconds=5)
        self.ext=f.private._canonical({'version':1,'kind':'real-source-edge-external-acceptance','scope':f.m.SCOPE,
           'cluster_uid':self.args['record'].cluster_uid,'intent_sha256':self.intent,'attempt_sha256':self.start,
           'proof':dict(probe_id=self.args['probe_id'],observed_at=self.old,tls_validated=True,ready_http=200,**asdict(self.challenge)),
           'activation':False,'restore_verified':False})
        self.candidate=f.private._canonical({'version':1,'kind':'real-source-cutover-acceptance-candidate',
           'scope':f.m.SCOPE,'cluster_uid':self.args['record'].cluster_uid,
           'runtime_identity_sha256':f.j.digest(self.args['record'].encode()),'intent_sha256':self.intent,
           'start_sha256':self.start,'external_sha256':f.j.digest(self.ext),'challenge_sha256':f.e._challenge(self.challenge),
           'gateway_reads':[asdict(f.pair.GatewayRead(p.uid,self.old+timedelta(seconds=1),200,*asdict(self.challenge).values())) for p in self.pods],
           'activation':False,'backup_verified':False,'restore_verified':False})
        self.write(self.root,f.c.NAME,self.candidate);self.retained=[]
        self.mock(f.m.entry,'require_lock');self.mock(f.private,'_read',side_effect=lambda root,name:(root/name).read_bytes());self.mock(f.private,'_write',side_effect=self.write)
        self.mock(f.e,'_attempt',return_value=(b'intent',b'start',self.old-timedelta(seconds=1)))
        self.mock(f.c,'_inventory',return_value=('inventory',self.pods))
        edge=self.args['edge_identity'];spec=dict(edge.spec,replicas=1)
        self.mock(f.e,'_active',return_value=(edge.uid,'123',spec))
        self.mock(f.m.runtime,'verify_paired_runtime',return_value={'activation':False,'identity_sha256':f.j.digest(self.args['record'].encode())})
        self.patch=self.mock(f.e,'_patch',side_effect=self.patch_once);self.mock(f.e.stop,'_wait_stopped');self.mock(f.e,'_wait_local_fence')
        self.mock(f.m,'_observe',side_effect=lambda **kw:(f.e.edge.FenceReceipt(f.e.edge.identity_digest(edge),datetime.now(timezone.utc),f.m.SCOPE,edge.uid,'124',edge.services_sha256,self.args['probe_id']),'edge-intent','edge-attempt'))
    def mock(self,obj,name,**kwargs):
        p=patch.object(obj,name,**kwargs);v=p.start();self.addCleanup(p.stop);return v
    def write(self,root,name,raw):
        with (root/name).open('xb') as out:out.write(raw)
    def retain(self,kind,raw):
        self.retained.append((kind,raw));return f.j.digest(raw)
    def positive(self):return f.e.ExternalAcceptance(self.args['probe_id'],datetime.now(timezone.utc),True,200,*asdict(self.challenge).values())
    def patch_once(self,cluster,request,replicas):
        self.assertEqual(replicas,0);self.assertEqual(request.body[-1],{'op':'replace','path':'/spec/replicas','value':0})
        self.assertEqual(request.body[2]['value']['replicas'],1)
        self.assertEqual(self.retained,[('real-post-fence-attempt',(self.root/f.ATTEMPT).read_bytes())])
        return {'metadata':{'generation':2}}
    def run_fence(self,**kwargs):
        values=dict(intent_sha256=self.intent,start_sha256=self.start,candidate_sha256=f.j.digest(self.candidate),external_raw=self.ext,external_sha256=f.j.digest(self.ext),challenge=self.challenge,positive_observer=self.positive,retain=self.retain,**self.args);values.update(kwargs);return f.begin(**values)
    def test_exact_planned_fence_not_containment_or_activation(self):
        result=self.run_fence();self.assertEqual(result['status'],'real-source-planned-post-fence');self.assertFalse(result['activation']);self.assertFalse(result['backup_verified']);self.assertFalse(result['data_rollback'])
        self.assertEqual(result['proof_sha256'],f.j.digest((self.root/f.PROOF).read_bytes()));self.assertFalse((self.root/f.e.STOP).exists());self.patch.assert_called_once()
        for name in (f.ATTEMPT,f.PROOF):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d);(root/name).symlink_to('absent')
                with self.assertRaises(f.j.JournalError):f.j.require_no_pending(root)
        with self.assertRaises(f.q.QuiesceError):self.run_fence()
        self.patch.assert_called_once()
    def test_guard_reobserves_without_patch_and_rejects_changed_pin(self):
        result=self.run_fence()
        pins=dict(intent_sha256=self.intent,start_sha256=self.start,candidate_sha256=f.j.digest(self.candidate),
                  external_raw=self.ext,external_sha256=f.j.digest(self.ext),challenge=self.challenge,
                  attempt_sha256=result['attempt_sha256'],proof_sha256=result['proof_sha256'],**self.args)
        observed=f.require_fenced(**pins);self.assertEqual(observed.edge_uid,self.args['edge_identity'].uid)
        self.patch.assert_called_once()
        with self.assertRaises(f.q.QuiesceError):f.require_fenced(**dict(pins,proof_sha256='0'*64))
        f.m._observe.side_effect=None;f.m._observe.return_value=(replace(observed,edge_rv='999'),'edge-intent','edge-attempt')
        with self.assertRaises(f.q.QuiesceError):f.require_fenced(**pins)
        self.patch.assert_called_once()

    def test_synthetic_and_unpinned_candidate_refused(self):
        with self.assertRaises(f.q.QuiesceError):self.run_fence(record=replace(self.args['record'],scope='synthetic-fixture'))
        with self.assertRaises(f.q.QuiesceError):self.run_fence(candidate_sha256='0'*64)
        self.patch.assert_not_called();self.assertFalse((self.root/f.ATTEMPT).exists())
    def test_stale_mismatched_positive_refused_before_mutation(self):
        with self.assertRaises(f.q.QuiesceError):self.run_fence(positive_observer=lambda:replace(self.positive(),observed_at=self.old-timedelta(seconds=1)))
        with self.assertRaises(f.q.QuiesceError):self.run_fence(positive_observer=lambda:replace(self.positive(),new_message_sha256='d'*64))
        self.patch.assert_not_called()
    def test_retention_failure_never_patches(self):
        with self.assertRaises(f.q.QuiesceError):self.run_fence(retain=lambda kind,raw:'0'*64)
        self.assertTrue((self.root/f.ATTEMPT).exists());self.assertFalse((self.root/f.PROOF).exists());self.patch.assert_not_called()
    def test_ambiguous_patch_no_retry(self):
        self.patch.side_effect=TimeoutError()
        with self.assertRaises(TimeoutError):self.run_fence()
        with self.assertRaises(f.q.QuiesceError):self.run_fence()
        self.patch.assert_called_once();self.assertFalse((self.root/f.PROOF).exists())
    def test_failed_outside_negative_keeps_attempt_no_proof(self):
        f.m._observe.side_effect=TimeoutError()
        with self.assertRaises(TimeoutError):self.run_fence()
        self.patch.assert_called_once();self.assertTrue((self.root/f.ATTEMPT).exists());self.assertFalse((self.root/f.PROOF).exists())
    def test_containment_or_changed_pod_precludes_planned_fence(self):
        self.write(self.root,f.e.STOP,b'containment')
        with self.assertRaises(f.q.QuiesceError):self.run_fence()
        self.patch.assert_not_called()


if __name__=='__main__':unittest.main()
