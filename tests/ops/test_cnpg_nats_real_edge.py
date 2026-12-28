"""Test real edge coordinator with an in-memory cluster, never real provider IO."""
from datetime import datetime, timedelta, timezone
import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

from scripts.vps import cnpg_nats_real_edge as e
from tests.ops.test_cnpg_nats_real_migration import RealMigrationTests

BOUND, PATCH, DEPLOYMENT = e._bound, e._patch, e._deployment


class RealEdgeTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory(); self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.args, self.live, y = RealMigrationTests().fixture(self.root)
        self.cluster = self.args['cluster']; self.cluster.kubectl = Mock()
        self.obj = y['observed']; self.spec = copy.deepcopy(self.obj['spec'])
        self.uid, self.rv = self.obj['metadata']['uid'], self.obj['metadata']['resourceVersion']
        self.challenge = e.Challenge('a'*64, 'b'*64, 'c'*64)
        self.intent_sha = 'd'*64
        self.fence = SimpleNamespace(edge_uid=self.uid, edge_rv=self.rv,
            observed_at=datetime.now(timezone.utc))
        self.mock(e.m.entry,'require_lock')
        self.mock(e.m,'require_bound')
        self.mock(e,'_bound',return_value=b'intent')
        self.mock(e.m,'_observe',return_value=(self.fence,'1'*64,'2'*64))
        self.mock(e.private,'_read',side_effect=lambda root,name:(root/name).read_bytes())
        self.mock(e.private,'_write',side_effect=self.write)
        self.mock(e,'_deployment',side_effect=lambda args,replicas:(self.obj,self.uid,self.rv,
                    dict(self.spec,replicas=replicas)))
        self.mock(e,'_active',return_value=(self.uid,'next',dict(self.spec,replicas=1)))
        self.mock(e.m.runtime,'verify_paired_runtime',return_value=self.live)
        self.patch = self.mock(e,'_patch',side_effect=self.patch_observed)

    def mock(self,obj,name,**kw):
        p=patch.object(obj,name,**kw);v=p.start();self.addCleanup(p.stop);return v

    def write(self,root,name,raw):
        with (root/name).open('xb') as f: f.write(raw)

    def patch_observed(self,cluster,request,replicas):
        self.assertTrue((self.root/(e.START if replicas==1 else e.STOP)).is_file())
        self.assertEqual(request.path,e.edge.PATH)
        self.assertEqual(request.body[3],{'op':'replace','path':'/spec/replicas','value':replicas})
        return {'metadata':{'generation':7}}

    def start(self):
        return e.start(intent_sha256=self.intent_sha,challenge=self.challenge,retain_attempt=e.j.digest,**self.args)

    def proof(self,**changes):
        value=dict(probe_id=self.args['probe_id'],observed_at=datetime.now(timezone.utc),
              tls_validated=True,ready_http=200,**e.asdict(self.challenge))
        value.update(changes);return e.ExternalAcceptance(**value)

    def accept(self,attempt,proof):
        return e.accept(intent_sha256=self.intent_sha,attempt_sha256=attempt,challenge=self.challenge,
                    outside_acceptance=lambda:proof,**self.args)

    def test_durable_source_binding_rejects_drift_after_exposure(self):
        a=self.args;record=a['record'];journal=a['journal'];edge_id=a['edge_identity']
        pending=b'pending'
        self.mock(e.m,'_source',return_value=pending)
        self.mock(e.m.edge_intent,'require_bound',return_value='1'*64)
        self.mock(e.m.edge_intent,'require_attempt',return_value='2'*64)
        doc=e.m.intent._result(record,journal,a['paired_sha256'],pending,e.private._now())
        doc.update(kind=e.m.KIND,edge_identity_sha256=e.edge.identity_digest(edge_id),
              edge_intent_sha256='1'*64,edge_attempt_sha256='2'*64,edge_probe_id=a['probe_id'],
              edge_services_sha256=edge_id.services_sha256)
        raw=e.private._canonical(doc);self.write(self.root,e.j.COMBINED_INTENT_NAME,raw)
        self.assertEqual(BOUND(a,e.j.digest(raw)),raw)
        e.m.edge_intent.require_attempt.return_value='3'*64
        with self.assertRaises(e.m.q.QuiesceError): BOUND(a,e.j.digest(raw))

    def test_actual_patch_response_must_match_exact_uid_spec(self):
        request=e._request(self.uid,self.rv,self.spec,1)
        desired=copy.deepcopy(self.obj);desired['spec']['replicas']=1
        self.cluster.kubectl.return_value=json.dumps(desired)
        self.assertEqual(PATCH(self.cluster,request,1),desired)
        call=self.cluster.kubectl.call_args
        self.assertEqual(call.args[:3],('patch','deployment','haproxy'))
        self.assertEqual(json.loads(call.kwargs['stdin']),request.body)
        desired['spec']['replicas']=2;self.cluster.kubectl.return_value=json.dumps(desired)
        with self.assertRaises(e.m.q.QuiesceError): PATCH(self.cluster,request,1)

    def test_exact_start_is_one_shot_with_durable_attempt(self):
        result=self.start();self.assertEqual(result['status'],'real-source-edge-started-unaccepted')
        self.assertFalse(result['activation']);self.patch.assert_called_once()
        self.assertEqual(e.j.digest((self.root/e.START).read_bytes()),result['attempt_sha256'])
        with self.assertRaises(e.m.q.QuiesceError): self.start()
        self.patch.assert_called_once()

    def test_independent_retention_before_patch_required(self):
        with self.assertRaises(e.m.q.QuiesceError):
            e.start(intent_sha256=self.intent_sha,challenge=self.challenge,retain_attempt=lambda raw:'0'*64,**self.args)
        self.assertTrue((self.root/e.START).exists());self.patch.assert_not_called()

    def test_ambiguous_patch_is_never_retried(self):
        self.patch.side_effect=TimeoutError('ambiguous')
        with self.assertRaises(TimeoutError): self.start()
        self.assertTrue((self.root/e.START).exists())
        with self.assertRaises(e.m.q.QuiesceError): self.start()
        self.patch.assert_called_once()

    def test_changed_edge_version_refuses_before_write(self):
        self.fence.edge_rv='999999'
        with self.assertRaises(e.m.q.QuiesceError): self.start()
        self.assertFalse((self.root/e.START).exists());self.patch.assert_not_called()

    def test_accept_requires_fresh_independently_observed_exact_data(self):
        attempt=self.start()['attempt_sha256']
        for invalid in (self.proof(ready_http=503),self.proof(tls_validated=False),
                        self.proof(probe_id='f'*64),self.proof(new_message_sha256='0'*64),
                        self.proof(attachment_sha256='0'*64),
                        self.proof(observed_at=datetime.now(timezone.utc)-timedelta(minutes=1))):
            with self.assertRaises(e.m.q.QuiesceError): self.accept(attempt,invalid)
        raw=self.accept(attempt,self.proof());doc=json.loads(raw)
        self.assertEqual(doc['kind'],'real-source-edge-external-acceptance');self.assertFalse(doc['activation'])
        self.assertFalse(doc['restore_verified']);self.patch.assert_called_once()
        self.assertEqual({p.name for p in self.root.iterdir()},{e.START})

    def test_containment_never_rolls_back_data_or_retries(self):
        attempt=self.start()['attempt_sha256']
        with patch.object(e.stop,'_wait_stopped') as wait, patch.object(e,'_wait_local_fence') as fence:
            result=e.contain(intent_sha256=self.intent_sha,attempt_sha256=attempt,challenge=self.challenge,**self.args)
            wait.assert_called_once(); fence.assert_called_once()
        self.assertFalse(result['activation']);self.assertFalse(result['data_rollback'])
        self.assertEqual(self.patch.call_count,2)
        with self.assertRaises(e.m.q.QuiesceError): self.accept(attempt,self.proof())
        with self.assertRaises(e.m.q.QuiesceError): e.contain(intent_sha256=self.intent_sha,attempt_sha256=attempt,challenge=self.challenge,**self.args)
        self.assertEqual(self.patch.call_count,2)

    def test_untrusted_attempt_or_challenge_no_containment_mutation(self):
        attempt=self.start()['attempt_sha256']
        for a,c in (('0'*64,self.challenge),(attempt,e.Challenge('1'*64,'2'*64,'3'*64))):
            with self.assertRaises(e.m.q.QuiesceError):
                e.contain(intent_sha256=self.intent_sha,attempt_sha256=a,challenge=c,**self.args)
        self.patch.assert_called_once();self.assertFalse((self.root/e.STOP).exists())


if __name__ == '__main__': unittest.main()
