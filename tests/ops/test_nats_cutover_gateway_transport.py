import copy
import os
import unittest
from pathlib import Path
from datetime import timedelta
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts.vps import (nats_cutover_gateway_transport as m,nats_cutover_gateway_intent as intent,
                         nats_cutover_provider_intent as provider,nats_cutover_journal as j,nats_quiesce as q)
from tests.ops import test_nats_cutover_gateway_intent as fixtures


@unittest.skipUnless(os.geteuid()==0,'root-private evidence test')
class GatewayTransportTests(unittest.TestCase):
    def transport(self,uid):
        with patch.object(m.GatewayTransport,'_cluster'):
            return m.GatewayTransport(uid)

    def fixture(self,root):
        f=fixtures.GatewayIntentTests();self.addCleanup(f.doCleanups);x,now=f.fixture(root)
        with patch.object(provider,'_now',return_value=now):digest,request=intent.begin(**x)
        invoke={k:x[k] for k in ('root','lock_fd','journal','receipt','edge_identity','edge_observed',
            'edge_services','edge_pods','host_listener_output','outside_tls_reachable','probe_id','edge_observed_at')}
        invoke.update(intent_sha256=digest,request=request,scope=x['expected_scope'],timeout=20)
        return invoke,now

    def test_gateway_apply_attempt_sticks_after_ambiguous_request(self):
        with TemporaryDirectory() as path:
            root=Path(path);x,now=self.fixture(root);tr=self.transport(x['journal'].identity.cluster_uid)
            with patch.object(provider,'_now',return_value=now),patch.object(tr,'_apply',side_effect=RuntimeError('connection lost')) as apply:
                with self.assertRaises(RuntimeError):tr.resume_gateway(**x)
                self.assertTrue((root/j.GATEWAY_APPLY_ATTEMPT_NAME).is_file())
                with self.assertRaises(q.QuiesceError):tr.resume_gateway(**x)
                self.assertEqual(apply.call_count,1)

    def test_no_attempt_when_edge_reappears_or_request_changes(self):
        with TemporaryDirectory() as path:
            root=Path(path);x,now=self.fixture(root);tr=self.transport(x['journal'].identity.cluster_uid)
            with patch.object(provider,'_now',return_value=now),patch.object(tr,'_apply') as apply:
                with self.assertRaises(q.QuiesceError):tr.resume_gateway(**dict(x,outside_tls_reachable=True))
                req=copy.deepcopy(x['request']);req.body[-1]['value']+=1
                with self.assertRaises(q.QuiesceError):tr.resume_gateway(**dict(x,request=req))
                self.assertFalse((root/j.GATEWAY_APPLY_ATTEMPT_NAME).exists())
                apply.assert_not_called()

    def test_stale_durable_intent_does_not_authorise_apply(self):
        with TemporaryDirectory() as path:
            root=Path(path);x,now=self.fixture(root);tr=self.transport(x['journal'].identity.cluster_uid)
            with patch.object(provider,'_now',return_value=now+timedelta(seconds=31)),patch.object(tr,'_apply') as apply:
                with self.assertRaises(q.QuiesceError):tr.resume_gateway(**x)
                self.assertFalse((root/j.GATEWAY_APPLY_ATTEMPT_NAME).exists())
                apply.assert_not_called()

    def test_exact_response_uid_and_spec(self):
        with TemporaryDirectory() as path:
            root=Path(path);x,now=self.fixture(root);tr=self.transport(x['journal'].identity.cluster_uid)
            req=x['request'];spec=copy.deepcopy(req.body[2]['value']);spec['replicas']=req.body[-1]['value']
            result={'metadata':{'uid':req.body[0]['value']},'spec':spec}
            with patch.object(provider,'_now',return_value=now),patch.object(tr,'_apply',return_value=result) as apply:
                self.assertEqual(tr.resume_gateway(**x),result);apply.assert_called_once()
                self.assertEqual(j.read_at(root),x['journal'])
                with self.assertRaises(q.QuiesceError):tr.resume_gateway(**x)
