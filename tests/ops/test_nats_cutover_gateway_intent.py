import fcntl
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from datetime import timedelta

from scripts.vps import (nats_cutover_gateway_intent as m,nats_cutover_edge_intent as edge_intent,nats_cutover_provider_intent as provider,
                         nats_cutover_journal as j,nats_cutover_resume_plan as plan,nats_quiesce as q)
from tests.ops import test_nats_cutover_gateway_plan as gp,test_nats_cutover_edge_fence as ef
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture
from tests.ops import test_nats_cutover_internal_receipt as internal


@unittest.skipUnless(os.geteuid()==0,'root-private evidence test')
class GatewayIntentTests(unittest.TestCase):
    def fixture(self,root):
        x=gp.GatewayPlanTests().fixture();edge_x,y,_=ef.EdgeFenceTests().fixture()
        rows,_=internal.InternalReceiptTests().fixture();source,*_=fresh_fixture();journal=x['journal']
        for name,data in (('.env.cnpg',source['cnpg_marker_raw']),('DEPLOYED_COMMIT',(journal.identity.deployed_commit+'\n').encode()),
                          (j.JOURNAL_NAME,journal.encode()),(j.CLIENT_RESUME_INTENT_NAME,internal.InternalReceiptTests().enc(rows))):
            f=root/name;f.write_bytes(data);f.chmod(0o600)
        observed=x['after'].observed_at+timedelta(seconds=1);now=x.pop('now')
        x.update(root=root,edge_identity=y['identity'],edge_observed=y['observed'],edge_services=y['services'],
                 edge_pods=y['pods'],host_listener_output='',outside_tls_reachable=False,probe_id='b'*64,edge_observed_at=observed)
        fd=os.open(root/'.vps.lock',os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.addCleanup(os.close,fd);x['lock_fd']=fd
        baseline=x['before'].observed_at
        with patch.object(provider,'_now',return_value=baseline):
            args=dict(root=root,lock_fd=fd,**edge_x,scope='synthetic-fixture',outside_tls_reachable=True,baseline_at=baseline-timedelta(seconds=60),probe_id='b'*64,observed_at=baseline)
            identity,request=edge_intent.begin(**args)
            self.assertEqual(identity,y['identity']);self.assertEqual(request.path,ef.m.PATH)
            with self.assertRaises(q.QuiesceError):edge_intent.begin(**args)
            from scripts.vps import nats_cutover_gateway_transport as transport
            with patch.object(transport.GatewayTransport,'_cluster'):
                tr=transport.GatewayTransport(journal.identity.cluster_uid)
            with patch.object(tr,'_apply',return_value=y['observed']):
                tr.fence_edge(root=root,lock_fd=fd,journal=journal,identity=identity,scope='synthetic-fixture',probe_id='b'*64,request=request,timeout=10)
            self.assertTrue((root/j.EDGE_APPLY_ATTEMPT_NAME).is_file())
        for name,value in ((j.PROVIDER_INTENT_NAME,x.pop('persisted_intent')),(j.PROVIDER_PROOF_NAME,x.pop('persisted_proof'))):
            f=root/name;f.write_bytes(value);f.chmod(0o600)
        return x,now

    def test_exact_intent_before_cas_and_no_retry(self):
        with TemporaryDirectory() as path:
            root=Path(path);x,now=self.fixture(root)
            with patch.object(provider,'_now',return_value=now):
                digest,req=m.begin(**x);raw=(root/j.GATEWAY_INTENT_NAME).read_bytes();body=json.loads(raw)
                self.assertEqual(digest,j.digest(raw));self.assertEqual(req.path,plan.PATH+'gateway')
                self.assertEqual(body['provider_proof'],j.digest((root/j.PROVIDER_PROOF_NAME).read_bytes()))
                self.assertEqual(body['fence']['scope'],'synthetic-fixture')
                self.assertEqual(body['edge_intent'],j.digest((root/j.EDGE_FENCE_INTENT_NAME).read_bytes()))
                self.assertEqual(body['request']['path'],req.path)
                self.assertEqual(j.read_at(root),x['journal'])
                with self.assertRaises(q.QuiesceError):m.begin(**x)
            with self.assertRaises(j.JournalError):j.require_no_pending(root)

    def test_failure_does_not_create_intent_and_partial_intent_refuses(self):
        with TemporaryDirectory() as path:
            root=Path(path);x,now=self.fixture(root)
            with patch.object(provider,'_now',return_value=now):
                for delta in (dict(outside_tls_reachable=True),dict(edge_observed_at=x['before'].observed_at),
                              dict(expected_scope='approved-real-provider'),dict(probe_id='f'*64),dict(host_listener_output='LISTEN'),dict(now=now)):
                    with self.assertRaises(q.QuiesceError):m.begin(**dict(x,**delta))
                    self.assertFalse((root/j.GATEWAY_INTENT_NAME).exists())
                with self.assertRaises((q.QuiesceError,j.JournalError)):m.begin(**dict(x,lock_fd=-1))
                (root/j.GATEWAY_INTENT_NAME).touch(mode=0o600)
                with self.assertRaises(q.QuiesceError):m.begin(**x)
                self.assertEqual((root/j.GATEWAY_INTENT_NAME).stat().st_size,0)

    def test_marker_alone_blocks_normal_operations(self):
        with TemporaryDirectory() as path:
            root=Path(path);(root/j.GATEWAY_INTENT_NAME).touch(mode=0o600)
            with self.assertRaises(j.JournalError):j.require_no_pending(root)
