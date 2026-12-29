from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import os,socket,threading,unittest
from scripts.vps import nats_backup_idle_channel as ch
from tests.ops.test_nats_backup_idle_store import Tests as StoreTests
from tests.ops.test_nats_backup_idle_observer import Tests as ObserverTests

class SSH:
    user='root'
    def __init__(self):self.sha='a'*64
    def read(self,args):return self.sha+'  '+args[-1]+'\n'

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):ObserverTests.setUpClass()
    @classmethod
    def tearDownClass(cls):ObserverTests.tearDownClass()
    def setUp(self):
        st=StoreTests();st.setUp();self.addCleanup(st.doCleanups);ob=ObserverTests();ob.setUp();self.addCleanup(ob.doCleanups);self.st=st;self.ob=ob
        # Stub independent network receipts in RPC-only tests; actual TLS and
        # actual age framing are covered by separately exercising their adapters.
        self.observer=ob.observer;self.observer._probe.probe_id=st.pin.probe_id;self.observer._probe.challenge=ch.observer.probe.e.Challenge(**st.pin.challenge)
        td=TemporaryDirectory();self.addCleanup(td.cleanup);self.parent=Path(td.name);self.key=self.parent/'fixture-key';self.key.write_bytes(b'fixture');self.key.chmod(0o600)
        a,b=socket.socketpair();self.addCleanup(a.close);self.addCleanup(b.close);self.client=ch.Client(ch.rpc.Channel(a.fileno(),a.fileno()),session=st.pin.session,probe_id=st.pin.probe_id)
        self.ssh=SSH()
        p=patch.object(ch.artifacts.source.t,'PinnedSsh',SSH);p.start();self.addCleanup(p.stop)
        self.server=ch.Server(ch.rpc.Channel(b.fileno(),b.fileno()),pin=st.pin,probe=self.observer,credentials=ob.f.credentials,evidence=st.store,ssh=self.ssh,parent=self.parent,identity=self.key)
    def call(self,fn):
        errors=[]
        def serve():
            try:self.server.serve_one()
            except BaseException as e:errors.append(e)
        t=threading.Thread(target=serve);t.start()
        try:return fn()
        finally:t.join(5);self.assertFalse(t.is_alive());self.assertEqual(errors,[])
    def test_baseline_and_exact_retention_no_credentials_in_payload(self):
        with patch.object(self.observer,'prepare',return_value=self.st.positive):
            self.assertTrue(self.call(self.client.baseline).reachable)
        raw=self.st.intent.encode();self.assertEqual(self.call(lambda:self.client.retain(raw)),ch.j.digest(raw));self.assertEqual(self.server.store.intent,self.st.intent)
        with self.assertRaises((ch.ledger.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(self.client.baseline)
    def test_offhost_request_rejected_without_exposed_proof(self):
        pin=ch.artifacts.Pin(self.st.intent.operation_id,ch.j.digest(self.st.intent.encode()),'3'*64,'4'*64,'20261229T000000Z','5'*64,10,'6'*64,10,self.st.pin.code_sha256)
        with self.assertRaises((ch.ledger.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.offhost_authenticate(pin,self.st.intent,'a'*64,'a'*64))
        self.assertFalse(self.server.offhost_attempted)
    def test_exact_pod_order_and_offhost_proof_once(self):
        self.st.prefix(stop=10);self.server.positive=self.st.positive;self.server.negative=self.st.negative;self.server.direct=self.st.direct
        k=ch.store.KINDS;d=self.st.store.digests
        with self.assertRaises((ch.ledger.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.direct_reader(ch.q.PodIdentity('gateway-other','00000000-0000-0000-0000-000000000001')))
        self.server.outside=self.st.outside;self.st.retain(self.st.doc(10,attempt_sha256=d[k[9]],resume_sha256=d[k[8]],edge_uid=self.st.intent.edge_uid,edge_rv='20',backup_verified=False,outside=self.st.outside))
        candidate=self.st.store.docs[k[6]];pin=ch.artifacts.Pin(self.st.intent.operation_id,d[k[0]],d[k[6]],d[k[10]],candidate['base_backup_id'],candidate['base_manifest_sha256'],10,candidate['checkpoint_ciphertext_sha256'],10,self.st.pin.code_sha256)
        actual=ch.auth.Authenticated(d[k[0]],d[k[6]],candidate['checkpoint_sha256'],candidate['checkpoint_ciphertext_sha256'],{},1)
        stage=self.parent/'received';stage.mkdir(mode=0o700)
        with patch.object(ch.artifacts,'transfer',return_value=stage),patch.object(ch.auth,'authenticate',return_value=actual):
            result,sha=self.call(lambda:self.client.offhost_authenticate(pin,self.st.intent,d[k[3]],self.ssh.sha));self.assertEqual(result,actual);self.assertEqual(sha,ch.j.digest(ch.private._canonical(asdict(actual))));self.assertTrue((stage/'offhost-authentication.json').is_file())
            with self.assertRaises((ch.ledger.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.offhost_authenticate(pin,self.st.intent,d[k[3]],self.ssh.sha))
if __name__=='__main__':unittest.main()
