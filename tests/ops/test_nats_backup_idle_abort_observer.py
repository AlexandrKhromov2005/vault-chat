from dataclasses import asdict,replace
from datetime import timedelta
import socket,unittest
from unittest.mock import patch
from scripts.vps import nats_backup_idle_abort_observer as a
from tests.ops.test_nats_backup_idle_observer import Tests as ObserverTests
from tests.ops.test_nats_backup_idle_store import Tests as StoreTests

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):ObserverTests.setUpClass()
    @classmethod
    def tearDownClass(cls):ObserverTests.tearDownClass()
    def setUp(self):
        self.o=ObserverTests();self.o.setUp();self.addCleanup(self.o.doCleanups);self.observer=self.o.observer
        self.s=StoreTests();self.s.setUp();self.addCleanup(self.s.doCleanups)
        positive=self.observer.prepare(self.o.f.credentials);self.observer.close()
        i=replace(self.s.intent,created_at=positive.observed_at+timedelta(microseconds=1));self.s.intent=i
        self.s.pin=replace(self.s.pin,probe_id=positive.probe_id,challenge=asdict(self.o.f.challenge));self.s.store=a.store.Store(self.s.root,self.s.pin)
        self.s.positive=positive;self.s.negative=a.edge.real.m.OutsideFence(positive.probe_id,i.created_at,False)
        self.s.retain(i.encode());self.s.retain(self.s.doc(1,spec=self.s.spec,services_sha256='1'*64,probe_id=self.s.pin.probe_id,observed_at=positive.observed_at))
        d=self.s.store.digests;k=a.store.KINDS
        self.s.retain(self.s.doc(2,baseline_sha256=d[k[1]],request=asdict(a.edge.real._request(i.edge_uid,i.edge_resource_version,self.s.spec,0))))
        self.s.retain(self.s.doc(3,attempt_sha256=d[k[2]],edge_uid=i.edge_uid,edge_rv='19',outside=asdict(self.s.negative)))
        self.pin=a.RecoveryPin.capture(self.s.store);self.observer=self.fresh()
    def fresh(self,nonce='b'*64):
        f=self.o.f;ob=a.idle.IdleProbe(endpoint=f.probe.endpoint,ca_pem=f.cert.read_text(),nonce=nonce,room=f.room,challenge=f.challenge);ob._probe._tcp=f.probe._tcp;return ob
    def arm(self):
        with socket.socket() as reserved:
            reserved.bind(('127.0.0.1',0))
            with patch.object(self.observer._probe,'_tcp',side_effect=lambda:socket.create_connection(reserved.getsockname(),timeout=3)):
                return a.arm(observer=self.observer,pin=self.pin,directory=self.s.root)
    def test_exact_persisted_history_fresh_negative_and_three_direct_old_reads(self):
        self.pin=a.RecoveryPin.decode(self.pin.encode());self.assertFalse(self.arm().reachable)
        self.assertEqual(self.o.f.server.login_count,1)
        p=self.o.pods;self.observer.login_gateway(p[0],self.o.connect,self.o.f.credentials)
        for pod in p[1:]:self.observer.read_gateway(pod,self.o.connect)
        self.assertFalse(self.observer.confirm_external(tuple(x.uid for x in p)).new_message_sent)
        self.assertEqual(self.o.f.server.login_count,2);self.assertEqual(self.o.f.server.send_count,0)
    def test_public_already_open_is_not_fabricated_fence(self):
        with self.assertRaises(a.store.ledger.q.QuiesceError):a.arm(observer=self.observer,pin=self.pin,directory=self.s.root)
        self.assertTrue(self.observer._closed);self.assertEqual(self.o.f.server.login_count,1)
    def test_changed_nonce_and_historical_digest_refused(self):
        self.observer=self.fresh('c'*64)
        with self.assertRaises(a.store.ledger.q.QuiesceError):self.arm()
        self.observer=self.fresh();path=self.s.root/(a.store.KINDS[1]+'.json');path.write_bytes(path.read_bytes()+b' ')
        with self.assertRaises(a.store.ledger.q.QuiesceError):self.arm()
        self.assertEqual(self.o.f.server.login_count,1);self.assertTrue(self.observer._closed)
    def test_incomplete_or_exposed_prefix_refused(self):
        with self.assertRaises(a.store.ledger.q.QuiesceError):a.RecoveryPin(self.pin.original,self.pin.prefix[:-1])
        with self.assertRaises(a.store.ledger.q.QuiesceError):a.RecoveryPin(self.pin.original,tuple((n,'a'*64) for n in a.store.KINDS[:10]))
if __name__=='__main__':unittest.main()
