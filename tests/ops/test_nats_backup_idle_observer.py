import socket,unittest
from unittest.mock import patch
from scripts.vps import nats_backup_idle_observer as idle
from tests.ops.test_cnpg_nats_outside_probe import OutsideProbeTests,uid

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):OutsideProbeTests.setUpClass()
    @classmethod
    def tearDownClass(cls):OutsideProbeTests.tearDownClass()
    def setUp(self):
        f=OutsideProbeTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f
        self.observer=idle.IdleProbe(endpoint=f.probe.endpoint,ca_pem=f.cert.read_text(),nonce='b'*64,room=f.room,challenge=f.challenge)
        self.observer._probe._tcp=f.probe._tcp;self.pods=tuple(idle.probe.m.q.PodIdentity('gateway-test-'+str(i),uid(1000+i)) for i in range(3))
    def fence(self):
        self.assertTrue(self.observer.prepare(self.f.credentials).reachable)
        with socket.socket() as reserved:
            reserved.bind(('127.0.0.1',0))
            with patch.object(self.observer._probe,'_tcp',side_effect=lambda:socket.create_connection(reserved.getsockname(),timeout=3)):
                self.assertFalse(self.observer.observe_fence().reachable)
    def connect(self,pod):return socket.create_connection(self.f.server.server_address,timeout=3)
    def direct(self):
        first=self.observer.login_gateway(self.pods[0],self.connect,self.f.credentials)
        rest=[self.observer.read_gateway(p,self.connect) for p in self.pods[1:]];return [first,*rest]
    def test_exact_three_direct_tls_then_external_no_send(self):
        self.f.server.login_limit=2;self.fence();reads=self.direct();result=self.observer.confirm_external(tuple(p.uid for p in self.pods))
        self.assertEqual(tuple(x.pod_uid for x in reads),tuple(p.uid for p in self.pods));self.assertIsNone(result.pod_uid);self.assertEqual(result.attachment_sha256,self.f.challenge.attachment_sha256)
        self.assertEqual(self.f.server.login_count,2);self.assertEqual(self.f.server.send_count,0);self.assertFalse(result.new_message_sent)
        self.observer.close();self.assertIsNone(self.observer._token)
    def test_missing_direct_or_wrong_uid_or_changed_data_refused(self):
        self.fence();self.observer.login_gateway(self.pods[0],self.connect,self.f.credentials)
        with self.assertRaises(idle.probe.ProbeError):self.observer.confirm_external(tuple(p.uid for p in self.pods))
        for p in self.pods[1:]:self.observer.read_gateway(p,self.connect)
        self.f.server.attachment=b'changed'
        with self.assertRaises(idle.probe.ProbeError):self.observer.confirm_external(tuple(p.uid for p in self.pods))
        self.assertEqual(self.f.server.send_count,0)
    def test_failed_pinned_tunnel_terminal_verification_discards_session(self):
        self.fence();parent=self
        class SSH:user='root'
        class Tunnel:
            def __init__(self,**kw):pass
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def connect(self,pod):return parent.connect(pod)
            def verify(self):raise idle.probe.ProbeError('fixture UID changed')
        with patch.object(idle.transport,'PinnedSsh',SSH),patch.object(idle.transport,'GatewayTunnel',Tunnel),self.assertRaises(idle.probe.ProbeError):
            idle.read_gateway(ssh=SSH(),cluster_uid=uid(999),observer=self.observer,pod=self.pods[0],credentials=self.f.credentials)
        self.assertIsNone(self.observer._token);self.assertEqual(self.observer._direct,set())
        with self.assertRaises(idle.probe.ProbeError):self.direct()
        self.assertEqual(self.f.server.send_count,0)
    def test_migration_attempt_not_accepted_as_idle(self):
        self.fence();self.observer._probe._attempted=True
        with self.assertRaises(idle.probe.ProbeError):self.direct()
        self.assertEqual(self.f.server.send_count,0)
if __name__=='__main__':unittest.main()
