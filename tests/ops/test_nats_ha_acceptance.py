"""Lightweight source checks; real kind acceptance is separately opt-in."""
import tempfile
import unittest
from pathlib import Path
from tests.ops import nats_ha_acceptance as nats

class CertificateTests(unittest.TestCase):
    def test_separate_route_and_client_ca_and_unique_route_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            docs=nats.certificate_material(Path(directory))
            self.assertEqual(set(docs),{'rpc-nats','rpc-auth','rpc-chat','rpc-media','route-nats-a','route-nats-b','route-nats-c'})
            client=docs['rpc-nats']['ca.pem']; route=docs['route-nats-a']['ca.pem']
            self.assertNotEqual(client,route)
            self.assertTrue(all(docs[k]['ca.pem']==client for k in docs if k.startswith('rpc-')))
            self.assertTrue(all(docs[k]['ca.pem']==route for k in docs if k.startswith('route-')))
            self.assertEqual(len({d['tls.key'] for d in docs.values()}),7)

class ExecTransportTests(unittest.TestCase):
    def test_only_transport_errors_are_retryable(self):
        for error in ('error dialing backend: connection refused', 'Unable to upgrade connection', 'unexpected EOF'):
            self.assertIsNotNone(nats.exec_transport_failure(error))
        for error in ('NATS fixture failed: connection refused', 'command terminated with exit code 1',
                      'Error from server (Forbidden)', 'unknown issue'):
            self.assertIsNone(nats.exec_transport_failure(error))

if __name__=='__main__':unittest.main()
