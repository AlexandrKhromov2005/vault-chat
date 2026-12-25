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

if __name__=='__main__':unittest.main()
