import unittest
from dataclasses import replace
from unittest.mock import patch
from scripts.vps import nats_quiesce as q,nats_quiesce_auth_preflight as a
from tests.ops.test_nats_quiesce_backend import Clock,Transport,Backend


class Tests(unittest.TestCase):
    def setUp(self):
        self.clock=Clock();self.t=Transport(self.clock);self.b=Backend(self.t,monotonic=self.clock.monotonic,now=self.clock.now,sleep=self.clock.sleep)
        for name,value in [('read.collect_inventory',self.t.snap),('broker.observe',self.t.observe)]:
            p=patch('scripts.vps.nats_quiesce_backend.'+name,side_effect=value);p.start();self.addCleanup(p.stop)
        self.h=q.quiesce(self.b,topology='standalone',timeout=90,clock=self.clock)
    def prepare(self):return a.prepare(self.b,self.h,timeout=90,clock=self.clock)
    def test_exact_fresh_preflight_is_read_only(self):
        before=list(self.t.patches);r=self.prepare()
        self.assertEqual(r.identity,self.b.auth_identity);self.assertEqual(r.target,self.h.evidence.preserved_auth)
        self.assertEqual(self.t.patches,before)
    def test_wrong_provider_and_recreated_producer(self):
        self.t.provider=False;before=list(self.t.patches)
        with self.assertRaises(q.QuiesceError):self.prepare()
        self.t.provider=True
        self.t.states['media']=replace(self.t.states['media'],uid='changed')
        with self.assertRaises(q.QuiesceError):self.prepare()
        self.assertEqual(self.t.patches,before)
    def test_reused_handle_rejected(self):
        self.h.resume(self.b,timeout=90,clock=self.clock)
        with self.assertRaises(q.QuiesceError):self.prepare()
