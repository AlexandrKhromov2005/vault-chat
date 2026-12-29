from dataclasses import replace
from datetime import timedelta
import unittest
from scripts.vps import nats_backup_idle_checkpoint as cp
from tests.ops.test_nats_quiesce_idle_final_auth import Tests as FinalTests
q=cp.q

class Tests(unittest.TestCase):
    def setUp(self):
        f=FinalTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f
        self.h=f.stop();self.clock=f.clock
    def capture(self):return cp.capture(self.h,timeout=30)
    def test_exact_horizon_with_same_stopped_handle_no_mutations(self):
        a=self.capture();self.clock.sleep(121);start=self.clock.now();self.clock.sleep(2);finish=self.clock.now();z=self.capture()
        self.assertEqual(cp.verify_bracket(a,z,start=start,finish=finish).last,8)
        self.assertEqual(self.f.t.patches,[(x,0) for x in (*q.STOP_ORDER,'auth')]);self.assertFalse(z.backup_authorized)
    def test_early_horizon_and_resumed_handle_rejected(self):
        a=self.capture();self.clock.sleep(5);start=self.clock.now();self.clock.sleep(1);finish=self.clock.now();z=self.capture()
        with self.assertRaises(q.QuiesceError):cp.verify_bracket(a,z,start=start,finish=finish)
        self.h.resume()
        with self.assertRaises(q.QuiesceError):self.capture()
        with self.assertRaises(q.QuiesceError):cp.verify_bracket(a,z,start=start,finish=finish)
    def test_physical_broker_replacement_with_same_logical_watermark_refused(self):
        self.capture();self.f.brokers['claims'][0]['metadata']['uid']='new-claim'
        with self.assertRaises(q.QuiesceError):self.capture()
    def test_recreated_application_rejected(self):
        self.f.t.states['auth']=replace(self.f.t.states['auth'],uid='changed')
        with self.assertRaises(q.QuiesceError):self.capture()
    def test_different_handle_or_permission_cannot_be_substituted(self):
        a=self.capture();self.clock.sleep(121);start=self.clock.now();self.clock.sleep(1);finish=self.clock.now();z=self.capture()
        for bad in (replace(z,owner=object()),replace(z,backup_authorized=True)):
            with self.assertRaises(q.QuiesceError):cp.verify_bracket(a,bad,start=start,finish=finish)
if __name__=='__main__':unittest.main()
