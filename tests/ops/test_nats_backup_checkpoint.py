import datetime,json,unittest
from dataclasses import replace
from unittest.mock import patch
from scripts.vps import nats_quiesce as q,nats_quiesce_auth_final as final,nats_backup_checkpoint as cp
from scripts.vps import nats_quiesce_broker as b
from scripts.vps.nats_quiesce_backend import Backend
from tests.ops.test_nats_quiesce_backend import Clock
from tests.ops.test_nats_quiesce_auth_final import FinalTransport
from tests.ops.test_nats_ha_migration import raw_payload

class Transport(FinalTransport):
    def __init__(self,clock):super().__init__(clock);self.seq=8;self.replaced=False
    def observe(self,transport,topology,*,timeout,monotonic,now):
        data=raw_payload();data['now']=now().isoformat().replace('+00:00','Z');st=data['account_details'][0]['stream_detail'][0];st['created']='2026-01-01T00:00:00Z';st['state'].update(bytes=0,first_seq=self.seq+1,last_seq=self.seq);co=st['consumer_detail'][0];co.update(created='2026-01-01T00:00:01Z',num_waiting=0,delivered={'consumer_seq':self.seq,'stream_seq':self.seq},ack_floor={'consumer_seq':self.seq,'stream_seq':self.seq});return q.NatsObservation(True,topology,now(),{'nats-0':json.dumps(data)})
    def brokers(self,*args):
        return b.BrokerInventory(q.expected_topology('standalone'),(('nats','svc'),), (b.Broker('nats','ss','nats-0','changed' if self.replaced else 'pod','container',0,'data-nats-0','pvc','pv'),))

class Checkpoint(unittest.TestCase):
    def setUp(self):
        self.clock=Clock();self.t=Transport(self.clock);self.b=Backend(self.t,monotonic=self.clock.monotonic,now=self.clock.now,sleep=self.clock.sleep)
        for name,value in [('scripts.vps.nats_quiesce_backend.read.collect_inventory',self.t.snap),('scripts.vps.nats_quiesce_backend.broker.observe',self.t.observe),('scripts.vps.nats_backup_checkpoint._brokers',self.t.brokers)]:
            p=patch(name,side_effect=value);p.start();self.addCleanup(p.stop)
        self.h=q.quiesce(self.b,topology='standalone',timeout=90,clock=self.clock);self.f=final.stop_final_auth(self.b,self.h,timeout=90,clock=self.clock)
    def capture(self):return cp.capture(self.b,self.f,timeout=30,clock=self.clock)
    def test_exact_bracket_no_mutations(self):
        a=self.capture();self.clock.sleep(121);start=self.clock.now();self.clock.sleep(2);finish=self.clock.now();z=self.capture();self.assertEqual(cp.verify_bracket(a,z,start=start,finish=finish).last,8);self.assertEqual(self.t.patches,[(x,0) for x in (*q.STOP_ORDER,'auth')])
    def test_hidden_write_or_broker_replacement(self):
        a=self.capture();self.clock.sleep(121);start=self.clock.now();self.t.seq+=1;self.clock.sleep(2);finish=self.clock.now();z=self.capture()
        with self.assertRaises(q.QuiesceError):cp.verify_bracket(a,z,start=start,finish=finish)
        self.t.seq=8;self.t.replaced=True;new=self.capture()
        with self.assertRaises(q.QuiesceError):cp.verify_bracket(a,new,start=start,finish=finish)
    def test_resumed_or_recreated_application(self):
        a=self.capture();self.t.states['auth']=replace(self.t.states['auth'],uid='changed')
        with self.assertRaises(q.QuiesceError):self.capture()
        self.t.states['auth']=replace(self.t.states['auth'],uid=self.h.evidence.preserved_auth.uid);self.f.resume(self.b,clock=self.clock)
        with self.assertRaises(q.QuiesceError):self.capture()
        with self.assertRaises(q.QuiesceError):cp.verify_bracket(a,a,start=self.clock.now(),finish=self.clock.now())
