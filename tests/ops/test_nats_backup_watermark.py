import copy,json,unittest
from datetime import datetime,timedelta,timezone
from scripts.vps import nats_backup_watermark as w
from scripts.vps import nats_ha_migration as m
T=datetime(2026,12,26,12,tzinfo=timezone.utc)
def text(t):return t.isoformat().replace('+00:00','Z')
def payload(t,seq=8):
    return {'server_id':'N'+'A'*55,'now':text(t), 'accounts':1,'total':1,'streams':1,'consumers':1,'messages':0,'account_details':[{'name':'$G','stream_detail':[{'name':m.STREAM_NAME,'created':text(T-timedelta(seconds=60)), 'state':{'messages':0,'bytes':0,'consumer_count':1,'first_seq':seq+1,'last_seq':seq},'consumer_detail':[{'name':m.CONSUMER_NAME,'stream_name':m.STREAM_NAME,'created':text(T-timedelta(seconds=50)),'num_pending':0,'num_ack_pending':0,'num_redelivered':0,'num_waiting':0,'delivered':{'consumer_seq':seq,'stream_seq':seq},'ack_floor':{'consumer_seq':seq,'stream_seq':seq}}]}]}]}
def phases(t=T,seq=8):return [json.dumps(payload(t+timedelta(seconds=i*2),seq)) for i in range(3)]
def observe(t=T,seq=8):return w.phase(phases(t,seq),observed_at=t+timedelta(seconds=5),topology='standalone')
class TestWatermark(unittest.TestCase):
    def test_quiesced_backup(self):
        start=T+timedelta(seconds=125);finish=T+timedelta(seconds=180)
        self.assertEqual(w.bracket(observe(),observe(finish),start=start,finish=finish).last,8)
    def test_zero_counts_hide_publish_ack(self):
        start=T+timedelta(seconds=125);finish=T+timedelta(seconds=180)
        with self.assertRaises(w.WatermarkError):w.bracket(observe(),observe(finish,9),start=start,finish=finish)
        rounds=phases();rounds[-1]=json.dumps(payload(T+timedelta(seconds=4),9))
        with self.assertRaises(w.WatermarkError):w.phase(rounds,observed_at=T+timedelta(seconds=5),topology='standalone')
    def test_horizon_staleness_and_missing_fields(self):
        with self.assertRaises(w.WatermarkError):w.bracket(observe(),observe(T+timedelta(seconds=60)),start=T+timedelta(seconds=30),finish=T+timedelta(seconds=60))
        with self.assertRaises(w.WatermarkError):w.phase(phases(),observed_at=T+timedelta(seconds=90),topology='standalone')
        raw=payload(T);del raw['account_details'][0]['stream_detail'][0]['state']['last_seq']
        with self.assertRaises(w.WatermarkError):w.one(json.dumps(raw))
    def test_waiting_lost_and_replaced(self):
        raw=payload(T);raw['account_details'][0]['stream_detail'][0]['consumer_detail'][0]['num_waiting']=1
        with self.assertRaises(w.WatermarkError):w.one(json.dumps(raw))
        raw=payload(T);raw['account_details'][0]['stream_detail'][0]['state']['lost']={'msgs':[3]}
        with self.assertRaises(w.WatermarkError):w.one(json.dumps(raw))
        rounds=phases();raw=payload(T+timedelta(seconds=4));raw['server_id']='N'+'B'*55;rounds[-1]=json.dumps(raw)
        with self.assertRaises(w.WatermarkError):w.phase(rounds,observed_at=T+timedelta(seconds=5),topology='standalone')
class TestHAWatermark(unittest.TestCase):
    def fixture(self):
        from tests.ops.test_nats_ha_drain import rounds
        at,rr=rounds()
        for sample in rr:
            for raw in sample.values():
                st=raw['account_details'][0]['stream_detail'][0];st['created']=text(at-timedelta(minutes=2));st['state'].update(bytes=0,first_seq=9,last_seq=8)
                co=st['consumer_detail'][0];co.update(created=text(at-timedelta(minutes=1)),num_waiting=0,delivered={'consumer_seq':8,'stream_seq':8},ack_floor={'consumer_seq':8,'stream_seq':8})
        return at,rr
    def verify(self,at,rr):return w.phase([{k:json.dumps(v) for k,v in x.items()} for x in rr],observed_at=at,topology='ha')
    def test_all_three_actual_shape(self):
        at,rr=self.fixture();self.assertEqual(self.verify(at,rr).watermark.last,8)
    def test_divergence_leader_change_and_redelivery(self):
        for case in ('sequence','creation','leader','pending','missing'):
            at,rr=self.fixture();raw=rr[-1][m.HA_PODS[0]];st=raw['account_details'][0]['stream_detail'][0]
            if case=='sequence':st['state'].update(first_seq=10,last_seq=9)
            elif case=='creation':st['created']=text(at-timedelta(minutes=3))
            elif case=='leader':st['cluster']['leader']=m.HA_PODS[1]
            elif case=='pending':st['consumer_detail'][0]['num_redelivered']=1
            else:del rr[-1][m.HA_PODS[0]]
            with self.subTest(case=case),self.assertRaises(w.WatermarkError):self.verify(at,rr)
    def test_running_singleton_pull_waiter_is_not_stopped_backup_evidence(self):
        at,rr=self.fixture()
        for sample in rr:
            for raw in sample.values():raw['account_details'][0]['stream_detail'][0]['consumer_detail'][0]['num_waiting']=1
        rounds=[{k:json.dumps(v) for k,v in x.items()} for x in rr]
        got=w.idle_phase(rounds,observed_at=at);self.assertIs(type(got),w.IdleRoundEvidence);self.assertEqual(got.watermark.last,8)
        with self.assertRaises(w.WatermarkError):w.phase(rounds,observed_at=at,topology='ha')
        with self.assertRaises(w.WatermarkError):w.bracket(got,got,start=at,finish=at)
        rr[-1][m.HA_PODS[0]]['account_details'][0]['stream_detail'][0]['consumer_detail'][0]['num_waiting']=2
        with self.assertRaises(w.WatermarkError):w.idle_phase([{k:json.dumps(v) for k,v in x.items()} for x in rr],observed_at=at)
    def test_running_idle_waiter_never_accepts_unacked_or_stored_data(self):
        at,rr=self.fixture();co=rr[0][m.HA_PODS[0]]['account_details'][0]['stream_detail'][0]['consumer_detail'][0];co.update(num_waiting=1,num_ack_pending=1)
        with self.assertRaises(w.WatermarkError):w.idle_phase([{k:json.dumps(v) for k,v in x.items()} for x in rr],observed_at=at)
if __name__=='__main__':unittest.main()
