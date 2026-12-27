import copy,json,unittest,uuid
from dataclasses import replace
from datetime import timedelta
from scripts.vps import nats_cutover_provider_proof as p,nats_cutover_internal_receipt as r,nats_quiesce as q,nats_quiesce_inventory as inv,nats_quiesce_read as read
from tests.ops.test_nats_cutover_internal_receipt import InternalReceiptTests
from tests.ops.test_nats_backup_watermark import TestHAWatermark,text
from tests.ops.test_nats_quiesce_evidence import auth_metrics_text,auth_values

class ProviderProof(unittest.TestCase):
    def make(self,continuity=False):
        rows,args=InternalReceiptTests().fixture();receipt=r.parse(InternalReceiptTests().enc(rows),**args);journal=args['journal'];states=receipt.states;auth=next(x for x in states if x.name=='auth');pod=auth.pods[0]
        identity=inv.ContainerIdentity(q.NAMESPACE,'auth',auth.uid,pod.name,pod.uid,'auth','containerd://'+'a'*64,'sha256:'+'b'*64,0)
        at,rr=TestHAWatermark().fixture();after=copy.deepcopy(rr);later=at+timedelta(seconds=10)
        for row in rr:
            for raw in row.values():raw['account_details'][0]['stream_detail'][0]['consumer_detail'][0]['num_waiting']=1
        for row in after:
            for raw in row.values():
                raw['now']=text(p.watermark.stamp(raw['now'])+timedelta(seconds=10));st=raw['account_details'][0]['stream_detail'][0];st['state'].update(first_seq=10,last_seq=9);st['consumer_detail'][0].update(num_waiting=1,delivered={'consumer_seq':9,'stream_seq':9},ack_floor={'consumer_seq':9,'stream_seq':9})
        baseline=auth_values(vault_push_pending=0,vault_push_signals_in_work=0,vault_push_stream_pending=0,vault_push_stream_ack_pending=0);final={**baseline,'vault_push_signal_deliveries_total':baseline['vault_push_signal_deliveries_total']+1,'vault_push_signals_acked_total':baseline['vault_push_signals_acked_total']+1}
        def metric(values,sent,positive=False):
            raw=auth_metrics_text(values=values)+f'# TYPE vault_push_sent_total counter\nvault_push_sent_total {sent}\n'
            if positive:
                health={**read._HEALTH_BOOLS,**{name:later.timestamp()-1 for name in read._HEALTH_TIMES}}
                raw+=''.join(f'# TYPE {name} gauge\n{name} {value}\n' for name,value in health.items())
            return raw
        def snap(values,sent,when,rounds,count,positive):return p.capture(journal=journal,states=states,auth_identity=identity,metrics_raw=metric(values,sent,positive),rounds=[{k:json.dumps(v) for k,v in row.items()} for row in rounds],observed_at=when,now=when,mark_count=count,require_positive=positive)
        before=snap(baseline,4,at,rr,0,False);after_rounds=after;after=snap(final,5,later,after_rounds,1,True);challenge=p.Challenge(receipt.sha256,'synthetic-fixture','c'*64,str(uuid.UUID(int=333)),at+timedelta(seconds=1))
        if continuity:
            now=later+timedelta(seconds=29.5);rounds=copy.deepcopy(after_rounds)
            for row in rounds:
                for raw in row.values():raw['now']=text(p.watermark.stamp(raw['now'])+timedelta(seconds=29.5))
            health={**read._HEALTH_BOOLS,**{name:now.timestamp()-1 for name in read._HEALTH_TIMES}}
            health.update(vault_push_provider_ready=0,vault_push_provider_fresh=0,vault_push_provider_unknown=1,
                vault_push_provider_last_success_timestamp_seconds=after.provider_success)
            def current(values):
                raw=metric(final,5)+''.join(f'# TYPE {name} gauge\n{name} {value}\n' for name,value in values.items())
                return p.capture(journal=journal,states=states,auth_identity=identity,metrics_raw=raw,
                    rounds=[{k:json.dumps(v) for k,v in row.items()} for row in rounds],observed_at=now,now=now,mark_count=1,require_positive=True,continuity=after)
            observed=current(health)
            self.assertIsNone(observed.provider_ready);self.assertEqual(observed.provider_success,after.provider_success)
            for bad in (dict(health,vault_push_provider_unknown=0),dict(health,vault_push_provider_last_success_timestamp_seconds=0),dict(health,vault_push_consumer_running=0)):
                with self.assertRaises(q.QuiesceError):current(bad)
            with self.assertRaises(q.QuiesceError):p.accept(challenge,receipt=receipt,before=before,after=observed,puback_signal=challenge.signal_id)
        return challenge,receipt,before,after
    def test_aged_provider_requires_bound_continuity_not_new_success(self):self.make(continuity=True)

    def test_exact_one_provider_accepted_and_mark(self):
        challenge,receipt,before,after=self.make();proof=p.accept(challenge,receipt=receipt,before=before,after=after,puback_signal=challenge.signal_id);self.assertEqual(proof['scope'],'synthetic-fixture');self.assertEqual(proof['sequence'],9);self.assertTrue(proof['provider_http_200']);self.assertFalse(proof['device_delivery'])
    def test_no_provider_guess_or_duplicate_or_stale(self):
        challenge,receipt,before,after=self.make()
        for bad in (replace(after,provider_success=None),replace(after,provider_ready=None),replace(after,provider_success=challenge.started_at.timestamp()-1),replace(after,sent=6),replace(after,mark_count=0),replace(after,cursor=replace(after.cursor,last=10)),replace(after,metrics=replace(after.metrics,auth_push_signals_retried=after.metrics.auth_push_signals_retried+1)),replace(after,auth=replace(after.auth,restart_count=1))):
            with self.assertRaises(q.QuiesceError):p.accept(challenge,receipt=receipt,before=before,after=bad,puback_signal=challenge.signal_id)
        with self.assertRaises(q.QuiesceError):p.accept(challenge,receipt=receipt,before=before,after=after,puback_signal='f'*64)

if __name__=='__main__':unittest.main()
