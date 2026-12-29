"""Idle-only preflight never asserts FCM availability or a quiesced handle."""
from dataclasses import replace
from datetime import timedelta
import copy,json,unittest

from scripts.vps import nats_quiesce_idle_evidence as i,nats_quiesce_read as r
from tests.ops.test_nats_backup_watermark import TestHAWatermark
from tests.ops.test_nats_quiesce_evidence import auth_values,auth_metrics_text,chat_values,chat_metrics_text
from tests.ops.test_nats_cutover_edge_fence import uid

q=i.q

class IdleTests(unittest.TestCase):
    def auth(self,at,*,state='unknown',last=0,count=7,**changes):
        values={**r._HEALTH_BOOLS,**{k:at.timestamp()-1 for k in r._HEALTH_TIMES}}
        for key,val in zip(('ready','fresh','unknown'),{'unknown':(0,0,1),'accepted':(1,1,0),'failed':(0,1,0)}[state]):values['vault_push_provider_'+key]=val
        values['vault_push_provider_last_success_timestamp_seconds']=last
        values.update(changes)
        counters=auth_values(vault_push_pending=0,vault_push_signals_in_work=0,vault_push_stream_pending=0,vault_push_stream_ack_pending=0)
        return auth_metrics_text(values=counters)+''.join(f'# TYPE {k} gauge\n{k} {v}\n' for k,v in values.items())+f'# TYPE vault_push_sent_total counter\nvault_push_sent_total {count}\n'

    def identities(self):
        return tuple(i.inv.ContainerIdentity(q.NAMESPACE,name,uid(10+n),name+'-pod',uid(20+n),name,'containerd://'+str(n+1)*64) for n,name in enumerate(('auth','chat')))

    def fixture(self):
        now,rounds=TestHAWatermark().fixture();a,c=self.identities();values=[]
        for idx,rr in enumerate(rounds):
            at=now-timedelta(seconds=5-idx*2)
            values.append(i.observe(cluster_uid=uid(999),auth_identity=a,chat_identity=c,auth_raw=self.auth(at),
              chat_raw=chat_metrics_text(values=chat_values(vault_event_queue_pending=0)),broker_round={k:json.dumps(v) for k,v in rr.items()},observed_at=at,now=now))
        return now,tuple(values)

    def test_idle_unknown_is_not_provider_readiness_or_backup_permission(self):
        now,obs=self.fixture();result=i.verify(obs,now=now)
        self.assertEqual(result.accepted_count,7);self.assertEqual(result.phase.watermark.last,8)
        self.assertFalse(result.provider_ready_verified);self.assertFalse(result.backup_authorized);self.assertFalse(result.activation)
        self.assertEqual(obs[0].auth.provider_state,'unknown');self.assertEqual(obs[0].auth.provider_last_success,0)
        with self.assertRaises(q.QuiesceError):r.verify_auth_health_metrics(self.auth(now),observed_at=now,now=now)

    def test_refuse_conclusive_failure_inconsistent_provider_and_pending(self):
        now,_=self.fixture()
        for raw in (self.auth(now,state='failed'),self.auth(now,last=now.timestamp()-1),self.auth(now,state='accepted',last=0),
                    self.auth(now,vault_push_consumer_running=0),self.auth(now,vault_push_broker_connection_ready=0),
                    self.auth(now,vault_push_broker_consumer_info_last_success_timestamp_seconds=now.timestamp()-60),
                    self.auth(now).replace('vault_push_pending 0','vault_push_pending 1'),self.auth(now)+'vault_push_sent_total 7\n'):
            with self.assertRaises(q.QuiesceError):i.auth_idle_metrics(raw,observed_at=now,now=now)

    def test_existing_fresh_acceptance_not_claimed_as_preflight(self):
        now,_=self.fixture();got=i.auth_idle_metrics(self.auth(now,state='accepted',last=now.timestamp()-1),observed_at=now,now=now)
        self.assertEqual(got.provider_state,'fresh-accepted');self.assertEqual(got.accepted_count,7)

    def test_provider_activity_counter_and_identity_drift_refused(self):
        now,obs=self.fixture();a=obs[1]
        for bad in (replace(a,auth=replace(a.auth,accepted_count=8)),replace(a,auth=replace(a.auth,provider_last_success=1)),
                    replace(a,auth=replace(a.auth,metrics=replace(a.auth.metrics,auth_push_stream_pending=1))),
                    replace(a,auth=replace(a.auth,metrics=replace(a.auth.metrics,auth_push_signals_acked=30))),
                    replace(a,chat=replace(a.chat,chat_push_signals_stored=9)),replace(a,auth_identity=replace(a.auth_identity,pod_uid=uid(9999))),
                    replace(a,auth=replace(a.auth,provider_state='fresh-accepted')),replace(a,observed_at=obs[0].observed_at)):
            with self.assertRaises(q.QuiesceError):i.verify((obs[0],bad,obs[2]),now=now)

    def test_nonempty_or_changed_broker_watermark_and_stale_refused(self):
        now,obs=self.fixture();a=obs[-1];payload=copy.deepcopy(a.broker_round);pod=next(iter(payload));raw=json.loads(payload[pod])
        raw['account_details'][0]['stream_detail'][0]['state']['last_seq']=9;payload[pod]=json.dumps(raw)
        with self.assertRaises(q.QuiesceError):i.verify((*obs[:-1],replace(a,broker_round=payload)),now=now)
        with self.assertRaises(q.QuiesceError):i.verify(obs,now=now+timedelta(seconds=60))

    def test_running_single_pull_waiter_never_means_stop_or_backup_ready(self):
        now,obs=self.fixture();observations=[]
        for o in obs:
            payload={}
            for name,text in o.broker_round.items():
                raw=json.loads(text);raw['account_details'][0]['stream_detail'][0]['consumer_detail'][0]['num_waiting']=1;payload[name]=json.dumps(raw)
            observations.append(replace(o,broker_round=payload))
        result=i.verify(tuple(observations),now=now);self.assertIs(type(result.phase),i.wm.IdleRoundEvidence);self.assertFalse(result.backup_authorized);self.assertFalse(result.provider_ready_verified)
if __name__=='__main__':unittest.main()
