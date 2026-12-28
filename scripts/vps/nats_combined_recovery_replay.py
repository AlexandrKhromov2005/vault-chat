"""Typed paired replay evidence from a newly restored, fenced cluster.

This component neither publishes nor activates HA. Its inputs must be actual
observations made by the trusted recovery coordinator. A synthetic provider
receipt must never authorize a real provider or an active runtime. A digest
of this component alone is not a full paired recovery receipt.
"""
from dataclasses import asdict, dataclass
from datetime import datetime

from scripts.vps import (nats_cutover_provider_proof as p,
    nats_cutover_provider_intent as canonical, nats_cutover_journal as j,
    nats_quiesce as q, nats_quiesce_inventory as inv,
    nats_quiesce_evidence as ev, nats_quiesce_read as read)


def require(ok,message):
    if not ok:raise q.QuiesceError(message,code='invalid_fresh_recovery_replay')


def _apps(journal,states,auth):
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            type(states) in (tuple,list) and len(states)==len(j.DEPLOYMENTS),
            'exact staged journal and fresh app inventory required')
    actual={x.name:x for x in states if type(x) is q.DeploymentState}
    require(set(actual)==set(j.DEPLOYMENTS),'unexpected app inventory')
    source={x.uid for x in journal.identity.deployments}|{i for x in journal.identity.deployments for _,i in x.pods}
    seen=set()
    for old in journal.identity.deployments:
        state=actual[old.name];count=0 if old.name=='gateway' else old.replicas
        require(state.namespace==q.NAMESPACE and type(state.replicas) is int and state.replicas==count and
                len(state.pods)==count and (count==0 or state.ready is True),'fresh staged app not at exact replicas')
        ids=[state.uid,*[x.uid for x in state.pods]]
        require(all(type(x) is str and j.UID.fullmatch(x) for x in ids) and len(set(ids))==len(ids) and
                not set(ids)&(source|seen),'fresh app reused source or another runtime identity')
        seen.update(ids)
    a=actual['auth'];require(type(auth) is inv.ContainerIdentity and auth.namespace==q.NAMESPACE and
        auth.deployment_name==auth.container_name=='auth' and auth.deployment_uid==a.uid and len(a.pods)==1 and
        (auth.pod_name,auth.pod_uid)==(a.pods[0].name,a.pods[0].uid),'Auth metrics not bound to exact fresh Pod')
    return tuple(sorted(states,key=lambda x:x.name))


@dataclass(frozen=True)
class Observation:
    scope:str
    cluster_uid:str
    recipient_uid:str
    old_signal:str
    new_signal:str
    old_mark_expiry:datetime
    eligible_recipients:int
    new_mark_count:int
    accepted_provider_calls:int
    capture:p.Capture


def capture(*,journal,scope,cluster_uid,recipient_uid,old_signal,new_signal,old_mark_expiry,
            eligible_recipients,new_mark_count,accepted_provider_calls,states,auth_identity,metrics_raw,
            rounds,observed_at,now,positive):
    require(scope in ('synthetic-fixture','approved-real-provider') and
            type(cluster_uid) is str and j.UID.fullmatch(cluster_uid) and cluster_uid!=journal.identity.cluster_uid and
            type(recipient_uid) is str and j.UID.fullmatch(recipient_uid) and
            all(type(value) is str and j.SHA.fullmatch(value) for value in (old_signal,new_signal)) and old_signal!=new_signal,
            'wrong recovery scope, cluster, recipient or signal identity')
    q._require_fresh(observed_at,now,'fresh replay observation',code='invalid_fresh_recovery_replay')
    require(isinstance(old_mark_expiry,datetime) and old_mark_expiry.tzinfo is not None and old_mark_expiry>observed_at and
            type(eligible_recipients) is int and eligible_recipients==1 and
            type(new_mark_count) is int and new_mark_count in (0,1) and
            type(accepted_provider_calls) is int and accepted_provider_calls in (0,1),
            'old mark, eligibility, or independent provider observation invalid')
    apps=_apps(journal,states,auth_identity);metrics=ev.parse_auth_metrics(metrics_raw)
    require(all(getattr(metrics,n)==0 for n in p.ZERO),'fresh Auth queue is not drained')
    sent=ev._parse_metrics(metrics_raw,p.SENT,'provider accepted Send')['sent']
    require(sent==accepted_provider_calls,'Auth send count differs from independent provider observation')
    success=None;ready=None
    if positive is True:
        health=read.verify_auth_health_metrics(metrics_raw,observed_at=observed_at,now=now)
        ready=health.provider_ready;success=dict(health.last_success)['vault_push_provider_last_success_timestamp_seconds']
        require(ready is True,'provider not positively ready')
    else:require(positive is False,'explicit positive mode required')
    c=p.Capture(observed_at,apps,auth_identity,p.cursor(rounds,observed_at),metrics,sent,success,new_mark_count,ready)
    return Observation(scope,cluster_uid,recipient_uid,old_signal,new_signal,old_mark_expiry,eligible_recipients,new_mark_count,accepted_provider_calls,c)


def accept(*,journal,checkpoint_sha256,scope,baseline,replayed,positive,old_puback,new_puback,old_publish_at,new_publish_at):
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            type(checkpoint_sha256) is str and j.SHA.fullmatch(checkpoint_sha256) and
            scope in ('synthetic-fixture','approved-real-provider') and
            all(type(x) is Observation for x in (baseline,replayed,positive)), 'exact recovery replay observations required')
    def key(x):return (x.scope,x.cluster_uid,x.recipient_uid,x.old_signal,x.new_signal,x.old_mark_expiry,x.eligible_recipients)
    require(key(baseline)==key(replayed)==key(positive) and baseline.scope==scope and
            baseline.cluster_uid!=journal.identity.cluster_uid and baseline.eligible_recipients==1 and
            old_puback==baseline.old_signal and new_puback==baseline.new_signal and old_puback!=new_puback,
            'replay PubAck, scope, recipient, checkpoint cluster or old mark changed')
    b,r,a=(x.capture for x in (baseline,replayed,positive))
    for o in (baseline,replayed,positive):
        c=o.capture
        require(type(c) is p.Capture and _apps(journal,c.apps,c.auth)==c.apps and
                c.sent==o.accepted_provider_calls and c.mark_count==o.new_mark_count and
                o.old_mark_expiry>c.observed_at and all(getattr(c.metrics,n)==0 for n in p.ZERO),
                'recovery observation is not bound to drained eligible fresh Auth')
    require(b.apps==r.apps==a.apps and b.auth==r.auth==a.auth and
            b.observed_at<=old_publish_at<=r.observed_at<=new_publish_at<=a.observed_at and
            0<=(r.observed_at-b.observed_at).total_seconds()<=p.MAX_PROBE_SECONDS and
            0<=(a.observed_at-r.observed_at).total_seconds()<=p.MAX_PROBE_SECONDS,
            'fresh app runtime or bounded observation chronology changed')
    require(b.cursor.last==b.cursor.delivered_consumer==b.cursor.ack_consumer==0 and
            (b.sent,r.sent,a.sent)==(0,0,1) and (b.mark_count,r.mark_count,a.mark_count)==(0,0,1) and
            a.provider_ready is True and a.provider_success is not None and
            new_publish_at.timestamp()<=a.provider_success<=a.observed_at.timestamp()+q.MAX_FUTURE_SKEW_SECONDS,
            'old replay must not send, and exactly one new provider acceptance and mark is required')
    for x,y in ((b,r),(r,a)):
        f,t=x.cursor,y.cursor
        require((f.servers,f.raft_views,f.stream_created,f.consumer_created)==(t.servers,t.raft_views,t.stream_created,t.consumer_created) and
                t.last==f.last+1 and t.delivered_consumer==f.delivered_consumer+1 and t.ack_consumer==f.ack_consumer+1 and
                all(getattr(y.metrics,n)-v==(1 if n in p.INCREASE else 0) for n,v in asdict(x.metrics).items()),
                'recovery replay did not yield exactly one lossless ACK without error/duplicate effects')
    return canonical._canonical({'version':1,'kind':'fresh-recovery-replay-evidence','scope':scope,
        'journal_sha256':j.digest(journal.encode()),'checkpoint_sha256':checkpoint_sha256,
        'cluster_uid':baseline.cluster_uid,'recipient_uid':baseline.recipient_uid,
        'baseline_sha256':j.digest(canonical._canonical(asdict(baseline))),
        'replayed_sha256':j.digest(canonical._canonical(asdict(replayed))),
        'positive_sha256':j.digest(canonical._canonical(asdict(positive))),
        'internal_apps_sha256':j.digest(canonical._canonical([asdict(x) for x in a.apps if x.name!='gateway'])),
        'old_puback':old_puback,'new_puback':new_puback,'old_provider_calls':0,'new_provider_calls':1,
        'old_mark_unchanged':True,'new_mark_count':1,'old_ack':1,'new_ack':1,
        'provider_http_200':True,'device_delivery':False,'activation':False,'restore_verified':False})
