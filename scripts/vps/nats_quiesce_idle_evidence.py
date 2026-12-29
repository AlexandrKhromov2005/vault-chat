"""Separate read-only idle-backup preflight; never asserts provider readiness.

A quiet real provider may have no recent Send result. Zero queue alone cannot
prove provider health. This verifier accepts only positive consumer/broker
health, exact zero pending work and unchanged actual counters, including the
provider accepted-send count/last-success timestamp, across three fresh
broker rounds. It is not a quiesced handle and cannot authorize migration,
backup, provider replay, restore or activation.
"""
from dataclasses import dataclass
from datetime import datetime

from scripts.vps import (nats_quiesce as q,nats_quiesce_read as read,nats_quiesce_evidence as ev,
    nats_quiesce_inventory as inv,nats_backup_watermark as wm,nats_cutover_journal as j,nats_quiesce_k3s as k)


def require(ok,message):
    if not ok:raise q.QuiesceError(message,code='invalid_idle_backup_evidence')


@dataclass(frozen=True)
class AuthIdleRead:
    observed_at:datetime
    metrics:ev.AuthPodMetrics
    accepted_count:int
    provider_state:str
    provider_last_success:float


def auth_idle_metrics(raw,*,observed_at,now):
    """Strictly distinct from verify_auth_health_metrics; no fake success."""
    observed_at=ev._validate_now(observed_at);now=ev._validate_now(now)
    q._require_fresh(observed_at,now,'idle Auth metrics',code='stale_consumer_health')
    values=read._health_samples(raw);stamp=observed_at.timestamp();provider_name='vault_push_provider_last_success_timestamp_seconds'
    for name in read._HEALTH_TIMES-{provider_name}:
        age=stamp-values[name];require(values[name]>0 and -q.MAX_FUTURE_SKEW_SECONDS<=age<=q.MAX_OBSERVATION_AGE_SECONDS,
                   'idle Auth consumer/broker observation not fresh')
    provider=tuple(values[f'vault_push_provider_{part}'] for part in ('ready','fresh','unknown'));last=values[provider_name]
    require(last>=0 and last<=stamp+q.MAX_FUTURE_SKEW_SECONDS,'invalid idle provider timestamp')
    if provider==(1,1,0):
        require(last>0 and stamp-last<=q.MAX_OBSERVATION_AGE_SECONDS,'claimed provider acceptance is stale')
        state='fresh-accepted'
    elif provider==(0,0,1):
        require(last==0 or stamp-last>q.MAX_OBSERVATION_AGE_SECONDS,'unknown provider has inconsistent fresh acceptance')
        state='unknown'
    else:require(False,'conclusive provider failure or inconsistent health cannot be treated as idle')
    metrics=ev.parse_auth_metrics(raw)
    count=ev._parse_metrics(raw,(('vault_push_sent_total','accepted','counter'),),'idle accepted sends')['accepted']
    require(all(getattr(metrics,k)==0 for k in ('auth_push_pending','auth_push_signals_in_work','auth_push_stream_pending','auth_push_stream_ack_pending')),
            'Auth has pending work; idle-only backup preflight refused')
    return AuthIdleRead(observed_at,metrics,count,state,last)


@dataclass(frozen=True)
class Observation:
    cluster_uid:str
    auth_identity:inv.ContainerIdentity
    chat_identity:inv.ContainerIdentity
    auth:AuthIdleRead
    chat:ev.ChatPodMetrics
    broker_round:dict
    observed_at:datetime


@dataclass(frozen=True)
class IdlePreflight:
    cluster_uid:str
    auth_identity:inv.ContainerIdentity
    chat_identity:inv.ContainerIdentity
    accepted_count:int
    provider_last_success:float
    counters:q.ConsumerMetrics
    phase:wm.RoundEvidence
    provider_ready_verified:bool=False
    activation:bool=False
    backup_authorized:bool=False


def observe(*,cluster_uid,auth_identity,chat_identity,auth_raw,chat_raw,broker_round,observed_at,now):
    require(type(cluster_uid) is str and j.UID.fullmatch(cluster_uid) and type(auth_identity) is inv.ContainerIdentity and
            type(chat_identity) is inv.ContainerIdentity and auth_identity.namespace==chat_identity.namespace==q.NAMESPACE and
            auth_identity.deployment_name==auth_identity.container_name=='auth' and chat_identity.deployment_name==chat_identity.container_name=='chat' and
            auth_identity.pod_uid!=chat_identity.pod_uid and type(broker_round) is dict and
            set(broker_round)==set(q.expected_topology('ha').broker_pods),'exact independent application and three-broker identities required')
    for identity in (auth_identity,chat_identity):
        k.validate_identity(identity);require(all(type(x) is str and j.UID.fullmatch(x) for x in (identity.deployment_uid,identity.pod_uid)),
                                             'idle application UID malformed')
    require(auth_identity.container_id!=chat_identity.container_id and auth_identity.deployment_uid!=chat_identity.deployment_uid,
            'idle Auth and Chat share identity')
    a=auth_idle_metrics(auth_raw,observed_at=observed_at,now=now);c=ev.parse_chat_metrics(chat_raw)
    require(c.chat_event_queue_pending==0,'Chat producer has pending work; idle-only preflight refused')
    return Observation(cluster_uid,auth_identity,chat_identity,a,c,dict(broker_round),observed_at)


def verify(observations,*,now):
    """Three fresh quiet rounds, no mutation or authorization for the next step."""
    require(type(observations) is tuple and len(observations)==q.DRAIN_ZERO_CHECKS and all(type(x) is Observation for x in observations),
            'three exact idle observations required')
    first=observations[0];counter=ev.combine_consumer_metrics(first.chat,first.auth.metrics)
    prev=None;unknown=False
    for x in observations:
        require((x.cluster_uid,x.auth_identity,x.chat_identity)==(first.cluster_uid,first.auth_identity,first.chat_identity) and
                x.observed_at==x.auth.observed_at and type(x.auth) is AuthIdleRead,'idle application or runtime identity changed')
        q._require_fresh(x.observed_at,now,'idle application observation',code='stale_consumer_health')
        require(prev is None or x.observed_at>prev,'idle observations repeated or unordered');prev=x.observed_at
        actual=ev.combine_consumer_metrics(x.chat,x.auth.metrics)
        require(actual==counter and all(getattr(actual,k)==0 for k in q.PENDING_FIELDS) and x.auth.accepted_count==first.auth.accepted_count and
                x.auth.provider_last_success==first.auth.provider_last_success,'idle pending work, counters or provider activity changed')
        require(x.auth.provider_state in ('fresh-accepted','unknown') and not (unknown and x.auth.provider_state=='fresh-accepted'),
                'provider result changed during idle observations')
        unknown=unknown or x.auth.provider_state=='unknown'
    try:
        for x in observations:
            for raw in x.broker_round.values():
                _,at,_=wm.one(raw)
                require(abs((at-x.observed_at).total_seconds())<=q.MAX_OBSERVATION_AGE_SECONDS,'idle broker and application observations not contemporaneous')
        phase=wm.phase([x.broker_round for x in observations],observed_at=now,topology='ha')
    except wm.WatermarkError as exc:raise q.QuiesceError('idle broker watermark evidence rejected',code='invalid_idle_backup_evidence') from exc
    return IdlePreflight(first.cluster_uid,first.auth_identity,first.chat_identity,first.auth.accepted_count,first.auth.provider_last_success,counter,phase)
