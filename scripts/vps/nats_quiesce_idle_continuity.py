"""Bounded read-only continuity checks after each reviewed producer stop.

No provider readiness is inferred, no scale is performed, and neither this
observation nor the anchor can authorize a backup or a migration. The caller
must independently maintain its original Deployment targets, durable fence,
and exact reviewed transport throughout the transition.
"""
from dataclasses import dataclass
from scripts.vps import (nats_quiesce as q,nats_quiesce_backend as b,
    nats_quiesce_idle_evidence as idle,nats_quiesce_evidence as ev,
    nats_backup_watermark as wm)


@dataclass(frozen=True)
class Continuity:
    auth: idle.AuthIdleRead
    phase: wm.RoundEvidence
    counters: q.ConsumerMetrics
    backup_authorized: bool=False
    provider_ready_verified: bool=False


def check(backend,anchor,targets,stopped,*,timeout):
    """Three fresh bracketed rounds on the same runtime and zero watermark."""
    idle.require(type(backend) is b.Backend and type(anchor) is idle.IdlePreflight and
        anchor.backup_authorized is False and anchor.provider_ready_verified is False and
        anchor.activation is False and getattr(backend.transport,'cluster_uid',None)==anchor.cluster_uid,
        'idle continuity requires the explicit pinned idle-only anchor')
    idle.require(type(targets) is dict and set(targets)==set(q.FIXED_DEPLOYMENTS) and
        all(type(t) is q.DeploymentTarget and t.name==name and t.namespace==q.NAMESPACE for name,t in targets.items()) and
        type(stopped) is tuple and stopped==q.STOP_ORDER[:len(stopped)],
        'invalid exact original targets or stopped producer prefix')
    idle.require(type(anchor.phase) is wm.RoundEvidence and
        targets['auth'].uid==anchor.auth_identity.deployment_uid and targets['chat'].uid==anchor.chat_identity.deployment_uid and
        backend.auth_identity==anchor.auth_identity and backend.chat_identity==anchor.chat_identity,
        'idle original Auth/Chat identity changed')
    deadline=backend._deadline(timeout);topology=q.expected_topology('ha');items=[];auth=None
    def inventory():
        idle.require(getattr(backend.transport,'cluster_uid',None)==anchor.cluster_uid,'idle cluster pin changed')
        snap=backend._inventory(deadline)
        states={x.name:x for x in snap.snapshot.deployments}
        idle.require(len(states)==len(snap.snapshot.deployments) and set(states)==set(targets) and
            all(x.ready is True for n,x in states.items() if n not in stopped),
            'idle running Deployment not ready or inventory changed')
        q._verify_inventory(states,targets,set(stopped),stopped_error='producer_recreated')
        idle.require(backend._one(snap,'auth')==anchor.auth_identity,'idle Auth runtime changed')
        if 'chat' not in stopped:idle.require(backend._one(snap,'chat')==anchor.chat_identity,'idle Chat runtime changed')
        return snap.snapshot
    for _ in range(q.DRAIN_ZERO_CHECKS):
        before=inventory()
        raw=backend.transport.read_metrics(anchor.auth_identity,timeout=backend._remaining(deadline));stamp=backend.now()
        auth=idle.auth_idle_metrics(raw,observed_at=stamp,now=backend.now())
        elapsed=(stamp-anchor.phase.last_at).total_seconds()
        idle.require(0<elapsed<=q.MAX_TRANSITION_TIMEOUT_SECONDS and
            auth.accepted_count==anchor.accepted_count and auth.provider_last_success==anchor.provider_last_success,
            'idle anchor expired or provider activity changed')
        if 'chat' in stopped:
            chat=backend.chat_final
            idle.require(type(chat) is ev.ChatPodMetrics,'idle Chat lacks final bound shutdown metrics')
        else:
            chat=ev.parse_chat_metrics(backend.transport.read_metrics(anchor.chat_identity,timeout=backend._remaining(deadline)))
        counters=ev.combine_consumer_metrics(chat,auth.metrics)
        idle.require(counters==anchor.counters and all(getattr(counters,k)==0 for k in q.PENDING_FIELDS),
            'idle counters changed or work arrived during stop sequence')
        obs=backend.observe_nats(topology,timeout=backend._remaining(deadline))
        idle.require(type(obs) is q.NatsObservation and obs.authenticated is True and obs.topology==topology and
            type(obs.payloads) is dict and set(obs.payloads)==set(topology.broker_pods),'idle direct HA observation missing')
        after=inventory();now=backend.now()
        idle.require(before==after,'idle workload runtime changed while reading')
        q._require_fresh(obs.observed_at,now,'idle direct broker observation',code='stale_nats_observation')
        q._require_fresh(stamp,now,'idle Auth scrape',code='stale_consumer_health')
        items.append(obs.payloads)
    try:phase=wm.phase(items,observed_at=backend.now(),topology='ha')
    except wm.WatermarkError as exc:raise q.QuiesceError('idle broker continuity refused',code='invalid_idle_backup_evidence') from exc
    idle.require(phase.identity==anchor.phase.identity and phase.watermark==anchor.phase.watermark and
        phase.first_at>anchor.phase.last_at and (phase.last_at-anchor.phase.last_at).total_seconds()<=q.MAX_TRANSITION_TIMEOUT_SECONDS,
        'idle HA broker identity, watermark or time changed')
    return Continuity(auth,phase,counters)
