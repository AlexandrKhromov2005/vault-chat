"""Read-only final Auth preflight, bound to accepted producer quiesce evidence."""
from dataclasses import dataclass
from datetime import datetime
from scripts.vps import nats_quiesce as q,nats_quiesce_backend as b,nats_quiesce_inventory as inv,nats_quiesce_read as r,nats_quiesce_evidence as e


@dataclass(frozen=True)
class FinalAuthPreflight:
    target: q.DeploymentTarget
    identity: inv.ContainerIdentity
    version: r.DeploymentVersion
    metrics: e.AuthPodMetrics
    observed_at: datetime
    broker_identity: tuple
    topology: q.TopologyIdentity
    provider_ready: bool | None
    provider_last_success: datetime


def prepare(backend: b.Backend, handle: q.QuiescedHandle, *, timeout: float, clock=None) -> FinalAuthPreflight:
    """Prove original Auth, all stopped producers, fresh health and drained NATS.

    Does not mutate state or authorize a later patch. Revalidate exact identity,
    resourceVersion and fresh evidence before the separate final stop.
    """
    if not isinstance(backend,b.Backend) or not isinstance(handle,q.QuiescedHandle) or handle._state!='quiesced':
        b.fail('live quiesced handle and reviewed backend required','invalid_evidence')
    clock=q._resolve_clock(clock);deadline=q._monotonic(clock)+q._validate_timeout(timeout)
    d=handle.evidence;target=d.preserved_auth
    if tuple(x.name for x in d.stopped)!=q.STOP_ORDER or d.drain_checks!=q.DRAIN_ZERO_CHECKS:
        b.fail('producer quiesce evidence incomplete','invalid_evidence')
    targets={x.name:x for x in (*d.stopped,target)}
    if set(targets)!=set(q.FIXED_DEPLOYMENTS):
        b.fail('quiesced workload set is not exact','invalid_inventory')

    def check_inventory():
        snap=backend._inventory(deadline)
        q._verify_inventory({x.name:x for x in snap.snapshot.deployments},targets,set(q.STOP_ORDER),stopped_error='producer_recreated')
        ids,version=backend._identities(snap,target);i=ids[0]
        if len(ids)!=1 or i!=backend.auth_identity:b.fail('original Auth runtime changed','unexpected_replacement')
        return i,version

    i,_=check_inventory()
    observations=[]
    for _ in range(q.DRAIN_ZERO_CHECKS):
        obs=q._read_nats_observation(backend,d.topology,deadline,clock)
        if q._broker_identity(obs,d.topology,clock)!=d.broker_identity:
            b.fail('broker identity changed after producer quiesce','invalid_nats_observation')
        observations.append(obs)
    q._validate_drain_observations(observations,d.topology,clock)
    if backend.chat_final is None:b.fail('missing bound final Chat metrics','unverified_receipt')
    raw=backend.transport.read_metrics(i,timeout=backend._remaining(deadline));stamp=backend.now()
    final=r.verify_auth_health_metrics(raw,observed_at=stamp,now=backend.now(),
        provider_preflight=d.provider_preflight,deployment_uid=i.deployment_uid)
    metrics=e.combine_consumer_metrics(backend.chat_final,final.metrics)
    if metrics!=d.final_consumer_metrics:
        b.fail('drained counters changed after producer quiesce','metrics_loss_changed')
    if any(getattr(metrics,k)!=0 for k in q.PENDING_FIELDS):
        b.fail('final Auth work is not zero','pending_not_zero')
    after,version=check_inventory()
    if after!=i:b.fail('Auth runtime changed during preflight','unexpected_replacement')
    q._require_fresh(stamp,backend.now(),'final Auth preflight',code='stale_consumer_health')
    return FinalAuthPreflight(target,i,version,final.metrics,stamp,d.broker_identity,d.topology,
                              final.provider_ready,final.provider_last_success)
