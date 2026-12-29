"""Read-only bounded collection for the idle-only HA backup preflight.

The caller pins the cluster UID, the trusted K3s transport verifies that UID
on every read. No stop, scale, provider call or backup authorization is made.
"""
from datetime import datetime, timezone
import math
import time

from scripts.vps import (nats_quiesce as q, nats_quiesce_broker as broker,
    nats_quiesce_idle_evidence as idle, nats_quiesce_read as read)


def _apps(value):
    states=value.snapshot.deployments
    idle.require(len(states)==len(q.FIXED_DEPLOYMENTS) and
        {x.name for x in states}==set(q.FIXED_DEPLOYMENTS) and
        all(x.ready is True and x.replicas>0 and len(x.pods)==x.replicas for x in states),
        'idle preflight requires all exact original application deployments ready')
    result=[]
    for name in ('auth','chat'):
        identities=[x for x in value.snapshot.containers if x.deployment_name==name]
        state=next(x for x in states if x.name==name)
        idle.require(state.replicas==1 and len(identities)==1 and
            identities[0].deployment_uid==state.uid and
            (identities[0].pod_name,identities[0].pod_uid)==(state.pods[0].name,state.pods[0].uid),
            'idle application metrics identity differs from ready singleton')
        result.append(identities[0])
    return tuple(result)


def collect(transport,*,cluster_uid,timeout,monotonic=time.monotonic,
            now=lambda:datetime.now(timezone.utc),sleep=time.sleep):
    """Collect exactly three new bracketed rounds on the fixed HA topology."""
    idle.require(type(cluster_uid) is str and idle.j.UID.fullmatch(cluster_uid) and
        getattr(transport,'cluster_uid',None)==cluster_uid,
        'idle collection requires the explicit trusted cluster UID')
    idle.require(not isinstance(timeout,bool) and isinstance(timeout,(int,float)) and
        math.isfinite(timeout) and 0<timeout<=q.MAX_TRANSITION_TIMEOUT_SECONDS,
        'invalid idle collection timeout')
    start=monotonic();idle.require(math.isfinite(start),'invalid idle collection clock');end=start+timeout
    def remaining(maximum=q.MAX_TRANSITION_TIMEOUT_SECONDS):
        current=monotonic();delta=end-current
        idle.require(math.isfinite(current) and current>=start and delta>0,'idle collection deadline expired')
        return min(delta,maximum)
    def inventory():
        idle.require(getattr(transport,'cluster_uid',None)==cluster_uid,'idle collection cluster pin changed')
        value=read.collect_inventory(transport,timeout=remaining(read.MAX_READ_SECONDS),clock=monotonic)
        idle.require(getattr(transport,'cluster_uid',None)==cluster_uid,'idle collection cluster pin changed')
        return value
    topology=q.expected_topology('ha');items=[];initial=None;previous=None
    for _ in range(q.DRAIN_ZERO_CHECKS):
        if previous is not None:
            # Broker monitor timestamps can otherwise be identical.
            pause=1.1-(monotonic()-previous)
            if pause>0:sleep(min(pause,remaining()))
        before=inventory();auth,chat=_apps(before)
        idle.require(initial is None or before.snapshot==initial,'idle application inventory changed across rounds')
        initial=before.snapshot
        auth_raw=transport.read_metrics(auth,timeout=remaining(read.MAX_READ_SECONDS));stamp=now()
        chat_raw=transport.read_metrics(chat,timeout=remaining(read.MAX_READ_SECONDS))
        observed=broker.observe(transport,topology,timeout=remaining(broker.MAX_TIMEOUT),monotonic=monotonic,now=now)
        idle.require(type(observed) is q.NatsObservation and observed.authenticated is True and
            observed.topology==topology and type(observed.payloads) is dict,
            'idle collection requires exact direct authenticated HA observation')
        after=inventory();finish=now()
        idle.require(after.snapshot==before.snapshot and _apps(after)==(auth,chat),
            'idle application identity changed during metrics and broker observation')
        q._require_fresh(observed.observed_at,finish,'idle direct broker observation',code='stale_nats_observation')
        items.append(idle.observe(cluster_uid=cluster_uid,auth_identity=auth,chat_identity=chat,
            auth_raw=auth_raw,chat_raw=chat_raw,broker_round=observed.payloads,observed_at=stamp,now=finish))
        previous=monotonic();remaining()
    return idle.verify(tuple(items),now=now())
