"""Final idle-only Auth shutdown and exact Auth-first recovery.

A live producer handle, fresh v2 receipt and unchanged authenticated broker
watermark are required. No migration proof, backup authorization, provider
readiness, marker, or broker mutation is emitted by this module.
"""
from dataclasses import dataclass
from scripts.vps import (nats_quiesce as q,nats_quiesce_idle_producers as p,
    nats_quiesce_idle_continuity as continuity,nats_quiesce_idle_evidence as idle,
    nats_quiesce_auth_receipt as receipt,nats_quiesce_stop as stop,
    nats_quiesce_app_receipts as app,nats_backup_watermark as wm,
    nats_backup_checkpoint as cp,nats_quiesce_broker as broker)


@dataclass(frozen=True)
class Evidence:
    before: continuity.Continuity
    runtime_exit: stop.CriExitEvidence
    after: wm.RoundEvidence
    inventory: broker.BrokerInventory
    backup_authorized: bool=False
    provider_ready_verified: bool=False


def _targets(h):return {t.name:t for t in h.evidence.original_targets}


def _inventory(h,deadline,*,auth_stopped,converge=False):
    backend=h._backend;targets=_targets(h);p._pin(backend,h.evidence.anchor.cluster_uid)
    snap=backend._inventory(deadline,converge=converge);states={x.name:x for x in snap.snapshot.deployments}
    q._verify_inventory(states,targets,set(q.STOP_ORDER)|({'auth'} if auth_stopped else set()),stopped_error='producer_recreated')
    p._pin(backend,h.evidence.anchor.cluster_uid)
    return snap


def _restore_auth(h,deadline,*,allow_original):
    backend=h._backend;anchor=h.evidence.anchor;targets=_targets(h);target=targets['auth']
    p._pin(backend,anchor.cluster_uid);snap=backend._inventory(deadline,converge=True)
    states={x.name:x for x in snap.snapshot.deployments}
    for name in q.STOP_ORDER:
        t=targets[name];s=states[name]
        idle.require(s.uid==t.uid and s.replicas==0 and not s.pods,'idle producer changed before Auth recovery')
    state,version=backend._deployment(snap,'auth')
    idle.require(state.uid==target.uid,'original idle Auth controller replaced')
    if allow_original and state.replicas==target.replicas and state.ready is True:
        ids,_=backend._identities(snap,target)
        idle.require(ids==(anchor.auth_identity,), 'original Auth changed during idle recovery')
        return ids[0]
    idle.require(state.replicas==0 and not state.pods,'Auth not exactly stopped for idle resume')
    ops=stop.build_final_auth_scale_patch(target,version,action='resume')
    p._pin(backend,anchor.cluster_uid)
    backend.transport.scale_final_auth_patch(q.NAMESPACE,ops,timeout=backend._remaining(deadline))
    snap=backend._inventory(deadline,converge=True);states={x.name:x for x in snap.snapshot.deployments}
    q._verify_resumed_state(states,target,require_new_pods=True)
    for n in q.STOP_ORDER:
        t=targets[n];s=states[n]
        idle.require(s.uid==t.uid and s.replicas==0 and not s.pods,'idle producer changed during Auth recovery')
    ident=backend._one(snap,'auth');state=states['auth']
    idle.require(state.ready is True and ident.deployment_uid==target.uid and len(state.pods)==1 and
        (ident.pod_name,ident.pod_uid)==(state.pods[0].name,state.pods[0].uid),'new original-controller Auth not ready')
    p._pin(backend,anchor.cluster_uid)
    return ident


def _resume(h,*,cause,allow_original):
    backend=h._backend;targets=_targets(h);producers=[targets[n] for n in q.STOP_ORDER]
    deadline=backend._deadline(q.RECOVERY_TIMEOUT_SECONDS)
    try:
        auth=_restore_auth(h,deadline,allow_original=allow_original)
        resumed=p._recover(backend,h.evidence.anchor,targets,producers,cause=cause,
            timeout=backend._remaining(deadline),
            restored_identity=None if auth==h.evidence.anchor.auth_identity else auth)
        h._state='resumed';return q.ResumeResult(q.expected_topology('ha'),('auth',*resumed))
    except Exception as exc:
        h._state='intervention';code=exc.code if isinstance(exc,q.QuiesceError) else 'transport_failed'
        if isinstance(exc,q.QuiesceError) and exc.intervention is not None:
            # Auth was restored before producer recovery and is already ready.
            raise q.QuiesceError('idle Auth restored; remaining producer recovery requires intervention',code=cause,
                resumed=('auth',*exc.resumed),intervention=q.InterventionState(cause,
                exc.intervention.unresolved,('auth',*exc.resumed),exc.intervention.failures)) from None
        raise q.QuiesceError('idle Auth-first recovery refused; intervention required',code=cause,
            intervention=q.InterventionState(cause,(targets['auth'],*reversed(producers)),(),(code,))) from None


def _close(watches):
    failed=False
    for w in watches:
        try:w.close()
        except Exception:failed=True
    if failed:p.b.fail('idle final Auth watcher cleanup failed','unverified_receipt')


class Handle:
    __slots__=('_producer','_evidence')
    def __init__(self,producer,evidence):self._producer=producer;self._evidence=evidence
    @property
    def evidence(self):return self._evidence
    def resume(self):
        h=self._producer
        if not h._lock.acquire(blocking=False):p.b.fail('idle handle busy','handle_reused')
        try:
            if h._state!='auth_quiesced':p.b.fail('idle final handle already consumed','handle_reused')
            h._state='auth_resuming';return _resume(h,cause='idle_final_resume',allow_original=False)
        finally:h._lock.release()


def stop_final_auth(handle,*,timeout,before_mutation=None):
    idle.require(type(handle) is p.Handle and (before_mutation is None or callable(before_mutation)),'live separate idle producer handle and optional durable guard required')
    h=handle;backend=h._backend;deadline=backend._deadline(timeout);targets=_targets(h);anchor=h.evidence.anchor
    if not h._lock.acquire(blocking=False):p.b.fail('idle handle busy','handle_reused')
    watches=[]
    try:
        if h._state!='quiesced':p.b.fail('idle producer handle already consumed','handle_reused')
        h._state='auth_finalizing'
        try:
            topology=q.expected_topology('ha');inventory=cp._brokers(backend,topology,deadline)
            before=continuity.check(backend,anchor,targets,q.STOP_ORDER,timeout=backend._remaining(deadline))
            idle.require(cp._brokers(backend,topology,deadline)==inventory,'idle physical broker inventory changed before Auth stop')
            snap=_inventory(h,deadline,auth_stopped=False);target=targets['auth'];ids,version=backend._identities(snap,target)
            idle.require(ids==(anchor.auth_identity,), 'idle Auth identity changed before final stop')
            logs=backend.transport.watch_final_auth_receipt(ids[0],timeout=backend._remaining(deadline));watches.append(logs)
            exited=backend.transport.watch_final_auth_exit(ids[0],timeout=backend._remaining(deadline));watches.append(exited)
            snap=_inventory(h,deadline,auth_stopped=False);current,current_version=backend._identities(snap,target)
            idle.require(current==ids and current_version==version,'idle Auth changed after final watches established')
            if before_mutation is not None:before_mutation()
            request=backend.now();q._require_fresh(before.auth.observed_at,request,'idle final Auth scrape',code='stale_consumer_health')
            idle.require(0<=(request-anchor.phase.last_at).total_seconds()<=q.MAX_TRANSITION_TIMEOUT_SECONDS,'idle shutdown anchor expired')
            ops=stop.build_final_auth_scale_patch(target,version,action='stop')
            backend.transport.scale_final_auth_patch(q.NAMESPACE,ops,timeout=backend._remaining(deadline))
            raw=exited.finish(timeout=backend._remaining(deadline));lines=logs.finish(timeout=backend._remaining(deadline))
            idle.require(type(lines) in (tuple,list) and len(lines)==1,'exactly one idle Auth shutdown receipt required')
            runtime=receipt.verify_bound_final_auth_shutdown(target,app.AppStopInput(ids[0],lines[0],raw),before.auth.metrics,
                baseline_observed_at=before.auth.observed_at,stop_requested_at=request,now=backend.now(),idle_baseline=before.auth)
            _close(watches);watches.clear();_inventory(h,deadline,auth_stopped=True,converge=True)
            rounds=[]
            for _ in range(q.DRAIN_ZERO_CHECKS):
                obs=q._read_nats_observation(backend,topology,deadline,backend);rounds.append(dict(obs.payloads))
                _inventory(h,deadline,auth_stopped=True)
                idle.require(cp._brokers(backend,topology,deadline)==inventory,'idle physical broker inventory changed after Auth stop')
            try:after=wm.phase(rounds,observed_at=backend.now(),topology='ha')
            except wm.WatermarkError as exc:raise q.QuiesceError('idle final broker evidence rejected',code='invalid_idle_backup_evidence') from exc
            idle.require(after.identity==anchor.phase.identity and after.watermark==anchor.phase.watermark and
                after.first_at>before.phase.last_at and (after.last_at-anchor.phase.last_at).total_seconds()<=q.MAX_TRANSITION_TIMEOUT_SECONDS,
                'idle broker identity/watermark changed at Auth shutdown')
            h._state='auth_quiesced';return Handle(h,Evidence(before,runtime,after,inventory))
        except Exception as exc:
            code=exc.code if isinstance(exc,q.QuiesceError) else 'transport_failed'
            try:_close(watches)
            except q.QuiesceError:code='unverified_receipt'
            restored=_resume(h,cause=code,allow_original=True)
            raise q.QuiesceError('idle final Auth stop refused; original workloads recovered',code=code,resumed=restored.resumed) from None
    finally:h._lock.release()
