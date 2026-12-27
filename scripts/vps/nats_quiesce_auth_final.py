"""Final Auth shutdown after producer quiesce; bounded, identity-bound recovery.

No broker changes, activation, credentials, or CLI are provided. A caller must
explicitly supply the reviewed cluster backend and a live quiesced handle.
"""
from dataclasses import dataclass
from datetime import datetime
from scripts.vps import (
    nats_quiesce as q, nats_quiesce_backend as b,
    nats_quiesce_auth_preflight as pre, nats_quiesce_auth_receipt as receipt,
    nats_quiesce_app_receipts as app, nats_quiesce_stop as stop,
)


@dataclass(frozen=True)
class FinalAuthEvidence:
    preflight: pre.FinalAuthPreflight
    runtime_exit: stop.CriExitEvidence
    observed_at: datetime


def _targets(handle):
    d=handle.evidence
    return {x.name:x for x in (*d.stopped,d.preserved_auth)}


def _inventory(backend,handle,deadline,*,auth_stopped,converge=False):
    snap=backend._inventory(deadline,converge=converge)
    names=set(q.STOP_ORDER)
    if auth_stopped:names.add(q.AUTH_DEPLOYMENT)
    q._verify_inventory({x.name:x for x in snap.snapshot.deployments},_targets(handle),names,stopped_error='producer_recreated')
    return snap


def _restore_auth(backend,handle,deadline,*,allow_original):
    """Only original deployment UID, exact zero or unchanged ready original."""
    target=handle.evidence.preserved_auth
    snap=backend._inventory(deadline,converge=True)
    state,version=backend._deployment(snap,target.name)
    if state.uid!=target.uid:b.fail('original Auth Deployment replaced','unexpected_replacement')
    if state.replicas==target.replicas and state.ready is True:
        if not allow_original or state.pods!=target.original_pods:
            b.fail('Auth not in expected stopped or unchanged state','unexpected_replacement')
        ids,_=backend._identities(snap,target)
        if len(ids)!=1 or ids[0]!=backend.auth_identity:
            b.fail('Auth original runtime replaced','unexpected_replacement')
        return
    if state.replicas!=0 or state.pods:b.fail('Auth partially stopped','partial_stop')
    ops=stop.build_final_auth_scale_patch(target,version,action='resume')
    backend.transport.scale_final_auth_patch(q.NAMESPACE,ops,timeout=backend._remaining(deadline))
    snap=backend._inventory(deadline,converge=True)
    state,_=backend._deployment(snap,target.name)
    q._verify_resumed_state({target.name:state},target,require_new_pods=True)
    backend.auth_identity=None


def _rollback(backend,handle,clock,*,cause,allow_original):
    deadline=q._monotonic(clock)+q.RECOVERY_TIMEOUT_SECONDS
    auth=handle.evidence.preserved_auth
    try:
        # Never resume a producer until its sole consumer has a verified ready
        # original controller. Also reject a recreated producer before scaling.
        snap=backend._inventory(deadline,converge=True)
        for t in handle.evidence.stopped:
            state,_=backend._deployment(snap,t.name)
            if state.uid!=t.uid or state.replicas!=0 or state.pods:
                b.fail('producer changed before Auth-first recovery','unexpected_replacement')
        _restore_auth(backend,handle,deadline,allow_original=allow_original)
        resumed,intervention=q._perform_rollback(backend,list(handle.evidence.stopped),deadline,clock,cause=cause)
        if intervention is not None:
            handle._state='intervention'
            raise q.QuiesceError('producer recovery incomplete',code=cause,intervention=intervention,resumed=(auth.name,*resumed))
        handle._state='resumed'
        return q.ResumeResult(handle.topology,(auth.name,*resumed))
    except q.QuiesceError as exc:
        handle._state='intervention'
        if exc.intervention is not None:raise
        unresolved=(auth,*reversed(handle.evidence.stopped))
        intervention=q.InterventionState(cause=cause,unresolved=unresolved,resumed=(),failures=(exc.code,))
        raise q.QuiesceError('Auth-first recovery refused; intervention required',code=cause,intervention=intervention) from None
    except Exception:
        handle._state='intervention'
        intervention=q.InterventionState(cause=cause,unresolved=(auth,*reversed(handle.evidence.stopped)),resumed=(),failures=('transport_failed',))
        raise q.QuiesceError('Auth-first recovery failed; intervention required',code=cause,intervention=intervention) from None


def _close_watches(watches):
    failed=False
    for watch in watches:
        try:watch.close()
        except Exception:failed=True
    if failed:b.fail('final Auth watcher cleanup failed','unverified_receipt')


class FinalAuthHandle:
    __slots__=('_producer','evidence')
    def __init__(self,producer,evidence):
        self._producer=producer;self.evidence=evidence

    def resume(self,backend: b.Backend,*,clock=None):
        clock=q._resolve_clock(clock);h=self._producer
        if not h._lock.acquire(blocking=False):b.fail('quiesced handle busy','handle_reused')
        try:
            if h._state!='auth_quiesced':b.fail('final Auth handle cannot be reused','handle_reused')
            h._state='final_auth_resuming'
            return _rollback(backend,h,clock,cause='final_auth_resume',allow_original=False)
        finally:h._lock.release()


def stop_final_auth(backend: b.Backend,handle: q.QuiescedHandle,*,timeout: float,clock=None) -> FinalAuthHandle:
    clock=q._resolve_clock(clock);deadline=q._monotonic(clock)+q._validate_timeout(timeout)
    if not isinstance(backend,b.Backend) or not isinstance(handle,q.QuiescedHandle):
        b.fail('reviewed backend and quiesced handle required','invalid_evidence')
    if not handle._lock.acquire(blocking=False):b.fail('quiesced handle busy','handle_reused')
    watches=[]
    try:
        if handle._state!='quiesced':b.fail('quiesced handle already consumed','handle_reused')
        try:
            proof=pre.prepare(backend,handle,timeout=backend._remaining(deadline),clock=clock)
            handle._state='finalizing_auth'
            logs=backend.transport.watch_final_auth_receipt(proof.identity,timeout=backend._remaining(deadline));watches.append(logs)
            exited=backend.transport.watch_final_auth_exit(proof.identity,timeout=backend._remaining(deadline));watches.append(exited)
            snap=_inventory(backend,handle,deadline,auth_stopped=False)
            ids,version=backend._identities(snap,proof.target)
            if ids!=(proof.identity,) or version!=proof.version:
                b.fail('Auth changed since exact final preflight','unexpected_replacement')
            request=backend.now()
            q._require_fresh(proof.observed_at,request,'final Auth metrics',code='stale_consumer_health')
            anchor=handle.evidence.provider_preflight
            if anchor is not None:
                elapsed=(request-anchor.observed_at).total_seconds()
                if elapsed<0 or elapsed>q.MAX_TRANSITION_TIMEOUT_SECONDS:
                    b.fail('provider preflight expired before final Auth stop','fcm_unavailable')
            ops=stop.build_final_auth_scale_patch(proof.target,version,action='stop')
            backend.transport.scale_final_auth_patch(q.NAMESPACE,ops,timeout=backend._remaining(deadline))
            raw=exited.finish(timeout=backend._remaining(deadline));lines=logs.finish(timeout=backend._remaining(deadline))
            if not isinstance(lines,(tuple,list)) or len(lines)!=1:b.fail('exactly one bound Auth receipt required','unverified_receipt')
            runtime=receipt.verify_bound_final_auth_shutdown(proof.target,app.AppStopInput(proof.identity,lines[0],raw),
              proof.metrics,baseline_observed_at=proof.observed_at,stop_requested_at=request,now=backend.now())
            _close_watches(watches);watches.clear()
            _inventory(backend,handle,deadline,auth_stopped=True,converge=True)
            observations=[]
            for _ in range(q.DRAIN_ZERO_CHECKS):
                obs=q._read_nats_observation(backend,proof.topology,deadline,clock)
                if q._broker_identity(obs,proof.topology,clock)!=proof.broker_identity:
                    b.fail('broker identity changed after Auth shutdown','invalid_nats_observation')
                observations.append(obs)
            q._validate_drain_observations(observations,proof.topology,clock)
            _inventory(backend,handle,deadline,auth_stopped=True)
            handle._state='auth_quiesced'
            return FinalAuthHandle(handle,FinalAuthEvidence(proof,runtime,backend.now()))
        except Exception as exc:
            code=exc.code if isinstance(exc,q.QuiesceError) else 'transport_failed'
            try:_close_watches(watches)
            except q.QuiesceError:code='unverified_receipt'
            # A patch can have taken effect even when the response was lost;
            # verify actual state and recover only the exact original UID.
            result=_rollback(backend,handle,clock,cause=code,allow_original=True)
            raise q.QuiesceError('final Auth shutdown refused; workloads recovered',code=code,resumed=result.resumed) from None
    finally:handle._lock.release()
