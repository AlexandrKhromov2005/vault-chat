"""Separate idle-only producer shutdown, not migration quiescence.

An operator must maintain the independently fenced entry point and durable
operation journal. This backend never invokes provider Send, changes broker
state or grants backup/activation permission. Workloads recover only by their
original exact Deployment identities, Auth must remain ready and unchanged.
"""
from dataclasses import dataclass
import threading
from scripts.vps import (nats_quiesce as q,nats_quiesce_backend as b,
    nats_quiesce_idle_collect as collect,nats_quiesce_idle_evidence as idle,
    nats_quiesce_idle_continuity as continuity,nats_quiesce_stop as stop)


@dataclass(frozen=True)
class Evidence:
    anchor: idle.IdlePreflight
    original_targets: tuple[q.DeploymentTarget,...]
    shutdown_receipts: tuple[q.ShutdownReceipt,...]
    final: continuity.Continuity
    backup_authorized: bool=False
    provider_ready_verified: bool=False


def _pin(backend,uid):
    idle.require(type(uid) is str and idle.j.UID.fullmatch(uid) and
        getattr(backend.transport,'cluster_uid',None)==uid,'idle cluster pin changed')


def _auth(backend,anchor,targets,deadline,*,restored_identity=None):
    _pin(backend,anchor.cluster_uid)
    snap=backend._inventory(deadline,converge=True)
    target=targets['auth']
    if restored_identity is not None:
        state,_=backend._deployment(snap,'auth')
        q._verify_resumed_state({'auth':state},target,require_new_pods=True)
        target=q._target_from_state(state)
    ids,_=backend._identities(snap,target)
    idle.require(ids==((anchor.auth_identity if restored_identity is None else restored_identity),),
        'idle Auth is not the exact verified original or resumed runtime')
    _pin(backend,anchor.cluster_uid)
    return snap


def _recover(backend,anchor,targets,attempted,*,cause,timeout=q.RECOVERY_TIMEOUT_SECONDS,restored_identity=None):
    """Resolve ambiguous stopped target before earlier producers are resumed."""
    deadline=backend._deadline(timeout);resumed=[]
    for target in reversed(attempted):
        try:
            snap=_auth(backend,anchor,targets,deadline,restored_identity=restored_identity)
            state,_=backend._deployment(snap,target.name)
            idle.require(state.uid==target.uid,'idle recovery target replaced')
            if state.replicas==target.replicas and state.ready is True:
                # Already ready, no scale; only original UID is acceptable.
                resumed.append(target.name);continue
            idle.require(state.replicas==0 and not state.pods,'idle recovery target partially stopped')
            result=q._call(backend.resume_deployment,deadline=deadline,clock=backend,
                error_code='resume_failed',label='idle resume',namespace=q.NAMESPACE,target=target)
            q._validate_resume_receipt(result,target,backend)
            snap=_auth(backend,anchor,targets,deadline,restored_identity=restored_identity)
            q._verify_resumed_state({x.name:x for x in snap.snapshot.deployments},target,require_new_pods=True)
            resumed.append(target.name)
        except Exception as exc:
            code=exc.code if isinstance(exc,q.QuiesceError) else 'transport_failed'
            unresolved=tuple(t for t in reversed(attempted) if t.name not in resumed)
            raise q.QuiesceError('idle producer recovery refused; intervention required',code=cause,
                resumed=tuple(resumed),intervention=q.InterventionState(cause,unresolved,tuple(resumed),(code,))) from None
    backend.auth_identity=None;backend.chat_identity=None;backend.chat_final=None
    return tuple(resumed)


class Handle:
    """Single-use producer-only handle; cannot satisfy migration handle guards."""
    __slots__=('_backend','_state','_lock','_evidence')
    def __init__(self,backend,evidence):
        self._backend=backend;self._evidence=evidence;self._state='quiesced';self._lock=threading.Lock()

    @property
    def evidence(self):
        return self._evidence

    def resume(self,*,timeout=q.RECOVERY_TIMEOUT_SECONDS):
        q._validate_timeout(timeout)
        if not self._lock.acquire(blocking=False):b.fail('idle handle busy','handle_reused')
        try:
            if self._state!='quiesced':b.fail('idle handle already consumed','handle_reused')
            self._state='resuming';targets={t.name:t for t in self.evidence.original_targets}
            try:
                resumed=_recover(self._backend,self.evidence.anchor,targets,[targets[n] for n in q.STOP_ORDER],cause='idle_resume',timeout=timeout)
            except Exception:self._state='intervention';raise
            self._state='resumed';return q.ResumeResult(q.expected_topology('ha'),resumed)
        finally:self._lock.release()


def quiesce(backend,*,cluster_uid,timeout,expected_targets=None,before_mutation=None):
    """Collect a fresh idle anchor, stop exact producers, revalidate each time."""
    idle.require(type(backend) is b.Backend and backend.auth_identity is None and
        backend.chat_identity is None and backend.chat_final is None,'fresh dedicated idle backend required')
    _pin(backend,cluster_uid);deadline=backend._deadline(timeout)
    before=backend._inventory(deadline);ids=collect._apps(before)
    states={x.name:q._validate_deployment_state(x,x.name) for x in before.snapshot.deployments}
    targets={n:q._target_from_state(states[n]) for n in q.FIXED_DEPLOYMENTS}
    for n,t in targets.items():stop._validate_target(t,auth_only=n=='auth')
    idle.require((expected_targets is None and before_mutation is None) or (type(expected_targets) is tuple and tuple(targets.values())==expected_targets and callable(before_mutation)),
        'idle original targets or durable mutation guard differs')
    anchor=collect.collect(backend.transport,cluster_uid=cluster_uid,timeout=backend._remaining(deadline),
        monotonic=backend.monotonic,now=backend.now,sleep=backend.sleep)
    after=backend._inventory(deadline);_pin(backend,cluster_uid)
    idle.require(after.snapshot==before.snapshot and ids==collect._apps(after) and
        ids==(anchor.auth_identity,anchor.chat_identity),'idle preflight original application inventory changed')
    backend.auth_identity,backend.chat_identity=ids
    attempted=[];receipts=[]
    try:
        for name in q.STOP_ORDER:
            _pin(backend,cluster_uid)
            # Include the target before asking; the patch may succeed despite
            # lost response. Recovery independently resolves its actual state.
            if before_mutation is not None:before_mutation()
            target=targets[name];attempted.append(target)
            receipt=q._call(backend.stop_deployment,deadline=deadline,clock=backend,
                error_code='stop_failed',label='idle producer stop',namespace=q.NAMESPACE,target=target,graceful=True)
            q._validate_shutdown_receipt(receipt,target,backend);receipts.append(receipt)
            final=continuity.check(backend,anchor,targets,tuple(x.name for x in attempted),timeout=backend._remaining(deadline))
        return Handle(backend,Evidence(anchor,tuple(targets.values()),tuple(receipts),final))
    except Exception as exc:
        code=exc.code if isinstance(exc,q.QuiesceError) else 'transport_failed'
        resumed=_recover(backend,anchor,targets,attempted,cause=code)
        raise q.QuiesceError('idle producer stop refused; original workloads recovered',code=code,resumed=resumed) from None
