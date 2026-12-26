"""Read-only bounded captures flanking a future clean-drain backup.

This does not run backup or resume, write a marker, or authorize activation.
The caller must hold the exclusive host transition lock, prevent any producer
or credential/path changes throughout, take a complete consistent backup of
all four databases and objects, and recover the original application if any
step fails. A clean queue checkpoint is not a native JetStream snapshot.
"""
from dataclasses import dataclass
from scripts.vps import (nats_quiesce as q,nats_quiesce_backend as b,
    nats_quiesce_auth_final as final,nats_quiesce_broker as broker,
    nats_backup_watermark as watermark)


@dataclass(frozen=True)
class Capture:
    owner: final.FinalAuthHandle
    inventory: broker.BrokerInventory
    phase: watermark.RoundEvidence


def _brokers(backend,topology,deadline):
    kinds={'services':'services','statefulsets':'statefulsets','pods':'pods',
           'claims':'persistentvolumeclaims','slices':'endpointslices'}
    return broker.parse_inventory(topology, **{name:backend.transport.read_list(kind,q.NAMESPACE,
        timeout=backend._remaining(deadline,broker.MAX_TIMEOUT)) for name,kind in kinds.items()})


def capture(backend: b.Backend, handle: final.FinalAuthHandle, *, timeout: float, clock=None) -> Capture:
    if not isinstance(backend,b.Backend) or not isinstance(handle,final.FinalAuthHandle):
        b.fail('reviewed backend and final Auth handle required','invalid_evidence')
    clock=q._resolve_clock(clock);deadline=q._monotonic(clock)+q._validate_timeout(timeout)
    h=handle._producer
    if not h._lock.acquire(blocking=False):b.fail('quiesced handle busy','handle_reused')
    try:
        if h._state!='auth_quiesced':b.fail('all five applications must remain stopped','invalid_evidence')
        proof=handle.evidence.preflight
        if handle.evidence.runtime_exit.exit_code!=0 or proof.topology!=h.topology or proof.broker_identity!=h.evidence.broker_identity:
            b.fail('final Auth evidence not bound to clean producer stop','invalid_evidence')
        final._inventory(backend,h,deadline,auth_stopped=True)
        before=_brokers(backend,h.topology,deadline)
        rounds=[]
        for _ in range(q.DRAIN_ZERO_CHECKS):
            obs=q._read_nats_observation(backend,h.topology,deadline,clock)
            if q._broker_identity(obs,h.topology,clock)!=proof.broker_identity or _brokers(backend,h.topology,deadline)!=before:
                b.fail('broker identity changed in backup checkpoint','invalid_nats_observation')
            rounds.append(obs.payloads['nats-0'] if h.topology.kind is q.TopologyKind.STANDALONE else dict(obs.payloads))
        final._inventory(backend,h,deadline,auth_stopped=True)
        try:phase=watermark.phase(rounds,observed_at=backend.now(),topology=h.topology.kind.value)
        except watermark.WatermarkError:b.fail('backup watermark evidence rejected','invalid_nats_observation')
        return Capture(handle,before,phase)
    finally:h._lock.release()


def verify_bracket(before:Capture,after:Capture,*,start,finish):
    if not isinstance(before,Capture) or not isinstance(after,Capture) or before.owner is not after.owner:
        b.fail('backup captures must use the exact same final Auth handle','invalid_evidence')
    h=before.owner._producer
    if not h._lock.acquire(blocking=False):b.fail('quiesced handle busy','handle_reused')
    try:
        if h._state!='auth_quiesced' or before.inventory!=after.inventory:
            b.fail('backup checkpoint no longer has the original stopped applications and broker inventory','invalid_evidence')
        try:return watermark.bracket(before.phase,after.phase,start=start,finish=finish)
        except watermark.WatermarkError:b.fail('backup checkpoint changed or missing dedup horizon','invalid_nats_observation')
    finally:h._lock.release()
