"""Read-only checkpoint for the separate idle final handle.

Does not write a backup, grant provider readiness or allow activation. The
operator must keep the actual root lock, durable operation journal, exact
fence and verified idle final handle throughout, and independently authenticate
backup artifacts and verify a fresh restore. No native snapshot is claimed.
"""
from dataclasses import dataclass
from scripts.vps import (nats_quiesce as q,nats_quiesce_idle_final_auth as final,
    nats_quiesce_idle_evidence as idle,nats_backup_checkpoint as cp,
    nats_quiesce_broker as broker,nats_backup_watermark as wm)


@dataclass(frozen=True)
class Capture:
    owner: final.Handle
    inventory: broker.BrokerInventory
    phase: wm.RoundEvidence
    backup_authorized: bool=False
    provider_ready_verified: bool=False


def capture(handle,*,timeout):
    idle.require(type(handle) is final.Handle,'live idle final Auth handle required')
    h=handle._producer;backend=h._backend;deadline=backend._deadline(timeout)
    if not h._lock.acquire(blocking=False):final.p.b.fail('idle final handle busy','handle_reused')
    try:
        proof=handle.evidence;topology=q.expected_topology('ha')
        idle.require(h._state=='auth_quiesced' and proof.runtime_exit.exit_code==0 and
            proof.inventory.topology==topology and len(proof.inventory.brokers)==3 and
            proof.backup_authorized is proof.provider_ready_verified is False,'exact five stopped idle workloads required')
        final._inventory(h,deadline,auth_stopped=True)
        seen=cp._brokers(backend,topology,deadline)
        idle.require(seen==proof.inventory,'idle checkpoint physical broker inventory changed')
        rounds=[]
        for _ in range(q.DRAIN_ZERO_CHECKS):
            obs=q._read_nats_observation(backend,topology,deadline,backend)
            idle.require(cp._brokers(backend,topology,deadline)==seen,'idle checkpoint broker inventory changed during read')
            final._inventory(h,deadline,auth_stopped=True);rounds.append(dict(obs.payloads))
        try:phase=wm.phase(rounds,observed_at=backend.now(),topology='ha')
        except wm.WatermarkError as exc:raise q.QuiesceError('idle checkpoint watermark rejected',code='invalid_idle_backup_evidence') from exc
        idle.require(phase.identity==proof.after.identity and phase.watermark==proof.after.watermark and
            phase.first_at>proof.after.last_at,'idle broker changed since final Auth shutdown')
        return Capture(handle,seen,phase)
    finally:h._lock.release()


def verify_bracket(before,after,*,start,finish):
    idle.require(type(before) is Capture and type(after) is Capture and before.owner is after.owner and
        before.backup_authorized is after.backup_authorized is before.provider_ready_verified is after.provider_ready_verified is False,
        'exact same idle handle and read-only capture required')
    h=before.owner._producer
    if not h._lock.acquire(blocking=False):final.p.b.fail('idle final handle busy','handle_reused')
    try:
        proof=before.owner.evidence
        idle.require(h._state=='auth_quiesced' and before.inventory==after.inventory==proof.inventory and
            before.phase.identity==after.phase.identity==proof.after.identity and
            before.phase.watermark==after.phase.watermark==proof.after.watermark and before.phase.first_at>proof.after.last_at,
            'idle final handle or broker inventory/watermark changed')
        try:return wm.bracket(before.phase,after.phase,start=start,finish=finish)
        except wm.WatermarkError as exc:raise q.QuiesceError('idle backup interval or dedup horizon rejected',code='invalid_idle_backup_evidence') from exc
    finally:h._lock.release()
