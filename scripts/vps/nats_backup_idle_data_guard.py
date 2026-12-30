"""Read-only committed storage and TLS guard while the exact idle handle is stopped.

This isolates the database, HA, MinIO and marker checks from the normal ready
application guard. It grants no backup or restoration authority and does not
replace the independent HTTPS fence and durable edge receipt checks.
"""
from dataclasses import dataclass
from pathlib import Path
from scripts.vps import (nats_backup_idle_journal as ledger,nats_backup_idle_checkpoint as cp,
    nats_quiesce_idle_final_auth as final,nats_cutover_locked_target as target,
    nats_cutover_locked_source as locked,nats_cutover_storage as storage,nats_ha_media_capture as media,
    cnpg_runtime as db,cnpg_nats_combined_runtime as combined,nats_quiesce as q,nats_quiesce_k3s as k)


@dataclass(frozen=True)
class Observation:
    checkpoint: cp.Capture
    database_sha256: str
    media_identity: media.Identity
    runtime_identity_sha256: str
    tls_identity_sha256: str
    phase_sha256: str
    backup_authorized: bool=False


def require(ok,message):ledger.require(ok,message)


def _live_storage(cluster,intent,record,marker,profile,source,ha,tr,end):
    """Shared data-only read inside an exact separately guarded operation."""
    tr._cluster(end);database=db._guard_database_runtime(profile,kubectl=cluster.kubectl)
    combined.require_only_reviewed_nats_and_no_siem(cluster.kubectl,ha)
    raw={n:tr.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(end))) for n,kind in locked.KINDS.items()}
    pvs=tr.volumes(timeout=min(30,k.remaining(end)))
    observed=(storage.verify('ha',original=record.retained_original,pvs=pvs,**raw) if record.origin=='migration'
              else storage.verify_fresh_ha(pvs=pvs,**raw))
    ledger.active.identity.verify_live(record,scope='approved-real-provider',cluster_uid=tr.cluster_uid,
        deployed_commit=intent.deployed_commit,marker_raw=marker,source=source,ha=ha,observation=observed)
    obj=media.observe(tr,end);require(media._status(tr,obj,end)=='RUNNING','exact idle MinIO task not running')
    material=target._tls_material(ledger.ROOT);tls=target._secret_receipt(tr,material,end);tr._cluster(end)
    return database,observed,obj,material,tls


def capture(*,intent,handle,cluster,source,ha,expected_previous_sha256,timeout=180):
    require(type(intent) is ledger.Intent and type(handle) is final.Handle and Path(cluster.ROOT)==ledger.ROOT and
            type(timeout) in (int,float) and 0<timeout<=180,'exact root and idle handle required for data guard')
    h=handle._producer;tr=h._backend.transport
    require(isinstance(tr,target.TargetTransport) and tr.cluster_uid==intent.cluster_uid==h.evidence.anchor.cluster_uid,
            'idle data guard cluster differs')
    originals=tuple(ledger.j.DeploymentIdentity(t.name,t.uid,t.replicas,tuple(sorted((pod.name,pod.uid) for pod in t.original_pods)))
                    for t in h.evidence.original_targets)
    require(originals==intent.deployments,'idle data guard original controller identities differ')
    value=ledger._guard(intent,pending=True);count,phase,_,_=ledger.read_chain(intent)
    require(type(value) is ledger.active.CombinedProfile and value.runtime.scope=='approved-real-provider' and
            count in (2,4,5) and phase==expected_previous_sha256,'exact real idle stopped, media-resumed or candidate phase required')
    marker=ledger.private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES)
    profile=ledger.cnpg.parse_active_profile(marker);record=value.runtime;end=k.deadline(timeout)
    def remaining(maximum):return min(maximum,k.remaining(end))
    def durable():
        require(ledger._guard(intent,pending=True)==value and ledger.read_chain(intent)[:2]==(count,phase) and
                ledger.private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES)==marker,
                'durable idle data identity or phase changed')
        tr._cluster(end)
    def snapshot():
        durable();result=_live_storage(cluster,intent,record,marker,profile,source,ha,tr,end);durable();return result
    first=cp.capture(handle,timeout=remaining(120));a=snapshot();second=cp.capture(handle,timeout=remaining(120));b=snapshot()
    require(a==b and first.inventory==second.inventory and first.phase.identity==second.phase.identity and
            first.phase.watermark==second.phase.watermark and first.phase.last_at<second.phase.first_at,
            'committed data, TLS or idle HA watermark changed during observation')
    # Use one more exact stopped handle observation, not merely a name or a stale report.
    last=cp.capture(handle,timeout=remaining(120));durable()
    require(last.inventory==second.inventory and last.phase.identity==second.phase.identity and last.phase.watermark==second.phase.watermark,
            'idle data guard changed after last snapshot')
    database,_,obj,_,tls=b
    digest=lambda x:ledger.j.digest(ledger.private._canonical(x))
    # The active record authenticates the exact stored identities; the live
    # verifier above compares them with the current observed physical volumes.
    return Observation(last,digest(database),obj,ledger.j.digest(record.encode()),digest(tls),phase)
