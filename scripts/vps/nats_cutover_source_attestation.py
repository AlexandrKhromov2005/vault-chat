"""Bind real stopped standalone source, authenticated CNPG format-2 backup and queue.

This component does not run the backup, acquire/release a lock, create a
journal, or mutate Kubernetes. The coordinator must hold the host lock,
perform the actual stop and backup under an ingress/publisher fence, obtain
trusted off-host authentication, and revalidate the stopped source before
persisting this attestation and beginning source mutations. Format 2 is only
eligible when SIEM is actually absent; it is not a SIEM backup.
"""
from __future__ import annotations

from dataclasses import asdict,dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from scripts.vps import (
    cnpg_active_profile as active,cnpg_backup_receipt as backup,
    cnpg_nats_stage_render as render,nats_backup_checkpoint as capture,
    nats_cutover_journal as j,nats_cutover_locked_source as locked,
    nats_cutover_operations as op,nats_cutover_storage as storage,
    nats_quiesce as q,nats_quiesce_auth_final as final,nats_quiesce_k3s as k,
)

MAX_BYTES=128*1024


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_source_attestation')


def _primitive(value):
    if isinstance(value,datetime):
        require(value.tzinfo is not None,'source evidence time has no timezone');return value.isoformat()
    if isinstance(value,Enum):return _primitive(value.value)
    if type(value) is dict:
        require(all(type(key) is str for key in value),'invalid source evidence field');return {key:_primitive(item) for key,item in value.items()}
    if type(value) in (tuple,list):return [_primitive(x) for x in value]
    require(value is None or type(value) in (str,int,float,bool),'invalid source evidence value');return value


def _namespace_absent(raw):
    # The caller obtains this exact read from the pinned live cluster. A
    # missing local file or a boolean assertion cannot prove SIEM absence.
    obj=k.strict_json(raw)
    require(type(obj) is dict and obj.get('apiVersion')=='v1' and obj.get('kind') in ('NamespaceList','List') and
            type(obj.get('metadata')) is dict and not obj['metadata'].get('continue') and
            ('remainingItemCount' not in obj['metadata'] or
             (type(obj['metadata']['remainingItemCount']) is int and obj['metadata']['remainingItemCount']==0)) and obj.get('items')==[],
            'format-2 source attestation requires actual SIEM namespace absence')


@dataclass(frozen=True)
class SourceAttestation:
    prepared:j.Journal
    checkpoint:locked.QuiescedCheckpoint
    private_evidence:bytes
    sha256:str


def build(*,cluster_uid,deployed_commit,marker,profile,source,target,data,jobs,reviewed_source_sha256,reviewed_target_sha256,
          before:capture.Capture,after:capture.Capture,started:datetime,finished:datetime,now:datetime,
          storage_evidence:storage.StorageEvidence,states,backup_directory:Path,receipt_text:str,operation_id:str,siem_namespace_absence):
    """Verify already-authenticated source input and produce canonical evidence."""
    _namespace_absent(siem_namespace_absence)
    require(all(isinstance(t,datetime) and t.tzinfo is not None for t in (started,finished,now)) and started<=finished<=now,
            'bounded actual backup timestamps required')
    require(type(marker) is bytes,'exact active CNPG marker required');parsed=active.parse_active_profile(marker)
    require(isinstance(profile,active.CnpgActiveProfile) and profile.stage_only and not profile.active_marker and profile.as_dict()==parsed.as_dict(),'reviewed stage-only source profile differs')
    require(isinstance(reviewed_source_sha256,str) and j.SHA.fullmatch(reviewed_source_sha256) and
            isinstance(reviewed_target_sha256,str) and j.SHA.fullmatch(reviewed_target_sha256) and
            render.digest(source)==reviewed_source_sha256 and render.digest(target)==reviewed_target_sha256,
            'exact independently reviewed source/target renders required')
    render.compose(profile,data,source,target,jobs,source_reviewed=reviewed_source_sha256,target_reviewed=reviewed_target_sha256)
    require(type(before) is capture.Capture and type(after) is capture.Capture and before.owner is after.owner and
            type(before.owner) is final.FinalAuthHandle,'actual final Auth capture handle required')
    owner=before.owner;producer=owner._producer;stop=owner.evidence
    require(producer.evidence.topology==q.expected_topology('standalone') and stop.runtime_exit.exit_code==0 and
            stop.preflight.topology==producer.evidence.topology,'actual standalone graceful stop required')
    auth=producer.evidence.preserved_auth
    require(stop.preflight.target==auth and stop.runtime_exit.identity==stop.preflight.identity and
            stop.preflight.identity.deployment_uid==auth.uid and stop.preflight.broker_identity==producer.evidence.broker_identity==(after.phase.identity,(),()),
            'final Auth shutdown is not bound to original source identity')
    shut=producer.evidence.shutdown_receipts
    require(tuple(x.deployment_name for x in shut)==q.STOP_ORDER and len(shut)==len(producer.evidence.stopped) and
            all(x.deployment_uid==t.uid and x.stopped_pods==t.original_pods and x.verified is True and x.graceful is True and
                x.forced is False and x.timed_out is False for x,t in zip(shut,producer.evidence.stopped,strict=True)),
            'original producers do not have exact graceful stop receipts')
    wm=capture.verify_bracket(before,after,start=started,finish=finished)
    require(type(storage_evidence) is storage.StorageEvidence and storage_evidence.topology==before.inventory==after.inventory and
            storage_evidence.active==(storage_evidence.original,) and storage_evidence.original.pvc==storage.OLD and
            len(before.inventory.brokers)==1,'source broker/claim/PV identity differs from actual backup captures')
    br=before.inventory.brokers[0];old=storage_evidence.original
    require((br.pvc,br.pvc_uid,br.volume)==(old.pvc,old.uid,old.volume),'source claim differs from retained PV proof')
    root=Path(backup_directory);candidate=backup._parse_receipt(root,receipt_text)
    require(candidate['cnpg_active'] is True,'actual CNPG-active backup required')
    begun=backup.timestamp(root.name);require(started.timestamp()-2<=begun<=finished.timestamp()+2 and
            type(candidate['verified_at']) is int and finished.timestamp()-2<=candidate['verified_at']<=now.timestamp()+2,
            'backup ID or off-host verification outside actual bracket')
    proof=backup.verify_receipt(root,receipt_text,operation_id,now=now.timestamp(),require_legacy=False)
    require(proof.archive_sha256==candidate['manifest_sha256'] and proof.archive_bytes==candidate['archive_bytes'],'verified ciphertext receipt changed')
    receipt_sha=j.digest(receipt_text.encode())
    targets={x.name:x for x in (*producer.evidence.stopped,producer.evidence.preserved_auth)}
    require(set(targets)==set(j.DEPLOYMENTS),'complete original app identities required')
    apps=tuple(j.DeploymentIdentity(name,targets[name].uid,targets[name].replicas,tuple(sorted((p.name,p.uid) for p in targets[name].original_pods))) for name in j.DEPLOYMENTS)
    identity=j.CutoverIdentity(cluster_uid,deployed_commit,j.digest(marker),old.uid,old.volume,old.volume_uid,
        reviewed_source_sha256,reviewed_target_sha256,receipt_sha,br.statefulset_uid,before.inventory.services,apps)
    prepared=j.Journal(identity);op.require_applications_stopped(prepared,states)
    shutdown=_primitive({'producers':asdict(producer.evidence),'final_auth':asdict(stop),'before':asdict(before.phase),
                         'after':asdict(after.phase),'storage':asdict(storage_evidence),'stopped_apps':[asdict(x) for x in states],
                         'backup_start':started,'backup_finish':finished})
    shutdown_sha=j.digest(locked.canonical(shutdown));cp=locked.QuiescedCheckpoint(receipt_sha,shutdown_sha,after.phase.identity,wm);cp.digest()
    body=locked.canonical({'version':1,'prepared_sha256':j.digest(prepared.encode()),'checkpoint_sha256':cp.digest(),
        'receipt_sha256':receipt_sha,'verified_backup':asdict(proof),'authenticated_offhost_receipt':receipt_text,
        'shutdown':shutdown,'siem_namespace_absent':True})+b'\n'
    require(len(body)<=MAX_BYTES,'source attestation exceeds bound')
    return SourceAttestation(prepared,cp,body,j.digest(body))


def _attested_body(attestation):
    require(type(attestation) is SourceAttestation and attestation.prepared.phase=='prepared' and attestation.prepared.sequence==0 and
            type(attestation.private_evidence) is bytes and 0<len(attestation.private_evidence)<=MAX_BYTES and
            j.digest(attestation.private_evidence)==attestation.sha256 and attestation.private_evidence.endswith(b'\n'),
            'invalid bounded source attestation')
    obj=k.strict_json(attestation.private_evidence)
    require(type(obj) is dict and set(obj)=={'version','prepared_sha256','checkpoint_sha256','receipt_sha256','verified_backup','authenticated_offhost_receipt','shutdown','siem_namespace_absent'} and
            type(obj['version']) is int and obj['version']==1 and locked.canonical(obj)+b'\n'==attestation.private_evidence and
            obj['prepared_sha256']==j.digest(attestation.prepared.encode()) and obj['checkpoint_sha256']==attestation.checkpoint.digest() and
            isinstance(obj['authenticated_offhost_receipt'],str) and obj['receipt_sha256']==j.digest(obj['authenticated_offhost_receipt'].encode())==attestation.checkpoint.backup_sha256==attestation.prepared.identity.verified_backup_receipt_sha256 and
            j.digest(locked.canonical(obj['shutdown']))==attestation.checkpoint.shutdown_sha256 and obj['siem_namespace_absent'] is True,
            'source attestation fields differ from exact trust chain')
    return obj


def _initial_guard(root,lock_fd,prepared):
    import os,stat
    from scripts.vps import cnpg_activation_entry as entry
    require(os.geteuid()==0,'root source operation lock required')
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(d);require(info.st_uid==0 and not stat.S_IMODE(info.st_mode)&0o022,'unsafe source operation root');j._require_lock(d,lock_fd,0)
        j.require_no_pending(root)
        marker=entry.secure_read(root/'.env.cnpg',active.MAX_MARKER_BYTES,private=True);active.parse_active_profile(marker)
        require(j.digest(marker)==prepared.identity.cnpg_marker_sha256 and entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()==prepared.identity.deployed_commit,
                'deployed source marker/commit changed')
        require(not os.path.lexists(root/'.env.nats_ha'),'source NATS profile already changed')
    finally:os.close(d)


def _fresh_source(transport,prepared,checkpoint,end):
    import time
    from datetime import timezone
    from scripts.vps import nats_backup_watermark as wm
    transport._cluster(end)
    ns=k.bounded_output([transport.binary,'kubectl','get','namespace','--field-selector','metadata.name=vault-siem','-o','json'],timeout=min(15,k.remaining(end)))
    _namespace_absent(ns)
    states,raw=locked._inventory(transport,prepared,end);evidence=storage.verify('prepare',**raw)
    require(evidence.original==op._original(prepared) and evidence.topology.services==prepared.identity.standalone_services and
            evidence.topology.brokers[0].statefulset_uid==prepared.identity.standalone_controller_uid,'current standalone storage/controller identity changed')
    rounds=[]
    for index in range(3):
        if index:require(k.remaining(end)>=1.1,'fresh source interval unavailable');time.sleep(1.1)
        rounds.append(transport.read_broker(evidence.topology.brokers[0],timeout=min(20,k.remaining(end))))
    observed=wm.phase(rounds,observed_at=datetime.now(timezone.utc),topology='standalone')
    require(observed.identity==checkpoint.broker_identity and observed.watermark==checkpoint.watermark,'actual original drained queue changed since authenticated backup')
    _,after=locked._inventory(transport,prepared,end);require(storage.verify('prepare',**after)==evidence,'source runtime or retained store changed during observation')
    return evidence


def persist(*,root:Path,lock_fd:int,attestation:SourceAttestation,backup_directory:Path,operation_id:str,timeout:float=300):
    """Persist actual authenticated source proof before any broker mutation.

    This is a separate root-local operation. Any failure after writing the
    attestation remains fail-closed and requires explicit recovery; no scale,
    delete, normal resume, or other Kubernetes mutation is performed.
    """
    import os
    from datetime import timezone
    from scripts.vps import nats_cutover_checkpoint as durable
    body=_attested_body(attestation);prepared=attestation.prepared;cp=attestation.checkpoint;root=Path(root);end=k.deadline(timeout)
    _initial_guard(root,lock_fd,prepared)
    require(backup._parse_receipt(Path(backup_directory),body['authenticated_offhost_receipt'])['cnpg_active'] is True,'expected actual CNPG-active backup')
    actual=backup.verify_receipt(backup_directory,body['authenticated_offhost_receipt'],operation_id,
                                now=datetime.now(timezone.utc).timestamp(),require_legacy=False)
    require(_primitive(asdict(actual))==body['verified_backup'],'actual verified backup receipt changed before persistence')
    transport=locked.SourceTransport(prepared.identity.cluster_uid);_fresh_source(transport,prepared,cp,end)
    _initial_guard(root,lock_fd,prepared)
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        out=os.open(j.SOURCE_ATTESTATION_NAME,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
        with os.fdopen(out,'wb') as stream:stream.write(attestation.private_evidence);stream.flush();os.fsync(stream.fileno())
        os.fsync(d)
    finally:os.close(d)
    j.write_at(root,None,prepared,lock_fd=lock_fd);quiesced=prepared.advance('applications_quiesced',cp.digest());j.write_at(root,prepared,quiesced,lock_fd=lock_fd)
    durable.write_once(root,lock_fd,quiesced,cp)
    require(durable.read(root,lock_fd,quiesced)==cp,'persisted actual source checkpoint differs')
    return quiesced
