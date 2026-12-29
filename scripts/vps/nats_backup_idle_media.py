"""Journal-bound exact MinIO artifact capture for a separate idle final handle.

This never uses the migration handle, opens the edge or marks a backup ready.
The private pause intent survives interruption before the exact task is paused;
recovery must inspect its original container/PVC, not blindly resume a name.
"""
from dataclasses import asdict,dataclass
import hashlib,os,stat
from pathlib import Path
from scripts.vps import (nats_backup_idle_journal as ledger,nats_backup_idle_checkpoint as cp,
    nats_quiesce_idle_final_auth as final,nats_ha_media_capture as media,
    nats_cutover_locked_target as target,combined_backup_manifest as manifest)


@dataclass(frozen=True)
class Result:
    identity: media.Identity
    ciphertext_sha256: str
    phase_sha256: str
    backup_verified: bool=False


def require(ok,message):ledger.require(ok,message)


def _stage(intent):return ledger.STATE/('nats-idle-backup-'+intent.operation_id+'-artifacts')


def _stable(info):
    return (info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def _digest_regular(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        info=os.fstat(fd);require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_gid==0 and
            stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and 0<info.st_size<=manifest.MAX_FILE_BYTES,'unsafe idle encrypted media artifact')
        end=media.k.deadline(120);hasher=hashlib.sha256();count=0
        with os.fdopen(fd,'rb',closefd=False) as stream:
            while block:=stream.read(1<<20):
                media.k.remaining(end);count+=len(block);require(count<=info.st_size,'idle encoded media grew during digest');hasher.update(block)
        require(count==info.st_size,'idle encoded media truncated');cipher=hasher.hexdigest()
        require(_stable(info)==_stable(os.fstat(fd))==_stable(path.lstat()),'idle encoded media artifact changed during digest')
        return cipher,info
    finally:os.close(fd)


def capture(*,intent,handle,recipient,expected_previous_sha256,timeout=media.MAX_SECONDS):
    require(type(intent) is ledger.Intent and type(handle) is final.Handle and type(recipient) is str and
        recipient.startswith('age1') and len(recipient)<=128 and not any(x.isspace() for x in recipient) and
        type(timeout) in (int,float) and 0<timeout<=media.MAX_SECONDS,'invalid idle media capture scope')
    h=handle._producer;backend=h._backend;transport=backend.transport
    require(isinstance(transport,target.TargetTransport) and h.evidence.anchor.cluster_uid==intent.cluster_uid==transport.cluster_uid and
        h._state=='auth_quiesced','idle media requires exact pinned stopped runtime')
    originals=tuple(ledger.j.DeploymentIdentity(t.name,t.uid,t.replicas,tuple(sorted((pod.name,pod.uid) for pod in t.original_pods)))
                    for t in h.evidence.original_targets)
    require(originals==intent.deployments,'idle media original deployment targets differ from durable intent')
    stage=_stage(intent);ledger._directory(stage,private_dir=True);destination=stage/'media-objects.tar.gz.age'
    require(not any(os.path.lexists(stage/n) for n in ('media-pause-intent.json','media-resumed.json',destination.name)),
        'prior idle media capture requires reconciliation')
    count,digest,_,_=ledger.read_chain(intent)
    require(count==2 and digest==expected_previous_sha256,'idle media requires exact independently retained stopped checkpoint phase')
    before=cp.capture(handle,timeout=120);end=media.k.deadline(timeout)
    if not h._lock.acquire(blocking=False):final.p.b.fail('idle final handle busy','handle_reused')
    try:
        require(h._state=='auth_quiesced','idle handle consumed before media pause')
        expected=media.observe(transport,end);require(media._status(transport,expected,end)=='RUNNING','MinIO task not running before idle capture')
        proof=ledger.private._canonical({'version':1,'kind':'idle-media-pause-intent','operation_id':intent.operation_id,
            'identity':asdict(expected),'before_inventory':asdict(before.inventory),'before_watermark':asdict(before.phase),
            'observed_at':ledger.private._now(),'activation':False})
        ledger.private._write(stage,'media-pause-intent.json',proof)
        pause_sha=ledger.j.digest(proof)
        phase=ledger.advance(intent,phase='media_pause_intent',expected_previous_sha256=digest,proof_sha256=pause_sha,observed_at=ledger.private._now())
        def guard():
            ledger._directory(stage,private_dir=True)
            n,current,_,_=ledger.read_chain(intent)
            require(n==3 and current==phase and ledger.private._read(stage,'media-pause-intent.json')==proof and
                h._state=='auth_quiesced','idle media durable pause intent or handle changed')
        guard()
        try:
            require(media.observe(transport,end)==expected and media._status(transport,expected,end)=='RUNNING','MinIO identity changed before idle pause')
            media._task(transport,expected,'pause',end)
            require(media._status(transport,expected,end)=='PAUSED' and media.observe(transport,end)==expected,'exact MinIO task was not paused')
            guard();media._encrypt(expected.path,recipient,destination,media.k.remaining(end))
            require(media._status(transport,expected,end)=='PAUSED' and media.observe(transport,end)==expected,'MinIO changed during idle artifact capture')
        finally:
            recovery=media.k.deadline(60);guard()
            require(media.observe(transport,recovery)==expected,'MinIO runtime replaced; explicit recovery required')
            status=media._status(transport,expected,recovery)
            if status=='PAUSED':media._task(transport,expected,'resume',recovery)
            require(media._status(transport,expected,recovery)=='RUNNING','exact idle MinIO task resume not verified')
    finally:h._lock.release()
    after=cp.capture(handle,timeout=120)
    if not h._lock.acquire(blocking=False):final.p.b.fail('idle final handle busy','handle_reused')
    try:
        guard()
        require(after.inventory==before.inventory and after.phase.identity==before.phase.identity and after.phase.watermark==before.phase.watermark,
            'drained HA changed across idle MinIO capture')
        cipher,info=_digest_regular(destination);recovery=media.k.deadline(30)
        require(_stable(destination.lstat())==_stable(info) and media.observe(transport,recovery)==expected and media._status(transport,expected,recovery)=='RUNNING',
            'media artifact or exact resumed runtime changed')
        result=ledger.private._canonical({'version':1,'kind':'idle-media-resumed','operation_id':intent.operation_id,'pause_sha256':pause_sha,
            'identity':asdict(expected),'ciphertext_sha256':cipher,'ciphertext_bytes':info.st_size,'after_watermark':asdict(after.phase),
            'observed_at':ledger.private._now(),'activation':False,'backup_verified':False})
        ledger.private._write(stage,'media-resumed.json',result)
        final_phase=ledger.advance(intent,phase='media_resumed',expected_previous_sha256=phase,proof_sha256=ledger.j.digest(result),observed_at=ledger.private._now())
        return Result(expected,cipher,final_phase)
    finally:h._lock.release()
