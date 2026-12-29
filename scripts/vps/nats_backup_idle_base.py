"""Private format-2 base plus idle HA checkpoint candidate, never publication.

Only an actual committed real profile, exact stopped handle and independently
retained edge fence can reach capture. The regular format-2 base deliberately
excludes HA markers; a separately authenticated sidecar binds the HA state.
The root pending guard remains and no restore/backup verification is claimed.
"""
from dataclasses import asdict,dataclass
import os,subprocess,sys,time
from pathlib import Path
from scripts.vps import (nats_backup_idle_edge as edge,nats_backup_idle_data_guard as data,
    nats_backup_idle_media as media,nats_backup_idle_journal as ledger,nats_backup_idle_checkpoint as cp,
    nats_ha_base_capture as base,nats_backup_watermark as wm,cnpg_backup_receipt as receipt)

require=ledger.require
j,private=ledger.j,ledger.private
SIDE='idle-ha-checkpoint.json.age'

@dataclass(frozen=True)
class Candidate:
    backup_id:str
    manifest_sha256:str
    checkpoint_sha256:str
    checkpoint_ciphertext_sha256:str
    phase_sha256:str
    backup_verified:bool=False


def _paths(root):
    # The only active-HA variant of the base config member selection. Do not
    # archive the live HA, combined or pending marker as a legacy restore input.
    files=base._config_base_files(root)
    for directory in base._manifest_directories(root,files):base._directory_owned(directory,private=False)
    for name in files:base._regular_owned(root/name,private=name.startswith('.env'))
    base._secret_inventory(root);return (*files,'secrets')


def _seal(stage,recipient,raw,timeout):
    fd=os.open(stage/SIDE,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        with os.fdopen(fd,'wb',closefd=False) as out:
            proc=subprocess.run(['age','--recipient',recipient],input=raw,stdout=out,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
            require(proc.returncode==0,'idle checkpoint encryption failed');out.flush();os.fsync(fd)
            require(0<os.fstat(fd).st_size<=private.MAX_BYTES+4096,'invalid idle checkpoint ciphertext size')
    finally:os.close(fd)
    return media._digest_regular(stage/SIDE)[0]


def capture(*,cluster,intent,handle,baseline,outside_observer,fence_sha256,source,ha,retain,expected_previous_sha256,timeout=base.MAX_SECONDS):
    require(Path(cluster.ROOT)==ledger.ROOT and type(intent) is ledger.Intent and callable(retain) and
            type(timeout) in (int,float) and 600<timeout<=base.MAX_SECONDS,'exact idle base capture scope and bounded interval required')
    value=ledger._guard(intent,pending=True);require(ledger.read_chain(intent)[:2]==(2,expected_previous_sha256),'exact stopped phase required')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    require(not any(os.path.lexists(stage/n) for n in (SIDE,'backup-candidate.json','media-objects.tar.gz.age','media-pause-intent.json','media-resumed.json')) and
        not any(receipt.STAMP.fullmatch(p.name) for p in stage.iterdir()),'idle base capture already attempted; reconcile without retry')
    root=ledger.ROOT;marker=private._read(root,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES)
    profile=ledger.cnpg.parse_active_profile(marker);env,tag,recipient=base._env(root);paths=_paths(root);config=base._config_snapshot(root,paths)
    end=time.monotonic()+timeout
    def remaining(maximum):
        left=end-time.monotonic();require(left>0,'idle base capture deadline expired');return min(left,maximum)
    def config_check():
        require(base._env(root)[0]==env and _paths(root)==paths and base._config_snapshot(root,paths)==config and
            private._read(root,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES)==marker,'idle configuration changed during capture')
    fixed=None
    def guard(phase):
        nonlocal fixed
        remaining(timeout);ledger._directory(stage,private_dir=True);config_check()
        f=edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
        seen=data.capture(intent=intent,handle=handle,cluster=cluster,source=source,ha=ha,expected_previous_sha256=phase,timeout=remaining(180))
        require(type(f) is edge.Observation and f.backup_authorized is False and f.proof_sha256==fence_sha256 and type(seen) is data.Observation and
            seen.backup_authorized is False and seen.phase_sha256==phase,'typed exact stopped data and edge required')
        if fixed is None:fixed=seen
        else:
            require((seen.database_sha256,seen.media_identity,seen.runtime_identity_sha256,seen.tls_identity_sha256,seen.checkpoint.inventory,seen.checkpoint.phase.identity,seen.checkpoint.phase.watermark)==
                (fixed.database_sha256,fixed.media_identity,fixed.runtime_identity_sha256,fixed.tls_identity_sha256,fixed.checkpoint.inventory,fixed.checkpoint.phase.identity,fixed.checkpoint.phase.watermark),'idle stopped storage, TLS or watermark changed')
        require(ledger._guard(intent,pending=True)==value,'committed marker changed during base guard');config_check()
        return seen.checkpoint
    # The original MinIO identity was pinned before stopping any application.
    # The phase2 proof binds that exact stop attempt; a new Pod/PVC is not a
    # valid backup source merely because it now has the expected name.
    from scripts.vps import nats_quiesce_k3s as k
    attempt_raw=private._read(stage,'applications-stop-attempt.json');attempt=k.strict_json(attempt_raw)
    stopped_raw=private._read(stage,'applications-stopped.json');stopped=k.strict_json(stopped_raw)
    stopped_phase=k.strict_json(private._read(ledger._path(intent),ledger._phase_name(1)))
    require(private._canonical(attempt)==attempt_raw and private._canonical(stopped)==stopped_raw and attempt.get('kind')=='real-idle-applications-stop-attempt' and
        attempt.get('intent_sha256')==stopped.get('intent_sha256')==j.digest(intent.encode()) and stopped.get('attempt_sha256')==j.digest(attempt_raw) and
        stopped_phase.get('proof_sha256')==j.digest(stopped_raw),'idle original stop attempt or stopped proof differs')
    before=guard(expected_previous_sha256);require(attempt.get('media_identity')==k.strict_json(private._canonical(asdict(fixed.media_identity))),'idle original MinIO before stop differs from backup source');horizon=before.phase.last_at.timestamp()+wm.DUPLICATE_WINDOW_SECONDS
    while private._now().timestamp()<horizon:
        require(remaining(timeout)>100,'idle dedup horizon unavailable');time.sleep(1)
    guard(expected_previous_sha256);started=private._now();directory=stage/started.strftime('%Y%m%dT%H%M%SZ');directory.mkdir(mode=0o700);ledger._directory(directory,private_dir=True)
    tr=handle._producer._backend.transport
    images=base._images(tr,profile,tag,remaining(60))
    for domain in base.DOMAINS:
        guard(expected_previous_sha256)
        media.media.encrypt_command([sys.executable,str(root/'scripts/vps/cnpg_backup_executor.py'),domain,'--root',str(root)],
            recipient,directory/f'{domain}.dump.age',remaining(300))
    guard(expected_previous_sha256)
    captured=media.capture(intent=intent,handle=handle,recipient=recipient,expected_previous_sha256=expected_previous_sha256,timeout=remaining(media.media.MAX_SECONDS))
    require(type(captured) is media.Result and captured.backup_verified is False and captured.identity==fixed.media_identity,'idle exact media receipt differs')
    phase=captured.phase_sha256;guard(phase)
    mpath=stage/'media-objects.tar.gz.age';dest=directory/mpath.name;require(not os.path.lexists(dest) and media._digest_regular(mpath)[0]==captured.ciphertext_sha256,'idle media artifact differs')
    # Same private filesystem, no plaintext and no copy of potentially large ciphertext.
    os.rename(mpath,dest);require(media._digest_regular(dest)[0]==captured.ciphertext_sha256,'idle media artifact changed after move')
    config_check();media.media.encrypt_command(['tar','-C',str(root),'-czf','-',*paths],recipient,directory/'config.tar.gz.age',remaining(120))
    guard(phase);require(base._images(tr,profile,tag,remaining(60))==images,'idle image inventory changed')
    base._write(directory/'images.txt',(''.join(i+'\n' for i in images)).encode())
    sums=tuple((name,media._digest_regular(directory/name)[0]) for name in sorted(receipt.MANIFEST_FILES))
    base._write(directory/'SHA256SUMS',(''.join(f'{digest}  {name}\n' for name,digest in sums)).encode())
    finished=private._now();after=guard(phase);watermark=cp.verify_bracket(before,after,start=started,finish=finished)
    require(watermark.ack_stream==watermark.delivered_stream==watermark.last and watermark.ack_consumer==watermark.delivered_consumer,
        'idle checkpoint not exactly acknowledged')
    base._write(directory/'COMPLETE',b'2\n') # private base only
    manifest,archive_bytes=receipt.ciphertext_manifest(directory)
    raw=private._canonical({'version':1,'kind':'real-idle-ha-base-candidate','scope':'approved-real-provider','intent_sha256':j.digest(intent.encode()),
        'cluster_uid':intent.cluster_uid,'source_commit':intent.deployed_commit,'combined_sha256':intent.combined_sha256,'cnpg_sha256':intent.cnpg_sha256,'ha_sha256':intent.ha_sha256,
        'fence_sha256':fence_sha256,'media_phase_sha256':phase,'base_backup_id':directory.name,'base_manifest_sha256':manifest,'base_archive_bytes':archive_bytes,
        'watermark':asdict(watermark),'before_phase':asdict(before.phase),'after_phase':asdict(after.phase),'broker_inventory':asdict(before.inventory),'media_identity':asdict(captured.identity),
        'backup_started':started,'backup_finished':finished,'activation':False,'backup_verified':False})
    cipher=_seal(stage,recipient,raw,remaining(60))
    for folder in (directory,stage):
        fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    proof=private._canonical({'version':1,'kind':'real-idle-backup-candidate','intent_sha256':j.digest(intent.encode()),'base_backup_id':directory.name,
        'base_manifest_sha256':manifest,'checkpoint_sha256':j.digest(raw),'checkpoint_ciphertext_sha256':cipher,'activation':False,'backup_verified':False})
    private._write(stage,'backup-candidate.json',proof);require(retain(proof)==j.digest(proof),'independent idle backup candidate retention differs')
    guard(phase);require(private._read(stage,'backup-candidate.json')==proof and receipt.ciphertext_manifest(directory)==(manifest,archive_bytes) and media._digest_regular(stage/SIDE)[0]==cipher,'idle backup candidate bytes changed')
    newphase=ledger.advance(intent,phase='backup_candidate',expected_previous_sha256=phase,proof_sha256=j.digest(proof),observed_at=private._now())
    return Candidate(directory.name,manifest,j.digest(raw),cipher,newphase)
