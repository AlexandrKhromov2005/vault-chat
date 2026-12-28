"""Capture a NEW staged base from the contained, accepted fresh HA fixture.

This never uses the original source cluster UID, writes the live CNPG/HA
marker, promotes format-2 base to a complete combined backup, or restores
anything. A separately authenticated HA companion and new actual restore are
still required. The root lock and exact final Auth handle remain held.
"""
from dataclasses import asdict
from datetime import datetime,timezone
import json,os,subprocess,sys,time
from pathlib import Path
from scripts.vps import (
    cnpg_active_profile as active,cnpg_activation_entry as entry,cnpg_runtime as db,
    cnpg_nats_combined_runtime as runtime,cnpg_nats_runtime_identity as identity,
    cnpg_backup_receipt as receipt,nats_ha_base_capture as base,nats_ha_media_capture as media,
    nats_cutover_locked_source as locked,nats_cutover_locked_target as target,nats_cutover_storage as storage,
    nats_cutover_provider_intent as private,nats_cutover_journal as j,nats_backup_checkpoint as cp,
    nats_backup_watermark as wm,nats_quiesce as q,nats_quiesce_k3s as k,
)


def capture(*,root,cluster,record,journal,marker_raw,source,ha,stage_root,backend,handle,guard,attempt_sha256,timeout=base.MAX_SECONDS):
    """Fresh-scope backup only, after independently verified contained drain."""
    root=Path(root);stage_root=Path(stage_root);require=base.require
    require(type(record) is identity.RuntimeIdentity and record.scope=='synthetic-fixture' and record.origin=='fresh-recovery' and
            root==Path(cluster.ROOT) and stage_root!=base.NORMAL_ROOT and not stage_root.is_relative_to(base.NORMAL_ROOT) and
            not stage_root.is_relative_to(root) and stage_root!=root and identity.matches(j.SHA,attempt_sha256) and
            type(timeout) in (int,float) and 240<timeout<=base.MAX_SECONDS,
            'invalid contained fresh backup scope')
    marker=active.parse_active_profile(marker_raw);profile=active.parse_stage_only_profile(postgres_image=marker.postgres_image,
        operator_image=marker.operator_image,storage_profile=marker.storage_profile,nats_profile=marker.nats_profile)
    tr=target.TargetTransport(record.cluster_uid);end=time.monotonic()+timeout
    def check():
        guard();entry.require_lock(root);base._private_dir(stage_root)
        attempt=private._read(root,j.POST_CONTAINMENT_QUIESCE_NAME)
        value=json.loads(attempt,object_pairs_hook=identity._pairs)
        require(j.digest(attempt)==attempt_sha256 and private._canonical(value)==attempt and
            value.get('operation')=='staged-base-backup' and value.get('scope')==record.scope and
            value.get('runtime_identity_sha256')==j.digest(record.encode()) and value.get('activation') is False and
            value.get('data_rollback') is False and entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()==record.deployed_commit,
            'actual contained attempt or deployed revision changed')
        runtime._pending_runtime(root,record,journal,marker)
        db._guard_database_runtime(marker,kubectl=cluster.kubectl)
        runtime.require_only_reviewed_nats_and_no_siem(cluster.kubectl,ha)
        deadline=k.deadline(60)
        raw={n:tr.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(deadline))) for n,kind in locked.KINDS.items()}
        live=storage.verify_fresh_ha(pvs=tr.volumes(timeout=min(30,k.remaining(deadline))),**raw)
        identity.verify_live(record,scope=record.scope,cluster_uid=tr.cluster_uid,deployed_commit=record.deployed_commit,
                             marker_raw=marker_raw,source=source,ha=ha,observation=live)
        require(time.monotonic()<end,'contained backup deadline exceeded')
    check();env,tag,recipient=base._env(root)
    # Authenticate bytes of the earlier accepted marker without installing a
    # marker on the recovered live root. Archive only a nonsecret private copy.
    files=tuple(x for x in base._config_files(root) if x!='.env.cnpg')
    for directory in base._manifest_directories(root,files):base._directory_owned(directory,private=False)
    for name in files:base._regular_owned(root/name,private=name.startswith('.env'))
    base._secret_inventory(root);paths=(*files,'secrets');config_snapshot=base._config_snapshot(root,paths)
    def config_check():
        require(tuple(x for x in base._config_files(root) if x!='.env.cnpg')==files and
                base._env(root)[0]==env and base._config_snapshot(root,paths)==config_snapshot,
                'contained config or secrets changed')
        base._secret_inventory(root)
    before=cp.capture(backend,handle,timeout=120)
    require(before.inventory.topology==q.expected_topology('ha'),'actual final HA handle required')
    horizon=before.phase.last_at.timestamp()+wm.DUPLICATE_WINDOW_SECONDS
    while datetime.now(timezone.utc).timestamp()<horizon:
        require(end-time.monotonic()>100,'dedup horizon unavailable within backup deadline');time.sleep(1)
    check();stable=cp.capture(backend,handle,timeout=120)
    require(stable.inventory==before.inventory and stable.phase.identity==before.phase.identity and stable.phase.watermark==before.phase.watermark,
            'contained HA drain changed before backup')
    started=datetime.now(timezone.utc);directory=stage_root/started.strftime('%Y%m%dT%H%M%SZ');directory.mkdir(mode=0o700)
    base._private_dir(directory);capsule=stage_root/('marker-'+directory.name);capsule.mkdir(mode=0o700)
    base._write(capsule/'.env.cnpg',marker_raw);require(entry.secure_read(capsule/'.env.cnpg',active.MAX_MARKER_BYTES,private=True)==marker_raw,'staged marker bytes changed')
    images=base._images(tr,profile,tag,end-time.monotonic())
    for domain in base.DOMAINS:
        check();media.encrypt_command([sys.executable,str(root/'scripts/vps/cnpg_backup_executor.py'),domain,'--root',str(root),
            '--stage-only','--stage-only-postgres-image',profile.postgres_image,'--stage-only-operator-image',profile.operator_image],
            recipient,directory/f'{domain}.dump.age',min(300,end-time.monotonic()))
    check();media_identity=media._capture_exact(transport=tr,guard=check,backend=backend,handle=handle,recipient=recipient,
        destination=directory/'media-objects.tar.gz.age',timeout=min(media.MAX_SECONDS,end-time.monotonic()))
    check();config_check();media.encrypt_command(['tar','-C',str(root),'-czf','-',*paths,'-C',str(capsule),'.env.cnpg'],
        recipient,directory/'config.tar.gz.age',min(120,end-time.monotonic()))
    check();config_check();require(entry.secure_read(capsule/'.env.cnpg',active.MAX_MARKER_BYTES,private=True)==marker_raw and
        base._images(tr,profile,tag,end-time.monotonic())==images,'staged marker or exact image inventory changed')
    base._write(directory/'images.txt',(''.join(i+'\n' for i in images)).encode())
    base._write(directory/'SHA256SUMS',(''.join(f'{receipt.digest(directory/name)}  {name}\n' for name in sorted(receipt.MANIFEST_FILES))).encode())
    finished=datetime.now(timezone.utc);after=cp.capture(backend,handle,timeout=120)
    watermark=cp.verify_bracket(before,after,start=started,finish=finished);check()
    require(watermark.ack_stream==watermark.last and watermark.delivered_stream==watermark.last and
            watermark.delivered_consumer==watermark.ack_consumer,'HA checkpoint not empty and exactly acknowledged')
    base._write(directory/'COMPLETE',b'2\n') # staged base ONLY, not published normal backup
    manifest_sha256,archive_bytes=receipt.ciphertext_manifest(directory)
    doc=private._canonical({'version':1,'kind':'post-containment-clean-drain-backup-candidate','scope':record.scope,
        'cluster_uid':record.cluster_uid,'runtime_identity_sha256':j.digest(record.encode()),'attempt_sha256':attempt_sha256,
        'source_commit':record.deployed_commit,'old_checkpoint_sha256':record.checkpoint_sha256,
        'base_backup_id':directory.name,'base_manifest_sha256':manifest_sha256,'base_archive_bytes':archive_bytes,
        'watermark':asdict(watermark),'broker_inventory':asdict(before.inventory),'media_identity':asdict(media_identity),
        'backup_started':started,'backup_finished':finished,'activation':False,'restore_verified':False})
    companion=stage_root/(directory.name+'-checkpoint.json.age')
    fd=os.open(companion,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        with os.fdopen(fd,'wb',closefd=False) as out:
            proc=subprocess.run(['age','--recipient',recipient],input=doc,stdout=out,stderr=subprocess.DEVNULL,timeout=60,check=False)
            require(proc.returncode==0,'post-containment companion encryption failed');out.flush();os.fsync(fd)
    finally:os.close(fd)
    for folder in (directory,stage_root):
        fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    check()
    return {'status':'post-containment-encrypted-base-candidate','backup_id':directory.name,'manifest_sha256':manifest_sha256,
            'checkpoint_sha256':j.digest(doc),'cluster_uid':record.cluster_uid,'activation':False,'backup_verified':False}
