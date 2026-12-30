"""Capture the real CNPG/MinIO base artifacts during a pending HA cutover.

This explicit coordinator uses the existing primary-aware dump executor, a
separate guarded MinIO capture, the exact root lock and a live FinalAuthHandle.
The ordinary backup command and its pending-transition guard are unchanged.
A private staging directory (not the normal backup location or off-host
publication) contains a format-2 *base only*. It is not a combined backup:
independent age authentication, HA checkpoint envelope, fresh restoration and
normal active-profile verification are still mandatory before publication.
"""
from dataclasses import dataclass
from datetime import datetime,timezone
import os
from pathlib import Path
import re
import stat
import sys
import time

from scripts.vps import (cnpg_active_profile as active,cnpg_activation_entry as entry,
    cnpg_backup_receipt as receipt,combined_image_inventory as image_inventory,nats_backup_checkpoint as cp,nats_backup_watermark as wm,
    nats_cutover_journal as j,nats_cutover_locked_source as locked,nats_ha_media_capture as media,
    nats_quiesce as q,nats_quiesce_broker as broker,nats_quiesce_k3s as k)

DOMAINS=('auth','chat','media','calls')
MAX_SECONDS=2100
NORMAL_ROOT=Path('/var/backups/vault-chat')
SIMPLE_KEY=re.compile(r'[A-Z][A-Z0-9_]*\Z')


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_ha_base_capture')


def _private_dir(path):
    info=path.stat(follow_symlinks=False)
    require(path.is_absolute() and path.resolve()==path and stat.S_ISDIR(info.st_mode) and info.st_uid==0 and
            not stat.S_IMODE(info.st_mode)&0o077,'unsafe private HA backup directory')


def _env(root):
    raw=entry.secure_read(root/'.env.vps',receipt.MAX_ENV_BYTES,private=True).decode('utf-8','strict')
    values={}
    for line in raw.splitlines():
        if not line or line.startswith('#'):continue
        key,sep,val=line.partition('=')
        require(sep and SIMPLE_KEY.fullmatch(key) and key not in values,'invalid or duplicate VPS configuration field')
        values[key]=val
    tag=values.get('VAULT_IMAGE_TAG');recipient=values.get('BACKUP_AGE_RECIPIENT')
    require(isinstance(tag,str) and receipt.TAG.fullmatch(tag) and isinstance(recipient,str) and recipient.startswith('age1') and
            1<=len(recipient)<=128 and not any(x.isspace() for x in recipient),'missing exact app selector or backup recipient')
    return raw,tag,recipient


SERVICE_OWNER=(65532,65532)
ROOT_OWNER=(0,0)
RPC_SERVICES=frozenset(('auth','chat','media','calls','gateway','nats','preview'))


def _metadata(path):
    info=path.stat(follow_symlinks=False)
    require(path.is_absolute() and path.resolve()==path,'unsafe configuration path')
    return info


def _mode(info):return stat.S_IMODE(info.st_mode)


def _owner(info):return info.st_uid,info.st_gid


def _regular_owned(path,private=False,owners=(ROOT_OWNER,)):
    i=_metadata(path)
    require(stat.S_ISREG(i.st_mode) and _owner(i) in owners and i.st_nlink==1 and
            _mode(i)&0o400 and not _mode(i)&(0o7177 if private else 0o7133),
            'unsafe configuration artifact')


def _directory_owned(path,*,owners=(ROOT_OWNER,),private=True):
    i=_metadata(path)
    require(stat.S_ISDIR(i.st_mode) and _owner(i) in owners and _mode(i)&0o500==0o500 and
            not _mode(i)&(0o7077 if private else 0o7022),'unsafe configuration directory')


def _config_base_files(root):
    """Fixed format-2 member list; caller must independently guard HA scope."""
    files=['.env.vps','.env.cnpg','deployments/docker-compose.vps.yml']
    optional={'.env.monitoring':'deployments/monitoring/app.yml','.env.rpc':'deployments/docker-compose.mtls.yml',
        '.env.email':'deployments/docker-compose.email.yml','.env.push':'deployments/docker-compose.push.yml',
        '.env.preview':'deployments/docker-compose.preview.yml'}
    for name,p in optional.items():
        if os.path.lexists(root/name):
            files.extend((name,p))
            if name=='.env.preview':files.append('deployments/docker-compose.preview-media.yml')
    return tuple(files)


def _config_files(root):
    require(not os.path.lexists(root/'.env.nats_ha'),'active HA marker forbidden in staged base artifacts')
    return _config_base_files(root)


def _manifest_directories(root,files):
    dirs={root}
    for name in files:
        for parent in (root/name).parents:
            if parent==root:break
            dirs.add(parent)
    return sorted(dirs,key=lambda p:(len(p.parts),str(p)))


def _secret_policy(parts,*,directory):
    # The outer secrets directory MUST be root:root 0700. Runtime-owned
    # material of the generated non-root services stays in that enclosure.
    # Public X.509 data may be 0644, never writable/executable by other users.
    # Keys, tokens, unknown files, and route CA material remain private.
    rpc=parts[:1]==('rpc',) and (len(parts)==1 or len(parts)>=2 and parts[1] in RPC_SERVICES)
    service=rpc or parts[:1] in (('tls',),('push',),('mail',)) or parts in (
        ('auth_jwt_private.pem',),('auth_jwt_public.pem',))
    owners=(ROOT_OWNER,SERVICE_OWNER) if service else (ROOT_OWNER,)
    if directory:return owners,parts!=('rpc',)
    public=(parts==('auth_jwt_public.pem',) or parts==('rpc-ca','ca.pem') or
            len(parts)==3 and rpc and parts[-1] in ('ca.pem','tls.crt') or
            len(parts)==2 and parts[0]=='tls' and parts[-1] in ('ca.pem','fullchain.pem','tls.crt'))
    return owners,not public


def _secret_inventory(root):
    secrets=root/'secrets';_private_dir(secrets)
    i=_metadata(secrets);require(i.st_gid==0 and _mode(i)==0o700,'secrets root must be root:root 0700')
    for path in secrets.rglob('*'):
        info=_metadata(path);directory=stat.S_ISDIR(info.st_mode)
        owners,private=_secret_policy(path.relative_to(secrets).parts,directory=directory)
        if directory:_directory_owned(path,owners=owners,private=private)
        else:_regular_owned(path,owners=owners,private=private)


def harden_legacy_config_permissions(*,root,lock_fd,journal):
    """Explicit, idempotent metadata-only preflight for the known legacy layout.

    Never chmod unexpected owners, symbolic/hard links, other-writable paths,
    or secret directories. Only remove known excess permission from root-owned
    manifests/directories and the legacy TURN secret. No content is read or
    changed, no broad chmod/chown and no use from the normal backup path.
    """
    root=Path(root);locked._guard(root,lock_fd,journal)
    files=_config_files(root);dirs=_manifest_directories(root,files)
    _directory_owned(root,private=False);_private_dir(root/'secrets')
    outer=_metadata(root/'secrets');require(outer.st_gid==0 and _mode(outer)==0o700,'secrets root must be root:root 0700')
    operations=[]
    candidates=[(path,True,0o775,0o755) for path in dirs if path!=root]
    candidates += [(root/name,False,0o664,0o644) for name in files if not name.startswith('.env')]
    candidates.append((root/'secrets/turn_secret',False,0o644,0o600))
    for path,directory,legacy,wanted in candidates:
        i=_metadata(path);mode=_mode(i)
        require(_owner(i)==ROOT_OWNER and (stat.S_ISDIR(i.st_mode) if directory else stat.S_ISREG(i.st_mode) and i.st_nlink==1),
                'unexpected metadata in explicit permission hardening')
        if mode==legacy:operations.append((path,directory,legacy,wanted,i))
        elif path==root/'secrets/turn_secret':_regular_owned(path,private=True)
        elif directory:_directory_owned(path,private=False)
        else:_regular_owned(path)
    # Validate selection and exact metadata before any mutation; only
    # tighten access (a partial interruption is safe and idempotent).
    for path,directory,legacy,wanted,initial in operations:
        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|(os.O_DIRECTORY if directory else 0)
        fd=os.open(path,flags)
        try:
            opened=os.fstat(fd)
            require(_owner(opened)==ROOT_OWNER and _mode(opened)==legacy and
                    (opened.st_dev,opened.st_ino,opened.st_nlink)==(initial.st_dev,initial.st_ino,initial.st_nlink),
                    'configuration metadata changed before hardening')
            os.fchmod(fd,wanted);os.fsync(fd)
            observed=_metadata(path);require(_mode(observed)==wanted and (observed.st_dev,observed.st_ino)==(opened.st_dev,opened.st_ino),
                    'configuration path changed during hardening')
        finally:os.close(fd)
    _config_paths(root);locked._guard(root,lock_fd,journal)
    return tuple(str(path.relative_to(root)) for path,*_ in operations)


def _config_paths(root):
    files=_config_files(root)
    for directory in _manifest_directories(root,files):_directory_owned(directory,private=False)
    for name in files:_regular_owned(root/name,private=name.startswith('.env'))
    _secret_inventory(root)
    return (*files,'secrets')


def _config_snapshot(root,paths):
    entries=[root/name for name in paths]
    entries.extend((root/'secrets').rglob('*'))
    result=[]
    for path in sorted(entries):
        info=path.stat(follow_symlinks=False)
        result.append((str(path.relative_to(root)),info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns))
    return tuple(result)


def _normal_image(value):
    value=value.removeprefix('docker.io/')
    return value.removeprefix('library/') if value.count('/')==1 else value


DIGEST=re.compile(r'sha256:[0-9a-f]{64}\Z')


def _image_rows(raw):
    lines=raw.decode('utf-8','strict').splitlines()
    require(bool(lines) and lines[0].split()[:3]==['REF','TYPE','DIGEST'],'invalid local image inventory header')
    rows={}
    for line in lines[1:]:
        parts=line.split(None,3)
        require(len(parts)==4 and DIGEST.fullmatch(parts[2]),'invalid local image target digest')
        ref=_normal_image(parts[0]);digest=parts[2]
        require(ref not in rows or rows[ref]==digest,'conflicting local image references')
        rows[ref]=digest
    return rows


def _local_image_exists(rows,ref):
    if '@' not in ref:return ref in rows
    name,digest=ref.rsplit('@',1)
    if not DIGEST.fullmatch(digest):return False
    # Containerd/CRI commonly canonicalizes a tag@digest workload reference
    # into repository@digest. Require both the same repository and the actual
    # target's digest; a mutable tag, unrelated repo or mismatched alias never
    # constitutes proof. Preserve the reviewed workload ref in images.txt.
    slash=name.rfind('/');colon=name.rfind(':');repo=name[:colon] if colon>slash else name
    return rows.get(ref)==digest or rows.get(repo+'@'+digest)==digest


def _images(transport,profile,tag,timeout):
    end=k.deadline(min(60,timeout));transport._cluster(end)
    raw=k.bounded_output([transport.binary,'ctr','-n','k8s.io','images','ls'],timeout=min(30,k.remaining(end)))
    local=_image_rows(raw)
    active_refs={f'vault-chat/{app}:{tag}' for app in receipt.APPLICATION_IMAGES}
    pins={profile.postgres_image,profile.operator_image}
    require(all(_local_image_exists(local,x) for x in active_refs|pins),'exact selected application/CNPG images absent')
    observed=set()
    for kind in ('pods','deployments','statefulsets'):
        inventory=k.strict_json(transport.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(end))))
        require(inventory.get('kind') in ('List','PodList','DeploymentList','StatefulSetList') and
                not inventory.get('metadata',{}).get('continue') and not inventory.get('metadata',{}).get('remainingItemCount'),
                'partial workload image inventory')
        observed.update(_normal_image(x) for x in image_inventory.workload_refs(inventory['items']))
    require(broker.NATS_IMAGE in observed and all(_local_image_exists(local,x) for x in observed),'missing exact HA broker or workload image')
    transport._cluster(end)
    return tuple(sorted(active_refs|pins|observed))


def _write(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        with os.fdopen(fd,'wb',closefd=False) as out:out.write(data);out.flush();os.fsync(fd)
    finally:os.close(fd)


@dataclass(frozen=True)
class Bracket:
    directory:Path
    before:cp.Capture
    after:cp.Capture
    started:datetime
    finished:datetime
    media_identity:media.Identity


def capture(*,root,lock_fd,journal,stage_root,backend,handle,edge_guard,edge_identity,scope,probe_id,timeout=MAX_SECONDS):
    """Perform actual lock-bound base capture; keep lock/handle until envelope.

    ``edge_guard`` is the trusted orchestrator's fresh exact live fence
    observation (not a Boolean). It must verify the independently observed
    outside TLS result, listener, reviewed edge/Service identities and return
    a typed FenceReceipt under this same journal. The dependency is staged
    together with PR429; no activation or marker changes here.
    """
    from scripts.vps import nats_cutover_edge_fence as edge,nats_cutover_edge_intent as edge_intent
    root=Path(root);stage_root=Path(stage_root)
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and callable(edge_guard) and
            type(timeout) in (int,float) and 240<timeout<=MAX_SECONDS and
            stage_root!=NORMAL_ROOT and not stage_root.is_relative_to(NORMAL_ROOT),'invalid staged capture request')
    require(type(edge_identity) is edge.EdgeIdentity and edge_identity.journal_sha256==j.digest(journal.encode()) and
            scope in ('synthetic-fixture','approved-real-provider') and isinstance(probe_id,str) and j.SHA.fullmatch(probe_id),
            'exact durable staged edge identity required')
    def guard():
        locked._guard(root,lock_fd,journal);_private_dir(stage_root)
        intent=edge_intent.require_bound(root,identity=edge_identity,journal=journal,scope=scope,probe_id=probe_id)
        edge_intent.require_attempt(root,intent_digest=intent)
        f=edge_guard();require(type(f) is edge.FenceReceipt and f.scope==scope and f.probe_id==probe_id and
            f.edge_uid==edge_identity.uid and f.identity_sha256==edge.identity_digest(edge_identity) and
            f.services_sha256==edge_identity.services_sha256,'fresh exact edge fence required')
        q._require_fresh(f.observed_at,datetime.now(timezone.utc),'combined base edge fence',code='invalid_ha_base_capture')
        locked._guard(root,lock_fd,journal)
    guard();marker=entry.secure_read(root/'.env.cnpg',active.MAX_MARKER_BYTES,private=True);profile=active.parse_active_profile(marker)
    env,tag,recipient=_env(root);config=_config_paths(root);config_snapshot=_config_snapshot(root,config)
    transport=locked.SourceTransport(journal.identity.cluster_uid)
    before=cp.capture(backend,handle,timeout=120)
    require(before.inventory.topology==q.expected_topology('ha'),'actual three-broker final HA drain required')
    horizon=before.phase.last_at.timestamp()+wm.DUPLICATE_WINDOW_SECONDS;end=time.monotonic()+timeout
    while datetime.now(timezone.utc).timestamp()<horizon:
        require(end-time.monotonic()>100,'dedup horizon unavailable within backup deadline');time.sleep(1)
    guard();stable=cp.capture(backend,handle,timeout=120)
    require(before.inventory==stable.inventory and before.phase.identity==stable.phase.identity and before.phase.watermark==stable.phase.watermark,
            'HA queue changed before capture')
    started=datetime.now(timezone.utc);directory=stage_root/started.strftime('%Y%m%dT%H%M%SZ');directory.mkdir(mode=0o700)
    _private_dir(directory);images=_images(transport,profile,tag,end-time.monotonic())
    for domain in DOMAINS:
        guard();require(time.monotonic()<end,'base capture deadline exceeded')
        media.encrypt_command([sys.executable,str(root/'scripts/vps/cnpg_backup_executor.py'),domain,'--root',str(root)],
            recipient,directory/f'{domain}.dump.age',min(300,end-time.monotonic()))
    guard();require(time.monotonic()<end,'base capture deadline exceeded');media_identity=media.capture(root=root,lock_fd=lock_fd,journal=journal,backend=backend,handle=handle,
        recipient=recipient,destination=directory/'media-objects.tar.gz.age',timeout=min(media.MAX_SECONDS,end-time.monotonic()))
    guard();require(_env(root)[0]==env and _config_paths(root)==config and _config_snapshot(root,config)==config_snapshot,'configuration changed during capture')
    require(time.monotonic()<end,'base capture deadline exceeded')
    media.encrypt_command(['tar','-C',str(root),'-czf','-',*config],recipient,directory/'config.tar.gz.age',min(120,end-time.monotonic()))
    guard();require(_env(root)[0]==env and _config_paths(root)==config and _config_snapshot(root,config)==config_snapshot and _images(transport,profile,tag,end-time.monotonic())==images,
            'configuration or image inventory changed during capture')
    _write(directory/'images.txt',(''.join(i+'\n' for i in images)).encode())
    _write(directory/'SHA256SUMS',(''.join(f'{receipt.digest(directory/name)}  {name}\n' for name in sorted(receipt.MANIFEST_FILES))).encode())
    finished=datetime.now(timezone.utc);after=cp.capture(backend,handle,timeout=120)
    cp.verify_bracket(before,after,start=started,finish=finished);guard()
    # Staged base only, never advertised as a combined backup, no network copy.
    _write(directory/'COMPLETE',b'2\n')
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    receipt.ciphertext_manifest(directory)
    return Bracket(directory,before,after,started,finished,media_identity)
