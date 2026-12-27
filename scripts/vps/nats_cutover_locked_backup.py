"""Private actual source backup bracket; no journal, broker mutation or activation.

The coordinator must already hold the original root operation lock, fence
ingress and publishers, stop all five applications through the reviewed
backend, and be able to recover Auth-first if any proof fails.
"""
from dataclasses import dataclass
from datetime import datetime,timezone
from pathlib import Path
import math,os,re,signal,stat,subprocess,time
from scripts.vps import (
    cnpg_active_profile as active,cnpg_activation_entry as entry,
    nats_backup_checkpoint as capture,nats_backup_watermark as wm,
    nats_cutover_journal as j,nats_quiesce as q,nats_quiesce_backend as b,
    nats_quiesce_auth_final as final,
)

MAX_BACKUP_SECONDS=2700
BACKUP_NAME=re.compile(r'[0-9]{8}T[0-9]{6}Z\Z')

def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_locked_source_backup')

def _guard(root,lock_fd,marker,revision):
    require(os.geteuid()==0,'root source operation lock required')
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(d);require(info.st_uid==0 and not stat.S_IMODE(info.st_mode)&0o022,'unsafe source operation root')
        j._require_lock(d,lock_fd,0);j.require_no_pending(root)
        require(not any(os.path.lexists(root/name) for name in ('.env.cnpg-transition','.env.nats_ha')),'source profile transition pending')
        actual=entry.secure_read(root/'.env.cnpg',active.MAX_MARKER_BYTES,private=True);active.parse_active_profile(actual)
        require(actual==marker and entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()==revision,'source marker or revision changed')
    finally:os.close(d)

def _backup_root(path):
    require(path.is_absolute() and path.resolve()==path,'backup root must be exact absolute path')
    info=path.stat(follow_symlinks=False)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not stat.S_IMODE(info.st_mode)&0o077,'unsafe backup root')

def _completed(path,before):
    current=set(x.name for x in path.iterdir())
    added=current-before
    require(len(added)==1,'backup did not create exactly one new directory')
    name=next(iter(added));require(BACKUP_NAME.fullmatch(name) is not None,'invalid new backup ID')
    out=path/name;info=out.stat(follow_symlinks=False)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not stat.S_IMODE(info.st_mode)&0o077,'unsafe new backup directory')
    require(entry.secure_read(out/'COMPLETE',16,private=True)==b'2\n','new backup lacks exact version-2 completion')
    return out

def _launch_args(root,lock_fd):
    require(type(lock_fd) is int and lock_fd>=3,'inherited real operation descriptor required')
    script=root/'scripts/vps/backup.sh';info=script.stat(follow_symlinks=False)
    require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not stat.S_IMODE(info.st_mode)&0o022,'unsafe backup executable')
    # common.sh's nested invocation path is legitimate only with the same
    # actual locked open file description, inherited as fd 8. No fake lock,
    # no external shell input, no skipped backup or pending-state guard.
    return ['/bin/bash','-c','exec 8<&"$1"; exec /bin/sh "$2"','locked-source-backup',str(lock_fd),str(script)]

def _run(root,lock_fd,backup_root,timeout):
    env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root',
         'VAULT_ROOT':str(root),'VAULT_PROJECT':'vault-chat','VAULT_BACKUP_ROOT':str(backup_root),'VAULT_LOCK_HELD':'1'}
    process=subprocess.Popen(_launch_args(root,lock_fd),env=env,pass_fds=(lock_fd,),cwd=root,
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
    try:code=process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:os.killpg(process.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        try:process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            process.wait()
        require(False,'source backup exceeded bounded duration; inspect partial backup, do not replay')
    require(code==0,'source backup failed; inspect partial backup, do not replay')

@dataclass(frozen=True)
class BackupBracket:
    before:capture.Capture
    after:capture.Capture
    started:datetime
    finished:datetime
    directory:Path

def run_locked_backup(*,root:Path,lock_fd:int,backup_root:Path,marker:bytes,revision:str,
                      backend:b.Backend,handle:final.FinalAuthHandle,timeout:float=MAX_BACKUP_SECONDS):
    """Run the actual ordinary encrypted backup with no release of the lock.

    This proves an unchanged drained queue and local COMPLETE, not trusted
    independent remote decryption. Keep the handle and lock until obtaining
    the authenticated off-host receipt and persisting source attestation.
    """
    require(type(marker) is bytes and j.COMMIT.fullmatch(revision) is not None and
            isinstance(backend,b.Backend) and isinstance(handle,final.FinalAuthHandle) and
            handle._producer.topology==q.expected_topology('standalone'),'actual standalone final Auth handle required')
    require(type(timeout) in (float,int) and math.isfinite(timeout) and 0<timeout<=MAX_BACKUP_SECONDS,'bounded backup duration required')
    root=Path(root);backup_root=Path(backup_root);_guard(root,lock_fd,marker,revision);_backup_root(backup_root)
    before=capture.capture(backend,handle,timeout=120)
    horizon=before.phase.last_at.timestamp()+wm.DUPLICATE_WINDOW_SECONDS
    # A monotonic deadline bounds any wall-clock anomaly. Re-observe the
    # exact stopped source after the horizon, never fabricate a timestamp.
    deadline=time.monotonic()+wm.DUPLICATE_WINDOW_SECONDS+15
    while datetime.now(timezone.utc).timestamp()<horizon:
        require(time.monotonic()<deadline,'dedup horizon did not elapse within bounded window');time.sleep(1)
    _guard(root,lock_fd,marker,revision);_backup_root(backup_root)
    stable=capture.capture(backend,handle,timeout=120)
    require(stable.inventory==before.inventory and stable.phase.identity==before.phase.identity and stable.phase.watermark==before.phase.watermark,'source changed before actual backup')
    entries=set(x.name for x in backup_root.iterdir());started=datetime.now(timezone.utc)
    _run(root,lock_fd,backup_root,timeout)
    finished=datetime.now(timezone.utc);_guard(root,lock_fd,marker,revision);_backup_root(backup_root)
    directory=_completed(backup_root,entries)
    after=capture.capture(backend,handle,timeout=120)
    capture.verify_bracket(before,after,start=started,finish=finished)
    return BackupBracket(before,after,started,finished,directory)
