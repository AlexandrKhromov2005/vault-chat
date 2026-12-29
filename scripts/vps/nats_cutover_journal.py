"""Private, source-only NATS cutover journal; never activates or scales a broker.

A later executor must obtain actual verified evidence at each stage. The
journal is a durable recovery checkpoint, not permission to change resources.
Normal operations refuse a journal or interrupted journal write; no executor
can activate a profile merely by creating a journal.
"""
from __future__ import annotations

import hashlib
import fcntl
import json
import os
from pathlib import Path
import re
import stat
from dataclasses import asdict, dataclass, fields, replace
from typing import Any

MAX_BYTES=8192
UID=re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
SHA=re.compile(r'[0-9a-f]{64}\Z')
COMMIT=re.compile(r'[0-9a-f]{40}\Z')
VOLUME=re.compile(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z')
PHASES=('prepared','applications_quiesced','standalone_stopped','standalone_controller_removed','standalone_metrics_removed','standalone_resources_removed',
        'ha_brokers_ready','ha_clients_staged','ha_verified','committed')
ROLLBACK=('rollback_pending','rollback_standalone_ready','rollback_verified')
DEPLOYMENTS=('gateway','media','calls','chat','auth')
SERVICES=('nats','nats-metrics')
MAX_REPLICAS=16
JOURNAL_NAME='.env.nats-transition'
NEXT_NAME=JOURNAL_NAME+'.next'
TARGET_INTENT_NAME='.env.nats-target-intent'
AUTH_INTENT_NAME='.env.nats-auth-intent'
ROLLBACK_INTENT_NAME='.env.nats-rollback-intent'
SOURCE_CHECKPOINT_NAME='.env.nats-source-checkpoint'
SOURCE_RESTORE_INTENT_NAME='.env.nats-source-restore-intent'
CLIENT_RESUME_INTENT_NAME='.env.nats-client-resume-intent'
SOURCE_ATTESTATION_NAME='.env.nats-source-attestation'
PROVIDER_INTENT_NAME='.env.nats-provider-intent'
PROVIDER_PROOF_NAME='.env.nats-provider-proof'
GATEWAY_INTENT_NAME='.env.nats-gateway-intent'
EDGE_FENCE_INTENT_NAME='.env.nats-edge-fence-intent'
EDGE_APPLY_ATTEMPT_NAME='.env.nats-edge-fence-attempt'
GATEWAY_APPLY_ATTEMPT_NAME='.env.nats-gateway-attempt'
RECOVERY_INTENT_NAME='.env.nats-recovery-intent'
COMBINED_INTENT_NAME='.env.nats-combined-intent'
COMBINED_EDGE_STAGE_NAME='.env.nats-combined-edge-stage'
COMBINED_EDGE_START_ATTEMPT_NAME='.env.nats-combined-edge-start-attempt'
COMBINED_EDGE_STOP_ATTEMPT_NAME='.env.nats-combined-edge-stop-attempt'
COMBINED_REAL_ACCEPTANCE_NAME='.env.nats-combined-real-acceptance'
REAL_POST_FENCE_ATTEMPT_NAME='.env.nats-real-post-fence-attempt'
REAL_POST_FENCE_PROOF_NAME='.env.nats-real-post-fence-proof'
REAL_POST_DRAIN_ATTEMPT_NAME='.env.nats-real-post-drain-attempt'
REAL_POST_BACKUP_CANDIDATE_NAME='.env.nats-real-post-backup-candidate'
REAL_FINAL_EXPOSURE_INTENT_NAME='.env.nats-real-final-exposure-intent'
REAL_FINAL_EXPOSURE_START_NAME='.env.nats-real-final-exposure-start'
REAL_FINAL_EXPOSURE_STOP_NAME='.env.nats-real-final-exposure-stop'
REAL_FINAL_EXPOSURE_CANDIDATE_NAME='.env.nats-real-final-exposure-candidate'
POST_CONTAINMENT_QUIESCE_NAME='.env.nats-post-containment-quiesce'
REAL_ACTIVATION_COMMIT_NAME='.env.nats-real-activation-commit'
IDLE_BACKUP_INTENT_NAME='.env.nats-idle-backup-intent'
PENDING_NAMES=(JOURNAL_NAME, NEXT_NAME, TARGET_INTENT_NAME, AUTH_INTENT_NAME, ROLLBACK_INTENT_NAME, SOURCE_CHECKPOINT_NAME, SOURCE_RESTORE_INTENT_NAME, CLIENT_RESUME_INTENT_NAME, SOURCE_ATTESTATION_NAME, PROVIDER_INTENT_NAME, PROVIDER_PROOF_NAME, GATEWAY_INTENT_NAME, EDGE_FENCE_INTENT_NAME, EDGE_APPLY_ATTEMPT_NAME, GATEWAY_APPLY_ATTEMPT_NAME, RECOVERY_INTENT_NAME, COMBINED_INTENT_NAME, COMBINED_EDGE_STAGE_NAME, COMBINED_EDGE_START_ATTEMPT_NAME, COMBINED_EDGE_STOP_ATTEMPT_NAME, COMBINED_REAL_ACCEPTANCE_NAME, REAL_POST_FENCE_ATTEMPT_NAME, REAL_POST_FENCE_PROOF_NAME, REAL_POST_DRAIN_ATTEMPT_NAME, REAL_POST_BACKUP_CANDIDATE_NAME, REAL_FINAL_EXPOSURE_INTENT_NAME, REAL_FINAL_EXPOSURE_START_NAME, REAL_FINAL_EXPOSURE_STOP_NAME, REAL_FINAL_EXPOSURE_CANDIDATE_NAME, POST_CONTAINMENT_QUIESCE_NAME, REAL_ACTIVATION_COMMIT_NAME, IDLE_BACKUP_INTENT_NAME)


class JournalError(ValueError): pass


def fail(message):raise JournalError(message)


def digest(raw: bytes) -> str:
    if not isinstance(raw,bytes):fail('evidence must be bytes')
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class DeploymentIdentity:
    name: str
    uid: str
    replicas: int
    pods: tuple[tuple[str,str],...]

    def __post_init__(self):
        if self.name not in DEPLOYMENTS or not isinstance(self.uid,str) or not UID.fullmatch(self.uid):
            fail('invalid deployment identity')
        if type(self.replicas) is not int or not 1<=self.replicas<=MAX_REPLICAS or type(self.pods) is not tuple or len(self.pods)!=self.replicas:
            fail('invalid original replica inventory')
        for item in self.pods:
            if type(item) is not tuple or len(item)!=2 or not isinstance(item[0],str) or not VOLUME.fullmatch(item[0]) or not isinstance(item[1],str) or not UID.fullmatch(item[1]):
                fail('invalid original Pod identity')
        if tuple(sorted(self.pods))!=self.pods or len({p[0] for p in self.pods})!=len(self.pods) or len({p[1] for p in self.pods})!=len(self.pods):
            fail('duplicate or noncanonical original Pod inventory')


@dataclass(frozen=True)
class CutoverIdentity:
    cluster_uid:str
    deployed_commit:str
    cnpg_marker_sha256:str
    standalone_pvc_uid:str
    standalone_volume:str
    standalone_volume_uid:str
    standalone_render_sha256:str
    ha_render_sha256:str
    verified_backup_receipt_sha256:str
    standalone_controller_uid:str
    standalone_services:tuple[tuple[str,str],...]
    deployments:tuple[DeploymentIdentity,...]

    def __post_init__(self):
        checks=((UID,self.cluster_uid),(COMMIT,self.deployed_commit),(SHA,self.cnpg_marker_sha256),
                (UID,self.standalone_pvc_uid),(VOLUME,self.standalone_volume),(UID,self.standalone_volume_uid),
                (SHA,self.standalone_render_sha256),(SHA,self.ha_render_sha256),(SHA,self.verified_backup_receipt_sha256),(UID,self.standalone_controller_uid))
        if any(not isinstance(value,str) or not pattern.fullmatch(value) for pattern,value in checks):
            fail('invalid cutover identity')
        if self.standalone_render_sha256==self.ha_render_sha256:fail('target overlay must differ from source')
        if type(self.standalone_services) is not tuple or any(type(i) is not tuple or len(i)!=2 or not isinstance(i[1],str) or not UID.fullmatch(i[1]) for i in self.standalone_services) or tuple(n for n,_ in self.standalone_services)!=SERVICES:
            fail('invalid original broker Service inventory')
        if type(self.deployments) is not tuple or any(type(d) is not DeploymentIdentity for d in self.deployments) or tuple(d.name for d in self.deployments)!=DEPLOYMENTS:
            fail('invalid original deployment inventory')
        identities=[self.cluster_uid,self.standalone_pvc_uid,self.standalone_volume_uid,self.standalone_controller_uid,*[u for _,u in self.standalone_services],*[d.uid for d in self.deployments],*[u for d in self.deployments for _,u in d.pods]]
        pod_names=[n for d in self.deployments for n,_ in d.pods]
        if len(set(identities))!=len(identities) or len(set(pod_names))!=len(pod_names):
            fail('duplicate identities across cutover inventory')


@dataclass(frozen=True)
class Journal:
    identity:CutoverIdentity
    phase:str='prepared'
    sequence:int=0
    evidence:tuple[tuple[str,str],...]=()

    def __post_init__(self):
        if not isinstance(self.identity,CutoverIdentity) or type(self.sequence) is not int or self.sequence<0:
            fail('invalid journal identity or sequence')
        if self.phase not in PHASES+ROLLBACK or type(self.evidence) is not tuple or len(self.evidence)!=self.sequence:
            fail('invalid journal state')
        if self.sequence>len(PHASES)+len(ROLLBACK):fail('journal exceeds bounded phases')
        phases=[];previous='prepared'
        for item in self.evidence:
            if type(item) is not tuple or len(item)!=2 or not isinstance(item[1],str) or not SHA.fullmatch(item[1]):
                fail('invalid evidence digest')
            _require_transition(previous,item[0]);previous=item[0];phases.append(previous)
        if previous!=self.phase:fail('journal state mismatch')

    def advance(self,phase,evidence_sha256):
        _require_transition(self.phase,phase)
        return replace(self,phase=phase,sequence=self.sequence+1,
                       evidence=(*self.evidence,(phase,evidence_sha256)))

    def encode(self) -> bytes:
        ident=asdict(self.identity)
        raw=json.dumps({'version':1,'identity':ident,'phase':self.phase,'sequence':self.sequence,
                        'evidence':self.evidence},sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
        if len(raw)>MAX_BYTES:fail('journal too large')
        return raw


def _require_transition(current,next_phase):
    if current in ('committed','rollback_verified'):fail('terminal journal cannot be advanced')
    if current in ROLLBACK:
        if ROLLBACK.index(current)+1>=len(ROLLBACK) or next_phase!=ROLLBACK[ROLLBACK.index(current)+1]:
            fail('invalid rollback transition')
        return
    if next_phase=='rollback_pending':return
    if current not in PHASES or PHASES.index(current)+1>=len(PHASES) or next_phase!=PHASES[PHASES.index(current)+1]:
        fail('invalid forward transition')


def _pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out:fail('duplicate journal field')
        out[k]=v
    return out


def decode(raw:bytes)->Journal:
    if not isinstance(raw,bytes) or not 1<=len(raw)<=MAX_BYTES:fail('invalid journal size')
    try:
        obj=json.loads(raw,object_pairs_hook=_pairs)
        if type(obj) is not dict or set(obj)!={'version','identity','phase','sequence','evidence'} or type(obj['version']) is not int or obj['version']!=1:
            fail('invalid journal schema')
        if type(obj['identity']) is not dict or set(obj['identity'])!={f.name for f in fields(CutoverIdentity)}:
            fail('invalid journal identity schema')
        if type(obj['evidence']) is not list or any(type(x) is not list for x in obj['evidence']):
            fail('invalid journal evidence')
        identity=dict(obj['identity'])
        if type(identity['standalone_services']) is not list or any(type(i) is not list for i in identity['standalone_services']) or type(identity['deployments']) is not list:
            fail('invalid durable inventory')
        identity['standalone_services']=tuple(tuple(i) for i in identity['standalone_services'])
        deployments=[]
        for d in identity['deployments']:
            if type(d) is not dict or set(d)!={f.name for f in fields(DeploymentIdentity)} or type(d['pods']) is not list or any(type(p) is not list for p in d['pods']):
                fail('invalid durable deployment inventory')
            deployments.append(DeploymentIdentity(d['name'],d['uid'],d['replicas'],tuple(tuple(p) for p in d['pods'])))
        identity['deployments']=tuple(deployments)
        result=Journal(CutoverIdentity(**identity),obj['phase'],obj['sequence'],tuple(tuple(x) for x in obj['evidence']))
        if result.encode()!=raw:fail('journal is not canonical')
        return result
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError) as exc:
        if isinstance(exc,JournalError):raise
        raise JournalError('invalid journal') from None


def _read(fd,owner):
    info=os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=owner or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
        fail('unsafe private journal')
    with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(MAX_BYTES+1)
    return decode(raw)


def read_at(directory:Path,*,owner:int=0):
    root=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fd=os.open(JOURNAL_NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root)
        try:return _read(fd,owner)
        finally:os.close(fd)
    finally:os.close(root)


def _require_lock(directory_fd,lock_fd,owner):
    try:
        if type(lock_fd) is not int:fail('operation lock descriptor required')
        opened=os.fstat(lock_fd)
        named=os.stat('.vps.lock',dir_fd=directory_fd,follow_symlinks=False)
        if (not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(named.st_mode)
                or opened.st_uid!=owner or opened.st_nlink!=1
                or stat.S_IMODE(opened.st_mode)&0o022
                or (opened.st_dev,opened.st_ino)!=(named.st_dev,named.st_ino)):
            fail('operation lock identity differs')
        fcntl.flock(lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except OSError:fail('operation lock unavailable')


def write_at(directory:Path,expected:Journal|None,new:Journal,*,lock_fd:int,owner:int=0):
    """Atomic CAS journal update, bound to the common host operation lock fd."""
    if os.geteuid()!=owner:fail('journal writer owner differs')
    if expected is not None:
        if new.identity!=expected.identity or new.sequence!=expected.sequence+1:
            fail('journal CAS sequence or identity mismatch')
        if new!=expected.advance(new.phase,new.evidence[-1][1]):fail('journal history changed')
    elif new.phase!='prepared' or new.sequence!=0:fail('journal creation must be prepared')
    d=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    tmp=NEXT_NAME
    created=False
    try:
        info=os.fstat(d)
        if info.st_uid!=owner or stat.S_IMODE(info.st_mode)&0o022:fail('unsafe journal directory')
        _require_lock(d,lock_fd,owner)
        try:fd=os.open(JOURNAL_NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
        except FileNotFoundError:current=None
        else:
            try:current=_read(fd,owner)
            finally:os.close(fd)
        if current!=expected:fail('journal CAS mismatch')
        out=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d);created=True
        try:
            raw=new.encode()
            with os.fdopen(out,'wb',closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
        finally:os.close(out)
        os.replace(tmp,JOURNAL_NAME,src_dir_fd=d,dst_dir_fd=d);created=False;os.fsync(d)
    finally:
        if created:os.unlink(tmp,dir_fd=d)
        os.close(d)


def require_no_pending(directory: Path) -> None:
    """Only absence of the journal, pending write and target intent permits ordinary operations.

    A terminal journal is also blocked until an explicit reviewed recovery
    archives it after verifying the actual profile, markers and receipts.
    A dangling symlink or partial .next file is not a valid absent state.
    """
    for name in PENDING_NAMES:
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise JournalError('NATS transition state is unavailable') from None
        fail('NATS transition pending; refusing normal operation until explicit recovery')
