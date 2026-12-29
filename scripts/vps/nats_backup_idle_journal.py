"""Private append-only intent and evidence ledger for ordinary HA idle backup.

The pending root marker blocks ordinary commands before any edge or workload
mutation. This module does not fence, stop, resume, back up, activate or remove
that marker. A separately reviewed recovery must validate actual live state and
artifacts before cleanup, including after any crash or partial write.
"""
from dataclasses import asdict,dataclass
from datetime import datetime
import json,os,stat
from pathlib import Path
from scripts.vps import (nats_cutover_journal as j,nats_cutover_provider_intent as private,
    cnpg_nats_active_profile as active,cnpg_active_profile as cnpg,cnpg_activation_entry as entry,
    nats_profile,nats_quiesce as q)

ROOT=Path('/opt/vault-chat');STATE=Path('/var/lib/vault-chat');NAME=j.IDLE_BACKUP_INTENT_NAME
PHASES=('edge_fenced','applications_stopped','media_pause_intent','media_resumed','backup_candidate',
        'applications_resumed','edge_resumed','offhost_authenticated','complete')


def require(ok,message):
    if not ok:raise q.QuiesceError(message,code='invalid_idle_backup_journal')


def _time(value):
    require(isinstance(value,datetime) and value.tzinfo is not None and value.utcoffset() is not None,'aware journal timestamp required')
    return value.isoformat()


def _token(value):return type(value) is str and 0<len(value)<=128 and not any(c.isspace() or ord(c)<33 or ord(c)==127 for c in value)


@dataclass(frozen=True)
class Intent:
    operation_id:str
    cluster_uid:str
    deployed_commit:str
    combined_sha256:str
    cnpg_sha256:str
    ha_sha256:str
    edge_uid:str
    edge_resource_version:str
    edge_spec_sha256:str
    deployments:tuple[j.DeploymentIdentity,...]
    created_at:datetime

    def __post_init__(self):
        require(all(type(s) is str and pat.fullmatch(s) for s,pat in ((self.operation_id,j.SHA),(self.cluster_uid,j.UID),
            (self.deployed_commit,j.COMMIT),(self.combined_sha256,j.SHA),(self.cnpg_sha256,j.SHA),(self.ha_sha256,j.SHA),
            (self.edge_uid,j.UID),(self.edge_spec_sha256,j.SHA))) and _token(self.edge_resource_version),'invalid idle backup identity')
        require(type(self.deployments) is tuple and tuple(x.name for x in self.deployments if type(x) is j.DeploymentIdentity)==j.DEPLOYMENTS and
            len(self.deployments)==len(j.DEPLOYMENTS),'exact five original deployment targets required')
        uids=[self.cluster_uid,self.edge_uid,*[d.uid for d in self.deployments],*[u for d in self.deployments for _,u in d.pods]]
        require(len(uids)==len(set(uids)),'duplicate idle backup identity')
        _time(self.created_at)

    def encode(self):return private._canonical({'version':1,'kind':'real-idle-backup-intent','scope':'approved-real-provider',
        **asdict(self),'activation':False,'backup_verified':False})


def _directory(path,*,private_dir=False):
    info=path.lstat();require(path.is_absolute() and path.resolve()==path and stat.S_ISDIR(info.st_mode) and info.st_uid==0 and
        info.st_gid==0 and not info.st_mode&(0o077 if private_dir else 0o022),'unsafe idle operation directory')


def _path(intent):return STATE/('nats-idle-backup-'+intent.operation_id)


def _guard(intent,*,pending):
    _directory(ROOT);entry.require_lock(ROOT);_directory(STATE)
    require(type(intent) is Intent,'typed idle operation intent required')
    # Deliberately allow exactly our own pending intent, never other pending
    # transitions. No general override of require_no_pending exists.
    for name in (*j.PENDING_NAMES,'.env.cnpg-transition'):
        if pending and name==NAME:continue
        require(not os.path.lexists(ROOT/name),'other operation or idle recovery pending')
    marker=private._read(ROOT,active.NAME,active.MAX_BYTES);value=active.decode(marker,scope='approved-real-provider')
    cnpg_raw=private._read(ROOT,cnpg.MARKER_NAME,cnpg.MAX_MARKER_BYTES);cnpg.parse_active_profile(cnpg_raw)
    ha=private._read(ROOT,nats_profile.NATS_HA_MARKER_NAME,nats_profile.MAX_MARKER_BYTES)
    counts=tuple(sorted((d.name,d.replicas) for d in intent.deployments))
    require(j.digest(marker)==intent.combined_sha256 and j.digest(cnpg_raw)==intent.cnpg_sha256==value.runtime.cnpg_marker_sha256 and
        j.digest(ha)==intent.ha_sha256 and nats_profile.marker_enabled(ROOT) and value.runtime.cluster_uid==intent.cluster_uid and
        value.runtime.deployed_commit==intent.deployed_commit==entry.secure_read(ROOT/'DEPLOYED_COMMIT',128).decode('ascii').strip() and
        counts==value.replicas,'idle operation marker, revision or original replica counts changed')
    if pending:
        require(private._read(ROOT,NAME)==intent.encode(),'idle root intent changed');op=_path(intent);_directory(op,private_dir=True)
        require(private._read(op,'intent.json')==intent.encode(),'idle private intent changed')
    return value


def begin(intent):
    """Persist the fail-closed pending guard before any actual operation."""
    _guard(intent,pending=False);q._require_fresh(intent.created_at,private._now(),'idle operation intent',code='invalid_idle_backup_journal')
    path=_path(intent);require(not os.path.lexists(path),'idle operation ID already used')
    raw=intent.encode();private._write(ROOT,NAME,raw)  # interruption stays pending
    path.mkdir(mode=0o700);_directory(path,private_dir=True);private._write(path,'intent.json',raw)
    fd=os.open(STATE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    _guard(intent,pending=True);return j.digest(raw)


def _phase_name(index):return f'{index+1:02d}-{PHASES[index]}.json'


def phase_document(intent,*,index,previous_sha256,proof_sha256,observed_at):
    require(type(index) is int and 0<=index<len(PHASES) and all(type(x) is str and j.SHA.fullmatch(x) for x in (previous_sha256,proof_sha256)),
        'invalid idle phase/evidence hash')
    stamp=_time(observed_at)
    require(observed_at>=intent.created_at and previous_sha256!=proof_sha256 and proof_sha256!=j.digest(intent.encode()),'idle phase time or independent proof differs')
    return private._canonical({'version':1,'kind':'real-idle-backup-phase','operation_id':intent.operation_id,'phase':PHASES[index],
        'previous_sha256':previous_sha256,'proof_sha256':proof_sha256,'observed_at':stamp,'activation':False})


def read_chain(intent):
    _guard(intent,pending=True);path=_path(intent);names={x.name for x in path.iterdir()}
    require('intent.json' in names,'idle private intent missing');names.remove('intent.json')
    require(len(names)<=len(PHASES) and names=={_phase_name(i) for i in range(len(names))},'idle operation phase set not an exact prefix')
    previous=j.digest(intent.encode());proofs=set();last=intent.created_at;count=len(names)
    for i in range(count):
        raw=private._read(path,_phase_name(i));doc=json.loads(raw,object_pairs_hook=active.identity._pairs)
        stamp=datetime.fromisoformat(doc['observed_at']);proof=doc['proof_sha256']
        require(stamp>=last and proof not in proofs and raw==phase_document(intent,index=i,previous_sha256=previous,proof_sha256=proof,observed_at=stamp),
            'idle phase chain, chronology or repeated proof rejected')
        proofs.add(proof);previous=j.digest(raw);last=stamp
    _guard(intent,pending=True);return count,previous,last,frozenset(proofs)


def advance(intent,*,phase,expected_previous_sha256,proof_sha256,observed_at):
    _time(observed_at);require(type(proof_sha256) is str and j.SHA.fullmatch(proof_sha256),'invalid idle proof digest')
    count,previous,last,proofs=read_chain(intent)
    require(type(expected_previous_sha256) is str and expected_previous_sha256==previous and count<len(PHASES) and
        phase==PHASES[count] and observed_at>=last and proof_sha256 not in proofs,'idle phase must append once after retained exact prior digest')
    q._require_fresh(observed_at,private._now(),'idle journal phase',code='invalid_idle_backup_journal')
    raw=phase_document(intent,index=count,previous_sha256=previous,proof_sha256=proof_sha256,observed_at=observed_at)
    private._write(_path(intent),_phase_name(count),raw)
    after,digest,_,_=read_chain(intent);require(after==count+1 and digest==j.digest(raw),'idle persisted phase differs')
    return digest
