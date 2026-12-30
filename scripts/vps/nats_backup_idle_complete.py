"""Complete only the exact root idle intent after off-host authentication.

A trusted independent off-host receipt must bind the candidate and actual
ciphertext. This marks an authenticated backup, not successful restoration.
The original live profile is never replaced. Archive all existing private
phase/attempt files and remove only the exact pending guard after phase nine.
"""
from dataclasses import asdict,dataclass
import json,os,stat
from pathlib import Path
from scripts.vps import (nats_backup_idle_authenticate as auth,nats_backup_idle_base as base,
    nats_backup_idle_resume as resume,nats_backup_idle_reopen as reopen,nats_backup_idle_edge as edge,
    nats_backup_idle_journal as ledger,nats_backup_idle_media as media,nats_backup_idle_data_guard as data,
    nats_backup_checkpoint as cp,nats_quiesce as q,nats_quiesce_k3s as k)

require=ledger.require
j,private=ledger.j,ledger.private

@dataclass(frozen=True)
class Completed:
    backup_id:str
    proof_sha256:str
    phase_sha256:str
    backup_authenticated:bool=True
    restore_verified:bool=False
    activation:bool=False


def _offhost(intent,candidate,candidate_sha256,authenticated,expected_sha256,now):
    require(type(authenticated) is auth.Authenticated and authenticated.restore_verified is authenticated.activation is False and
        authenticated.intent_sha256==j.digest(intent.encode()) and authenticated.candidate_sha256==candidate_sha256 and
        authenticated.checkpoint_sha256==candidate.checkpoint_sha256 and authenticated.ciphertext_sha256==candidate.checkpoint_ciphertext_sha256 and
        type(expected_sha256) is str and j.SHA.fullmatch(expected_sha256),'exact independent off-host authentication required')
    raw=private._canonical(asdict(authenticated));require(j.digest(raw)==expected_sha256,'off-host receipt does not match independently retained hash')
    stage=media._stage(intent);folder=stage/candidate.backup_id
    parsed=base.receipt._parse_receipt(folder,json.dumps(authenticated.base_receipt,separators=(',',':')))
    begun=base.receipt.timestamp(candidate.backup_id);verified=parsed['verified_at'];max_age=base.receipt.MAX_FRESH_AGE;skew=base.receipt.MAX_CLOCK_SKEW
    require(parsed['cnpg_active'] is True and parsed['manifest_sha256']==candidate.manifest_sha256 and type(verified) is int and
        type(authenticated.authenticated_at) is int and verified==authenticated.authenticated_at and begun-skew<=verified<=now+skew and
        now-verified<=max_age and -skew<=now-begun<=max_age and base.receipt.ciphertext_manifest(folder)==(parsed['manifest_sha256'],parsed['archive_bytes']),
        'off-host base authentication stale or local ciphertext differs')
    return raw


def _live(*,cluster,intent,handle,ready,exposed,baseline,challenge,outside_read,source,ha,expected_phase):
    value=ledger._guard(intent,pending=True);count,phase,_,_=ledger.read_chain(intent)
    require(type(ready) is resume.Ready and type(exposed) is reopen.Exposed and ready.backup_verified is exposed.backup_verified is False and
        count in (7,8,9) and phase==expected_phase,'idle edge-resumed or later exact phase required')
    stage=media._stage(intent);raw=private._read(stage,'edge-resumed.json');doc=k.strict_json(raw);phase7=k.strict_json(private._read(ledger._path(intent),ledger._phase_name(6)))
    require(j.digest(raw)==exposed.proof_sha256==phase7.get('proof_sha256') and private._canonical(doc)==raw and doc.get('kind')=='real-idle-edge-resumed' and
        doc.get('intent_sha256')==j.digest(intent.encode()) and doc.get('resume_sha256')==ready.proof_sha256 and doc.get('activation') is doc.get('backup_verified') is False,
        'exact retained idle exposed proof required')
    attempt=private._read(stage,'edge-reopen-attempt.json');require(j.digest(attempt)==doc.get('attempt_sha256'),'idle reopen attempt changed')
    resume_raw=private._read(stage,'applications-resumed.json');require(j.digest(resume_raw)==ready.proof_sha256,'idle resumed proof changed')
    h=handle._producer;backend=h._backend;tr=backend.transport;require(h._state=='resumed' and tr.cluster_uid==intent.cluster_uid,'idle original ready handle changed')
    end=k.deadline(180);deadline=backend._deadline(180);record=value.runtime;marker=private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES)
    profile=ledger.cnpg.parse_active_profile(marker)
    apps=resume._apps(handle,deadline);b=cp._brokers(backend,q.expected_topology('ha'),deadline)
    db,_,obj,_,tls=data._live_storage(cluster,intent,record,marker,profile,source,ha,tr,end)
    digest=lambda x:j.digest(private._canonical(x))
    require(apps==ready.applications and resume._apps(handle,deadline)==apps and cp._brokers(backend,q.expected_topology('ha'),deadline)==b and
        digest(asdict(b))==ready.broker_inventory_sha256 and digest(db)==ready.database_sha256 and digest(tls)==ready.tls_identity_sha256 and obj==ready.media_identity and
        j.digest(record.encode())==ready.runtime_identity_sha256,'idle completed data/controller identities changed')
    actual=edge._snapshot(cluster,intent,baseline,1);require(actual[:2]==(doc.get('edge_uid'),doc.get('edge_rv')),'idle reopened original edge changed')
    gw=next(x for x in apps if x.name=='gateway');outside=outside_read(tuple(uid for _,uid in gw.pods));reopen._read(outside,baseline=baseline,challenge=challenge,pod_uid=None)
    require(edge._snapshot(cluster,intent,baseline,1)==actual and ledger._guard(intent,pending=True)==value and ledger.read_chain(intent)[:2]==(count,phase),'idle completed runtime changed during independent outside read')
    return outside


def _remove_exact_guard(intent,value,phase,proof):
    """Only the exact fully archived pending marker, under the root lock."""
    require(ledger._guard(intent,pending=True)==value and ledger.read_chain(intent)[:2]==(9,phase),'idle completion chain not final')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    row=k.strict_json(private._read(ledger._path(intent),ledger._phase_name(8)))
    require(private._read(stage,'operation-complete.json')==proof and row.get('proof_sha256')==j.digest(proof) and
        private._read(ledger._path(intent),'intent.json')==intent.encode(),'idle completion or archive differs')
    root=ledger.ROOT;fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        require(os.fstat(fd).st_ino==root.lstat().st_ino and os.fstat(fd).st_dev==root.lstat().st_dev,'idle root identity changed')
        mfd=os.open(ledger.NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        try:
            info=os.fstat(mfd);require(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and
                0<info.st_size<=private.MAX_BYTES,'unsafe idle pending marker')
            with os.fdopen(mfd,'rb',closefd=False) as stream:require(stream.read(private.MAX_BYTES+1)==intent.encode(),'idle pending marker changed')
            current=os.stat(ledger.NAME,dir_fd=fd,follow_symlinks=False)
            require((current.st_dev,current.st_ino,current.st_ctime_ns)==(info.st_dev,info.st_ino,info.st_ctime_ns) and ledger.read_chain(intent)[:2]==(9,phase) and
                private._read(stage,'operation-complete.json')==proof,'idle pending or completed proof changed before cleanup')
            os.unlink(ledger.NAME,dir_fd=fd);os.fsync(fd)
        finally:os.close(mfd)
    finally:os.close(fd)
    require(not os.path.lexists(root/ledger.NAME) and ledger.active.read(root,scope='approved-real-provider')==value,'idle completed active marker is not exact')


def complete(*,cluster,intent,handle,ready,exposed,candidate,candidate_sha256,authenticated,expected_authenticated_sha256,baseline,challenge,outside_read,source,ha,retain):
    require(Path(cluster.ROOT)==ledger.ROOT and type(intent) is ledger.Intent and type(candidate) is base.Candidate and callable(retain),'fixed idle completion scope required')
    value=ledger._guard(intent,pending=True);require(ledger.read_chain(intent)[:2]==(7,exposed.phase_sha256),'exact independently exposed idle phase required')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    require(not any(os.path.lexists(stage/n) for n in ('offhost-authenticated.json','operation-complete.json')),'idle completion already attempted; reconcile without retry')
    args=dict(cluster=cluster,intent=intent,handle=handle,ready=ready,exposed=exposed,baseline=baseline,challenge=challenge,outside_read=outside_read,source=source,ha=ha)
    resume._candidate(intent,candidate,candidate_sha256);raw=_offhost(intent,candidate,candidate_sha256,authenticated,expected_authenticated_sha256,int(private._now().timestamp()))
    _live(**args,expected_phase=exposed.phase_sha256)
    proof8=private._canonical({'version':1,'kind':'real-idle-offhost-authenticated','intent_sha256':j.digest(intent.encode()),'candidate_sha256':candidate_sha256,
        'edge_resumed_sha256':exposed.proof_sha256,'offhost_receipt_sha256':j.digest(raw),'receipt':asdict(authenticated),'activation':False,'restore_verified':False})
    private._write(stage,'offhost-authenticated.json',proof8);require(retain(proof8)==j.digest(proof8) and private._read(stage,'offhost-authenticated.json')==proof8,'idle off-host receipt retention differs')
    require(_offhost(intent,candidate,candidate_sha256,authenticated,expected_authenticated_sha256,int(private._now().timestamp()))==raw and ledger._guard(intent,pending=True)==value,'idle off-host evidence changed')
    p8=ledger.advance(intent,phase='offhost_authenticated',expected_previous_sha256=exposed.phase_sha256,proof_sha256=j.digest(proof8),observed_at=private._now())
    outside=_live(**args,expected_phase=p8);resume._candidate(intent,candidate,candidate_sha256)
    proof9=private._canonical({'version':1,'kind':'real-idle-backup-complete','intent_sha256':j.digest(intent.encode()),'candidate_sha256':candidate_sha256,
        'base_backup_id':candidate.backup_id,'offhost_authenticated_sha256':j.digest(proof8),'phase8_sha256':p8,'outside':asdict(outside),'activation':False,'restore_verified':False,'backup_authenticated':True})
    private._write(stage,'operation-complete.json',proof9);require(retain(proof9)==j.digest(proof9) and private._read(stage,'operation-complete.json')==proof9 and
        private._read(stage,'offhost-authenticated.json')==proof8,'idle completion independent retention differs')
    _live(**args,expected_phase=p8);require(_offhost(intent,candidate,candidate_sha256,authenticated,expected_authenticated_sha256,int(private._now().timestamp()))==raw,'idle authenticated files changed before completion')
    p9=ledger.advance(intent,phase='complete',expected_previous_sha256=p8,proof_sha256=j.digest(proof9),observed_at=private._now())
    _remove_exact_guard(intent,value,p9,proof9)
    return Completed(candidate.backup_id,j.digest(proof9),p9)
