"""Independent observer-owned append-only receipt store for the idle RPC.

Only the exact successful phase sequence, or one explicit containment branch,
is accepted. Network observations and off-host authentication are supplied by
the independent observer, not by the untrusted source's claimed receipt.
"""
from dataclasses import asdict,dataclass
import os
from pathlib import Path
from scripts.vps import (nats_backup_idle_artifacts as artifacts,nats_backup_idle_authenticate as auth,nats_backup_idle_journal as ledger,
    nats_backup_idle_edge as edge,nats_backup_idle_observer as observer,nats_quiesce_k3s as k,siem_bundle_verify as safe)

require=ledger.require
j,private=ledger.j,ledger.private
KINDS=('real-idle-backup-intent','real-idle-edge-baseline','real-idle-edge-fence-attempt','real-idle-edge-fenced','real-idle-applications-stop-attempt',
       'real-idle-applications-stopped','real-idle-backup-candidate','real-idle-applications-resume-attempt','real-idle-applications-resumed','real-idle-edge-reopen-attempt',
       'real-idle-edge-resumed','real-idle-offhost-authenticated','real-idle-backup-complete')
CONTAIN=('real-idle-edge-containment-attempt','real-idle-edge-contained')

COMMON={'version','kind','intent_sha256','activation'}
DATA={'database_sha256','runtime_identity_sha256','tls_identity_sha256','media_identity','broker_inventory_sha256'}
SCHEMAS={KINDS[1]:COMMON|{'spec','services_sha256','probe_id','observed_at'},KINDS[2]:COMMON|{'baseline_sha256','request'},
 KINDS[3]:COMMON|{'attempt_sha256','edge_uid','edge_rv','outside'},KINDS[4]:COMMON|{'fence_sha256','originals','media_identity'},
 KINDS[5]:COMMON|{'attempt_sha256','fence_sha256','producer_evidence','final_auth_evidence','checkpoint','backup_verified'},KINDS[6]:auth.CANDIDATE_KEYS,
 KINDS[7]:COMMON|DATA|{'candidate_sha256','phase_sha256','fence_sha256'},KINDS[8]:COMMON|DATA|{'attempt_sha256','candidate_sha256','applications','backup_verified'},
 KINDS[9]:COMMON|{'resume_sha256','fence_sha256','challenge_sha256','direct_reads','request'},KINDS[10]:COMMON|{'attempt_sha256','resume_sha256','edge_uid','edge_rv','outside','backup_verified'},
 KINDS[11]:COMMON|{'candidate_sha256','edge_resumed_sha256','offhost_receipt_sha256','receipt','restore_verified'},
 KINDS[12]:COMMON|{'candidate_sha256','base_backup_id','offhost_authenticated_sha256','phase8_sha256','outside','restore_verified','backup_authenticated'},
 CONTAIN[0]:{'version','kind','reopen_sha256','request','activation'},CONTAIN[1]:{'version','kind','attempt_sha256','outside','activation'}}

@dataclass(frozen=True)
class Pin:
    session:str
    probe_id:str
    cluster_uid:str
    deployed_commit:str
    combined_sha256:str
    code_sha256:str
    challenge:dict

    def __post_init__(self):
        require(all(type(s) is str and j.SHA.fullmatch(s) for s in (self.session,self.probe_id,self.combined_sha256,self.code_sha256)) and
            type(self.cluster_uid) is str and j.UID.fullmatch(self.cluster_uid) and type(self.deployed_commit) is str and j.COMMIT.fullmatch(self.deployed_commit) and
            type(self.challenge) is dict and set(self.challenge)==set(edge.real.Challenge.__dataclass_fields__) and all(type(s) is str and j.SHA.fullmatch(s) for s in self.challenge.values()) and
            self.challenge['old_message_sha256']!=self.challenge['new_message_sha256'],'exact independent idle session/runtime/challenge pins required')
    def encode(self):return private._canonical(asdict(self))
    @classmethod
    def decode(cls,raw):
        require(type(raw) is bytes and 0<len(raw)<=4096,'invalid idle RPC pin size');obj=k.strict_json(raw)
        require(type(obj) is dict and set(obj)==set(cls.__dataclass_fields__),'idle RPC pin schema differs');pin=cls(**obj);require(pin.encode()==raw,'noncanonical idle RPC pin');return pin


def _apps(rows,intent):
    require(type(rows) is list and len(rows)==len(j.DEPLOYMENTS),'idle received application inventory incomplete')
    result=tuple(j.DeploymentIdentity(**{**d,'pods':tuple(tuple(p) for p in d['pods'])}) for d in rows)
    old={x.uid for x in intent.deployments}|{p[1] for x in intent.deployments for p in x.pods};new=set()
    require(tuple((x.name,x.uid,x.replicas) for x in result)==tuple((x.name,x.uid,x.replicas) for x in intent.deployments),'idle original controller or replica count differs')
    for x in result:
        pods={p[1] for p in x.pods};require(len(pods)==x.replicas and not pods&(old|new),'idle new application Pod identity differs');new.update(pods)
    return result


class Store:
    def __init__(self,directory,pin):
        require(type(pin) is Pin,'exact independent idle store pin required');self.pin=Pin.decode(pin.encode());self.directory=Path(directory);self.docs={};self.digests={};self.failed=False;self.intent=None
        fd=self._open();
        try:require(not os.listdir(fd),'independent idle store must be empty');info=os.fstat(fd);self.identity=(info.st_dev,info.st_ino)
        finally:os.close(fd)

    def _open(self):
        require(self.directory.is_absolute() and self.directory.resolve()==self.directory,'exact private independent idle directory required')
        fd=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            info=os.fstat(fd);safe._owned_private(info,directory=True)
            if hasattr(self,'identity'):require((info.st_dev,info.st_ino)==self.identity,'idle store directory replaced')
            return fd
        except BaseException:os.close(fd);raise

    def _check(self,fd):
        require(set(os.listdir(fd))=={x+'.json' for x in self.digests},'independent idle store file set differs')
        for kind,sha in self.digests.items():
            with safe._open_private(kind+'.json',directory_fd=fd) as f:raw=f.read(private.MAX_BYTES+1)
            require(j.digest(raw)==sha and private._canonical(self.docs[kind])==raw,'independent idle receipt changed')

    def _validate(self,raw,*,positive,negative,direct_reads,outside,authenticated):
        require(type(raw) is bytes and 0<len(raw)<=private.MAX_BYTES,'bounded idle retained receipt required');doc=k.strict_json(raw)
        require(type(doc) is dict and private._canonical(doc)==raw and type(doc.get('version')) is int and doc['version']==1 and doc.get('activation') is False,'noncanonical idle retained receipt')
        kind=doc.get('kind');expected=KINDS[len(self.digests)] if len(self.digests)<len(KINDS) and not self.failed else None
        if kind in CONTAIN:
            count=sum(x in self.digests for x in CONTAIN)
            require(KINDS[9] in self.digests and KINDS[-1] not in self.digests and count<len(CONTAIN) and kind==CONTAIN[count],'unexpected idle containment branch')
        else:require(kind==expected,'unexpected idle evidence sequence')
        d=self.digests;docs=self.docs;p=self.pin
        if kind==KINDS[0]:
            intent=artifacts._intent(raw);require(type(positive) is edge.real.m.OutsideFence and positive.probe_id==p.probe_id and positive.reachable is True and
                (intent.cluster_uid,intent.deployed_commit,intent.combined_sha256)==(p.cluster_uid,p.deployed_commit,p.combined_sha256),'idle intent differs from independent real runtime pins');return kind,doc,intent
        i=self.intent;require(i is not None and kind in SCHEMAS and set(doc)==SCHEMAS[kind],'independent idle intent or exact receipt schema missing')
        if kind in KINDS[1:]:require(doc.get('intent_sha256')==d[KINDS[0]],'idle receipt belongs to a different intent')
        if kind==KINDS[1]:
            require(doc.get('probe_id')==p.probe_id and doc.get('observed_at')==positive.observed_at.isoformat() and j.digest(private._canonical(doc.get('spec')))==i.edge_spec_sha256 and
                type(doc.get('services_sha256')) is str and j.SHA.fullmatch(doc['services_sha256']),'idle baseline differs from independent positive TLS')
        elif kind==KINDS[2]:
            require(doc.get('baseline_sha256')==d[KINDS[1]] and doc.get('request')==asdict(edge.real._request(i.edge_uid,i.edge_resource_version,docs[KINDS[1]]['spec'],0)),'idle initial exact fence request differs')
        elif kind==KINDS[3]:
            require(doc.get('attempt_sha256')==d[KINDS[2]] and doc.get('edge_uid')==i.edge_uid and type(negative) is edge.real.m.OutsideFence and negative.reachable is False and
                private._canonical(doc.get('outside'))==private._canonical(asdict(negative)),'idle fence differs from independent negative TLS')
        elif kind==KINDS[4]:
            require(doc.get('fence_sha256')==d[KINDS[3]] and private._canonical(doc.get('originals'))==private._canonical([asdict(x) for x in i.deployments]) and type(doc.get('media_identity')) is dict and set(doc['media_identity'])==set(artifacts.base.media.media.Identity.__dataclass_fields__),'idle producer stop attempt differs')
        elif kind==KINDS[5]:
            require(doc.get('attempt_sha256')==d[KINDS[4]] and doc.get('fence_sha256')==d[KINDS[3]] and doc.get('backup_verified') is False,'idle stopped proof binding differs')
            pe=doc['producer_evidence'];fe=doc['final_auth_evidence'];require(pe['backup_authorized'] is pe['provider_ready_verified'] is fe['backup_authorized'] is fe['provider_ready_verified'] is False,'idle source claimed provider/backup readiness')
            require(tuple((x['name'],x['uid'],x['replicas'],tuple(sorted((pod['name'],pod['uid']) for pod in x['original_pods']))) for x in pe['original_targets'])==
                tuple((x.name,x.uid,x.replicas,x.pods) for x in i.deployments) and fe['runtime_exit']['exit_code']==0,'idle stopped original identities or exit differs')
        elif kind==KINDS[6]:
            auth._document(raw,auth.CANDIDATE_KEYS);require(all(auth._sha(doc[n]) for n in ('base_manifest_sha256','checkpoint_sha256','checkpoint_ciphertext_sha256')),'idle candidate digests differ');artifacts.base.receipt.timestamp(doc['base_backup_id'])
        elif kind==KINDS[7]:require(doc.get('candidate_sha256')==d[KINDS[6]] and doc.get('fence_sha256')==d[KINDS[3]],'idle resume attempt differs')
        elif kind==KINDS[8]:
            require(doc.get('candidate_sha256')==d[KINDS[6]] and doc.get('attempt_sha256')==d[KINDS[7]] and doc.get('backup_verified') is False,'idle exact resume receipt differs');_apps(doc.get('applications'),i)
            require(all(doc.get(n)==docs[KINDS[7]].get(n) for n in ('database_sha256','runtime_identity_sha256','tls_identity_sha256','broker_inventory_sha256','media_identity')),'idle resumed data differs from before')
        elif kind==KINDS[9]:
            require(doc.get('resume_sha256')==d[KINDS[8]] and doc.get('fence_sha256')==d[KINDS[3]] and doc.get('challenge_sha256')==j.digest(private._canonical(p.challenge)) and
                private._canonical(doc.get('direct_reads'))==private._canonical(direct_reads) and len(direct_reads)>=2,'idle reopen direct TLS receipts differ')
            gw=next(x for x in _apps(docs[KINDS[8]]['applications'],i) if x.name=='gateway')
            require(tuple(r.get('pod_uid') for r in direct_reads)==tuple(uid for _,uid in gw.pods) and all(type(r) is dict and r.get('probe_id')==p.probe_id and r.get('tls_validated') is True and type(r.get('ready_http')) is int and r['ready_http']==200 and r.get('new_message_sent') is False and r.get('old_message_sha256')==p.challenge['old_message_sha256'] and r.get('attachment_sha256')==p.challenge['attachment_sha256'] for r in direct_reads),'idle direct reads not exact original recovered Gateway set')
            spec=dict(docs[KINDS[1]]['spec'],replicas=0);require(doc['request']==asdict(edge.real._request(i.edge_uid,docs[KINDS[3]]['edge_rv'],spec,1)),'idle reopen CAS differs')
        elif kind==KINDS[10]:
            require(doc.get('attempt_sha256')==d[KINDS[9]] and doc.get('resume_sha256')==d[KINDS[8]] and doc.get('edge_uid')==i.edge_uid and doc.get('backup_verified') is False and
                outside is not None and private._canonical(doc.get('outside'))==private._canonical(outside),'idle exposed proof differs from independent TLS')
        elif kind==KINDS[11]:
            require(type(authenticated) is auth.Authenticated and doc.get('candidate_sha256')==d[KINDS[6]] and doc.get('edge_resumed_sha256')==d[KINDS[10]] and
                doc.get('offhost_receipt_sha256')==j.digest(private._canonical(asdict(authenticated))) and private._canonical(doc.get('receipt'))==private._canonical(asdict(authenticated)) and doc.get('restore_verified') is False,'idle source offhost receipt differs from actual independent authentication')
        elif kind==KINDS[12]:
            require(doc.get('candidate_sha256')==d[KINDS[6]] and doc.get('base_backup_id')==docs[KINDS[6]]['base_backup_id'] and doc.get('offhost_authenticated_sha256')==d[KINDS[11]] and
                doc.get('backup_authenticated') is True and doc.get('restore_verified') is False and outside is not None and private._canonical(doc.get('outside'))==private._canonical(outside),'idle completion differs from exact retained evidence')
        elif kind==CONTAIN[0]:
            require(doc.get('reopen_sha256')==d[KINDS[9]],'idle containment does not bind reopen attempt');req=doc['request']['body'];spec=docs[KINDS[1]]['spec'];require(edge.real._request(i.edge_uid,req[1]['value'],spec,0).body==req,'idle containment CAS differs')
        elif kind==CONTAIN[1]:require(doc.get('attempt_sha256')==d[CONTAIN[0]] and type(negative) is edge.real.m.OutsideFence and negative.reachable is False and private._canonical(doc.get('outside'))==private._canonical(asdict(negative)),'idle containment not independently observed')
        return kind,doc,None

    def retain(self,raw,**observations):
        kind,doc,intent=self._validate(raw,**observations);fd=self._open()
        try:
            self._check(fd);f=os.open(kind+'.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
            try:
                with os.fdopen(f,'wb',closefd=False) as out:out.write(raw);out.flush();os.fsync(f)
            finally:os.close(f)
            os.fsync(fd);self.docs[kind]=doc;self.digests[kind]=j.digest(raw);self._check(fd)
            if intent is not None:self.intent=intent
            if kind in CONTAIN:self.failed=True
            return self.digests[kind]
        finally:os.close(fd)

    def verify_complete(self):
        require(not self.failed and tuple(self.digests)==KINDS,'idle independently retained operation incomplete');fd=self._open()
        try:self._check(fd);return self.digests[KINDS[-1]]
        finally:os.close(fd)
