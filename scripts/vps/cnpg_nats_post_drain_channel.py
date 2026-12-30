"""Independent, separately pinned real post-drain receipt and artifact callbacks."""
from dataclasses import asdict,dataclass
import base64
import os
from pathlib import Path

from scripts.vps import (cnpg_nats_post_fence_channel as prior,cnpg_nats_real_post_drain as drain,
    cnpg_nats_post_drain_artifacts as artifacts)

rpc,t,m,j,private,source=prior.rpc,prior.t,prior.m,prior.j,prior.private,prior.source
require=t.require
METHODS={'prior-external','fence','retain','base','checkpoint','finish'}
KINDS=('real-post-drain-attempt','real-post-authenticated-backup-candidate')
ATTEMPT_KEYS={'version','kind','scope','cluster_uid','runtime_identity_sha256','candidate_sha256','fence_attempt_sha256',
              'fence_proof_sha256','operation_id','applications','activation','data_rollback'}
CANDIDATE_KEYS={'version','kind','scope','cluster_uid','runtime_identity_sha256','candidate_sha256','fence_proof_sha256',
                'operation_id','activation','restore_verified','data_rollback'}|artifacts.COMPANION_KEYS
RESULT_KEYS={'status','candidate_sha256','backup_id','checkpoint_sha256','applications_resumed','activation','restore_verified','data_rollback'}
MAX_NEGATIVES=128
COMPLETION_NAME='real-post-drain-completion.json'
COMPLETION_KEYS={'version','kind','scope','cluster_uid','operation_id','journal_sha256','fence_proof_sha256',
                 'drain_attempt_sha256','source_exit_verified','source_hashes_verified','artifacts_verified','result'}


@dataclass(frozen=True)
class Pin:
    fence_pin:prior.Pin
    session:str
    operation_id:str
    fence_attempt_sha256:str
    fence_proof_sha256:str

    def __post_init__(self):
        require(type(self.fence_pin) is prior.Pin and self.session not in (self.fence_pin.session,self.fence_pin.source_pin.session) and
                all(m.identity.matches(j.SHA,x) for x in (self.session,self.fence_attempt_sha256,self.fence_proof_sha256)),
                'separate independently pinned real drain session required')
        drain.activation._require_operation_id(self.operation_id)

    def encode(self):return private._canonical(asdict(self))

    @classmethod
    def decode(cls,raw):
        require(type(raw) is bytes and 0<len(raw)<=12288,'bounded real drain pin required')
        obj=source.k.strict_json(raw);require(type(obj) is dict and set(obj)==set(cls.__dataclass_fields__),'real drain pin schema differs')
        obj['fence_pin']=prior.Pin.decode(private._canonical(obj['fence_pin']))
        pin=cls(**obj);require(pin.encode()==raw,'real drain pin must be canonical');return pin


def _previous(pin,store):
    require(type(pin) is Pin and type(store) is prior.Store and store.sealed and store.pin==pin.fence_pin and
            store.verify_complete()=={'attempt_sha256':pin.fence_attempt_sha256,'proof_sha256':pin.fence_proof_sha256},
            'exact independent planned fence chain required')


def _result(result):
    require(type(result) is dict and set(result)==RESULT_KEYS and result['status']=='real-source-post-authenticated-backup-candidate' and
            result['applications_resumed'] is True and result['activation'] is result['restore_verified'] is result['data_rollback'] is False and
            all(m.identity.matches(j.SHA,result[x]) for x in ('candidate_sha256','checkpoint_sha256')),
            'real post-drain source completion differs')
    artifacts.receipt.timestamp(result['backup_id'])


class Store(t.EvidenceStore):
    def __init__(self,directory,*,pin,fenced,journal):
        _previous(pin,fenced);s=pin.fence_pin.source_pin
        require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and j.digest(journal.encode())==s.journal_sha256 and
                journal.identity.cluster_uid==s.cluster_uid and Path(directory) not in (fenced.directory,fenced.prior.directory),
                'independently retained staged real drain journal and separate directory required')
        self.pin,self.fenced,self.journal=pin,fenced,journal
        super().__init__(directory,cluster_uid=s.cluster_uid,probe_id=s.probe_id,challenge_sha256=fenced.challenge_sha256)
        self.docs={};self.completion_sha=None

    def _validate_drain(self,kind,raw):
        _previous(self.pin,self.fenced);p=self.pin;old=p.fence_pin;s=old.source_pin
        obj=drain.fence.pair._document(raw,j.digest(raw),ATTEMPT_KEYS if kind==KINDS[0] else CANDIDATE_KEYS)
        require(type(obj['version']) is int and obj['version']==1 and obj['scope']==m.SCOPE and obj['cluster_uid']==s.cluster_uid and
                obj['runtime_identity_sha256']==s.runtime_sha256 and obj['candidate_sha256']==old.candidate_sha256 and
                obj['fence_proof_sha256']==p.fence_proof_sha256 and obj['operation_id']==p.operation_id and
                obj['activation'] is obj['data_rollback'] is False,'real drain receipt scope or chain differs')
        if kind==KINDS[0]:
            require(obj['kind']=='real-source-post-drain-attempt' and obj['fence_attempt_sha256']==p.fence_attempt_sha256 and
                    type(obj['applications']) is list and len(obj['applications'])==len(j.DEPLOYMENTS),'real drain attempt differs')
            states=[]
            for x in obj['applications']:
                require(type(x) is dict and set(x)==set(m.q.DeploymentState.__dataclass_fields__) and type(x['pods']) is list and
                        all(type(pod) is dict and set(pod)==set(m.q.PodIdentity.__dataclass_fields__) for pod in x['pods']),
                        'real drain application inventory schema differs')
                state=m.q.DeploymentState(**{**x,'pods':tuple(m.q.PodIdentity(**pod) for pod in x['pods'])})
                require(state==m.q._validate_deployment_state(state,state.name) and
                        all(m.identity.matches(j.UID,pod.uid) and m.identity.matches(j.VOLUME,pod.name) for pod in state.pods),
                        'real drain application Pod identities differ')
                states.append(state)
            require(len({pod.name for state in states for pod in state.pods})==sum(state.replicas for state in states) and
                    tuple(states)==m.runtime.require_apps_ready(self.journal,states),'real drain accepted applications differ')
        else:
            require(obj['kind']=='real-source-post-authenticated-backup-candidate' and obj['restore_verified'] is False and
                    obj['drain_attempt_sha256']==self.digests[KINDS[0]] and obj['journal_sha256']==s.journal_sha256 and
                    all(m.identity.matches(j.SHA,obj[x]) for x in ('manifest_sha256','base_receipt_sha256','checkpoint_sha256','ciphertext_sha256')) and
                    type(obj['archive_bytes']) is int and 0<obj['archive_bytes']<=artifacts.MAX_ARCHIVE and
                    type(obj['ciphertext_bytes']) is int and 0<obj['ciphertext_bytes']<=artifacts.envelope.MAX_CIPHER_BYTES,
                    'real authenticated candidate differs from retained drain')
            artifacts.receipt.timestamp(obj['backup_id'])
        return obj

    def retain(self,kind,raw):
        require(not self.sealed and len(self.digests)<len(KINDS) and kind==KINDS[len(self.digests)],'unexpected real drain retention')
        obj=self._validate_drain(kind,raw);fd=self._open_dir();name=kind+'.json'
        try:
            for key,digest in self.digests.items():require(j.digest(self._read(fd,key+'.json'))==digest,'retained drain receipt changed')
            f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            try:
                with os.fdopen(f,'wb',closefd=False) as out:out.write(raw);out.flush();os.fsync(f)
            finally:os.close(f)
            os.fsync(fd);require(self._read(fd,name)==raw,'independent drain receipt differs')
            self.docs[kind]=obj;self.digests[kind]=j.digest(raw);return self.digests[kind]
        finally:os.close(fd)

    def _completion(self,result):
        p=self.pin;s=p.fence_pin.source_pin
        _result(result);obj=self.docs[KINDS[1]]
        require(result['candidate_sha256']==self.digests[KINDS[1]] and result['backup_id']==obj['backup_id'] and
                result['checkpoint_sha256']==obj['checkpoint_sha256'],'terminal result differs from authenticated candidate')
        return {'version':1,'kind':'independent-real-post-drain-completion','scope':m.SCOPE,'cluster_uid':s.cluster_uid,
                'operation_id':p.operation_id,'journal_sha256':s.journal_sha256,'fence_proof_sha256':p.fence_proof_sha256,
                'drain_attempt_sha256':self.digests[KINDS[0]],'source_exit_verified':True,'source_hashes_verified':True,
                'artifacts_verified':True,'result':result}

    def _seal_completion(self,result):
        """Called by the independent launcher only after all post-exit checks."""
        require(not self.sealed and self.completion_sha is None,'completed real drain is immutable')
        self.verify_complete();raw=private._canonical(self._completion(result));fd=self._open_dir()
        try:
            for k,digest in self.digests.items():require(j.digest(self._read(fd,k+'.json'))==digest,'retained drain evidence changed before terminal write')
            item=os.open(COMPLETION_NAME,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            try:
                with os.fdopen(item,'wb',closefd=False) as out:out.write(raw);out.flush();os.fsync(item)
            finally:os.close(item)
            os.fsync(fd);require(self._read(fd,COMPLETION_NAME)==raw,'independent terminal receipt differs')
            self.completion_sha=j.digest(raw);self.sealed=True
        finally:os.close(fd)
        self.verify_complete();return self.completion_sha

    @classmethod
    def reopen(cls,directory,*,pin,fenced,journal,completion_sha256):
        """No source call and no mutable state; authenticate terminal bytes first."""
        _previous(pin,fenced);s=pin.fence_pin.source_pin
        require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and j.digest(journal.encode())==s.journal_sha256 and
                journal.identity.cluster_uid==s.cluster_uid and Path(directory) not in (fenced.directory,fenced.prior.directory) and
                m.identity.matches(j.SHA,completion_sha256),'exact independent terminal digest and journal required')
        self=object.__new__(cls);self.pin,self.fenced,self.journal=pin,fenced,journal
        self.directory=Path(directory);self.cluster_uid=s.cluster_uid;self.probe_id=s.probe_id;self.challenge_sha256=fenced.challenge_sha256
        self.sealed=True;self.digests={};self.docs={};self.completion_sha=completion_sha256;fd=self._open_dir()
        try:
            info=os.fstat(fd);self.identity=(info.st_dev,info.st_ino)
            require(set(os.listdir(fd))=={k+'.json' for k in KINDS}|{COMPLETION_NAME},'exact completed independent drain directory required')
            terminal=drain.fence.pair._document(self._read(fd,COMPLETION_NAME),completion_sha256,COMPLETION_KEYS)
            _result(terminal['result'])
            for kind,digest in zip(KINDS,(terminal['drain_attempt_sha256'],terminal['result']['candidate_sha256']),strict=True):
                raw=self._read(fd,kind+'.json');require(j.digest(raw)==digest,'terminal drain component digest differs')
                self.docs[kind]=self._validate_drain(kind,raw);self.digests[kind]=digest
            require(private._canonical(self._completion(terminal['result']))==private._canonical(terminal),'independent terminal drain scope or proof differs')
        finally:os.close(fd)
        self.verify_complete();return self

    def verify_complete(self):
        _previous(self.pin,self.fenced);require(tuple(self.digests)==KINDS,'independent drain chain incomplete')
        fd=self._open_dir()
        try:
            names={k+'.json' for k in KINDS}|({COMPLETION_NAME} if self.completion_sha is not None else set())
            require(set(os.listdir(fd))==names,'independent drain receipt directory differs')
            for kind,digest in self.digests.items():
                raw=self._read(fd,kind+'.json');require(j.digest(raw)==digest and self._validate_drain(kind,raw)==self.docs[kind],
                        'retained independent drain candidate changed')
            if self.completion_sha is not None:
                terminal=drain.fence.pair._document(self._read(fd,COMPLETION_NAME),self.completion_sha,COMPLETION_KEYS)
                require(private._canonical(self._completion(terminal['result']))==private._canonical(terminal),'retained terminal completion differs')
            obj=self.docs[KINDS[1]]
            return {'candidate_sha256':self.digests[KINDS[1]],'backup_id':obj['backup_id'],'checkpoint_sha256':obj['checkpoint_sha256']}
        finally:os.close(fd)


class Client(prior.Client):
    METHODS=METHODS
    def call(self,method,payload):
        if method not in ('base','checkpoint','finish') and not (method=='retain' and type(payload) is dict and payload.get('kind')==KINDS[1]):
            return super().call(method,payload)
        require(not self.broken,'observer channel unavailable')
        self.seq+=1
        try:
            self.channel.send({'version':1,'session':self.session,'seq':self.seq,'method':method,'payload':payload})
            v=self.channel.receive(timeout=900)
            require(set(v)=={'version','session','seq','ok','payload'} and type(v['version']) is int and v['version']==1 and
                    v['session']==self.session and type(v['seq']) is int and v['seq']==self.seq and type(v['ok']) is bool,
                    'artifact callback response sequence differs')
        except Exception:self.broken=True;raise
        require(v['ok'] is True,'independent artifact authentication failed');return v['payload']
    def retain(self,kind,raw):
        require(kind in KINDS and type(raw) is bytes and 0<len(raw)<=private.MAX_BYTES,'exact bounded real drain evidence required')
        v=self.call('retain',{'kind':kind,'raw':base64.b64encode(raw).decode('ascii')})
        require(v=={'sha256':j.digest(raw)},'independent drain digest differs');return v['sha256']
    def base(self,pin):
        v=self.call('base',pin)
        require(type(v) is dict and set(v)=={'receipt'} and type(v['receipt']) is str and
                0<len(v['receipt'].encode())<=artifacts.receipt.MAX_RECEIPT_BYTES,'invalid independent base receipt')
        return v['receipt']
    def checkpoint(self,pin,text):
        v=self.call('checkpoint',{'pin':pin,'receipt':text})
        require(type(v) is dict and set(v)==set(artifacts.envelope.AuthenticatedCheckpoint.__dataclass_fields__),
                'invalid independent checkpoint receipt')
        return artifacts.envelope.AuthenticatedCheckpoint(**v)
    def finish(self,result):
        _result(result);require(self.call('finish',result)=={k:result[k] for k in ('candidate_sha256','backup_id','checkpoint_sha256')},
                                'independent drain terminal acknowledgement differs')


class Server(rpc.Server):
    METHODS=METHODS;STORE_TYPE=Store
    def __init__(self,channel,*,pin,observer,credentials,store,ssh,artifact_directory,age_identity,key_fingerprint,age_binary='age'):
        require(type(pin) is Pin and type(store) is Store and store.pin==pin,'exact independent drain session required')
        super().__init__(channel,session=pin.session,observer=observer,credentials=credentials,store=store,ssh=ssh)
        require(Path(artifact_directory) not in (store.directory,store.fenced.directory,store.fenced.prior.directory),
                'separate independent artifact directory required')
        self.artifact_directory,self.age_identity,self.age_binary=artifact_directory,age_identity,age_binary
        self.key_fingerprint=key_fingerprint
        self.prior_sent=False;self.negatives=0;self.base_pin=None;self.base_text=None;self.checkpoint_pin=None;self.auth=None
    def _dispatch(self,method,data):
        require(type(data) is dict,'invalid real drain payload');p=self.store.pin;s=p.fence_pin.source_pin
        if method=='prior-external':
            require(not self.prior_sent and data=={},'external evidence already read')
            self.prior_sent=True
            return {'raw':base64.b64encode(self.store.fenced.prior.read_complete('real-source-external-acceptance')).decode('ascii')}
        if method=='fence':
            require(self.prior_sent and self.negatives<MAX_NEGATIVES and data=={},'unexpected independent drain fence observation')
            self.negatives+=1;actual=self.observer.observe_fence()
            require(type(actual) is m.OutsideFence and actual.probe_id==s.probe_id and actual.reachable is False,
                    'latest independent drain fence is not negative')
            return asdict(actual)
        if method=='retain':
            require(set(data)=={'kind','raw'} and data['kind'] in KINDS and self.negatives>=2,'unexpected independent drain retention')
            raw=prior._bytes(data['raw']);kind=data['kind'];obj=self.store._validate_drain(kind,raw)
            if kind==KINDS[1]:
                require(self.auth is not None and self.checkpoint_pin is not None and self.base_text is not None and
                        all(obj[x]==v for x,v in self.checkpoint_pin.items()),'candidate differs from independently authenticated artifacts')
                self.auth.verify_complete(self.checkpoint_pin,self.base_text)
            digest=self.store.retain(kind,raw)
            if kind==KINDS[0]:
                self.auth=artifacts.Authenticator(ssh=self.ssh,operation_id=p.operation_id,drain_attempt_sha256=digest,
                        code_sha256=s.code_sha256,journal=self.store.journal,parent=self.artifact_directory,
                        identity=self.age_identity,age_binary=self.age_binary)
                require(self.auth.key_fingerprint==self.key_fingerprint,'independent age identity changed after preflight')
            return {'sha256':digest}
        if method=='base':
            require(self.auth is not None and self.base_pin is None and set(data)==artifacts.BASE_KEYS,'unexpected base authentication')
            self.base_pin=dict(data);self.base_text=self.auth.base(data);return {'receipt':self.base_text}
        if method=='checkpoint':
            require(self.base_text is not None and self.checkpoint_pin is None and set(data)=={'pin','receipt'} and
                    type(data['pin']) is dict and data['receipt']==self.base_text,'unexpected companion authentication')
            result=self.auth.checkpoint(data['pin'],data['receipt']);self.checkpoint_pin=dict(data['pin']);return asdict(result)
        require(method=='finish' and self.auth is not None and self.checkpoint_pin is not None,'unexpected drain completion')
        _result(data);verified=self.store.verify_complete()
        require(verified=={k:data[k] for k in verified},'source drain completion differs from independent candidate')
        self.auth.verify_complete(self.checkpoint_pin,self.base_text);self.finished=True;return verified
