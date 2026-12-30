"""Independent planned-fence session: a separate tightly scoped RPC channel."""
from dataclasses import asdict,dataclass
import base64
import copy
import json
import os
from pathlib import Path

from scripts.vps import (cnpg_nats_real_post_fence as f,cnpg_nats_observer_channel as rpc,
                         cnpg_nats_source_entry as source)

t,m,j,private=rpc.t,rpc.m,rpc.j,rpc.private
require=t.require
METHODS={'prior-external','confirm-accepted','fence','retain','finish'}
KINDS=('real-post-fence-attempt','real-post-fence-proof')
RESULT_KEYS={'status','attempt_sha256','proof_sha256','activation','backup_verified','restore_verified','data_rollback'}


@dataclass(frozen=True)
class Pin:
    source_pin:source.Pin
    session:str
    candidate_sha256:str
    intent_sha256:str
    start_sha256:str
    external_sha256:str

    def __post_init__(self):
        require(type(self.source_pin) is source.Pin and self.session!=self.source_pin.session and
                all(m.identity.matches(j.SHA,getattr(self,k)) for k in
                    ('session','candidate_sha256','intent_sha256','start_sha256','external_sha256')),
                'separate independently pinned planned fence session required')

    def encode(self):return private._canonical(asdict(self))

    @classmethod
    def decode(cls,raw):
        require(type(raw) is bytes and 0<len(raw)<=8192,'bounded planned fence pin required')
        value=source.k.strict_json(raw)
        require(type(value) is dict and set(value)==set(cls.__dataclass_fields__),'planned fence pin schema differs')
        value['source_pin']=source.Pin.decode(private._canonical(value['source_pin']))
        result=cls(**value);require(result.encode()==raw,'planned fence pin must be canonical');return result


def prior_store(directory,pin):
    s=pin.source_pin
    store=t.EvidenceStore(directory,cluster_uid=s.cluster_uid,probe_id=s.probe_id,
             challenge_sha256=f.e._challenge(f.e.Challenge(**s.challenge)),source_pins={
             'runtime_identity_sha256':s.runtime_sha256,'paired_sha256':s.paired_sha256,
             'journal_sha256':s.journal_sha256,'edge_identity_sha256':s.edge_sha256},
             retained_candidate_sha256=pin.candidate_sha256)
    require(store.digests==dict(zip(t.KINDS,(pin.intent_sha256,pin.start_sha256,pin.external_sha256,pin.candidate_sha256),strict=True)),
            'prior independently retained acceptance chain differs')
    return store


class Store(t.EvidenceStore):
    """New two-file durable store; the prior acceptance store is read-only."""
    def __init__(self,directory,*,pin,prior):
        require(type(pin) is Pin and type(prior) is t.EvidenceStore and prior.sealed and
                prior.verify_complete()==pin.candidate_sha256 and prior.directory!=Path(directory),
                'independent prior accepted candidate required')
        self.pin,self.prior=pin,prior
        super().__init__(directory,cluster_uid=pin.source_pin.cluster_uid,probe_id=pin.source_pin.probe_id,
                         challenge_sha256=f.e._challenge(f.e.Challenge(**pin.source_pin.challenge)))

    @classmethod
    def reopen(cls,directory,*,pin,prior,attempt_sha256,proof_sha256):
        require(type(pin) is Pin and type(prior) is t.EvidenceStore and prior.sealed and
                prior.verify_complete()==pin.candidate_sha256 and prior.directory!=Path(directory) and
                all(m.identity.matches(j.SHA,x) for x in (attempt_sha256,proof_sha256)),
                'exact independent planned fence terminal and attempt pins required')
        self=object.__new__(cls);self.pin,self.prior=pin,prior
        self.directory=Path(directory);self.cluster_uid=pin.source_pin.cluster_uid;self.probe_id=pin.source_pin.probe_id
        self.challenge_sha256=f.e._challenge(f.e.Challenge(**pin.source_pin.challenge));self.sealed=True;self.digests={}
        fd=self._open_dir()
        try:
            info=os.fstat(fd);self.identity=(info.st_dev,info.st_ino)
            require(set(os.listdir(fd))=={k+'.json' for k in KINDS},'exact retained planned fence directory required')
            for kind,digest in zip(KINDS,(attempt_sha256,proof_sha256),strict=True):
                raw=self._read(fd,kind+'.json');require(j.digest(raw)==digest,'retained planned fence pin differs')
                self._validate_post(kind,raw);self.digests[kind]=digest
        finally:os.close(fd)
        require(self.verify_complete()=={'attempt_sha256':attempt_sha256,'proof_sha256':proof_sha256},
                'independent planned fence receipts changed')
        return self

    def _validate_post(self,kind,raw):
        p=self.pin;s=p.source_pin
        require(self.prior.verify_complete()==p.candidate_sha256,'prior independent candidate changed')
        doc=f.pair._document(raw,j.digest(raw),f.ATTEMPT_KEYS if kind==KINDS[0] else f.PROOF_KEYS)
        require(type(doc['version']) is int and doc['version']==1 and doc['scope']==m.SCOPE and
                doc['cluster_uid']==s.cluster_uid and doc['candidate_sha256']==p.candidate_sha256 and
                doc['activation'] is doc['data_rollback'] is False,'planned fence receipt differs from pin')
        prior_start=json.loads(self.prior.read_complete('real-source-edge-start'))
        prior_intent=json.loads(self.prior.read_complete('real-source-intent'))
        first=prior_start['request']['body'];uid=first[0]['value']
        zero=first[2]['value']
        require(m.identity.matches(j.UID,uid) and type(zero) is dict and
                type(zero.get('replicas')) is int and zero['replicas']==0,'prior exact source start request differs')
        f.e.transport._shape(f.e.op.Request(**prior_start['request']),f.e.edge.PATH,uid,zero,1)
        if kind==KINDS[0]:
            require(doc['kind']=='real-source-planned-post-fence-attempt' and
                    doc['intent_sha256']==p.intent_sha256 and doc['start_sha256']==p.start_sha256 and
                    doc['external_sha256']==p.external_sha256 and doc['challenge_sha256']==self.challenge_sha256,
                    'planned fence attempt chain differs')
            require(type(doc['request']) is dict and set(doc['request'])==set(f.e.op.Request.__dataclass_fields__),
                    'planned fence request schema differs')
            spec=copy.deepcopy(first[2]['value']);spec['replicas']=1
            f.e.transport._shape(f.e.op.Request(**doc['request']),f.e.edge.PATH,uid,spec,0)
        else:
            require(doc['kind']=='real-source-planned-post-fence-proof' and doc['attempt_sha256']==self.digests[KINDS[0]] and
                    doc['backup_verified'] is doc['restore_verified'] is False,'planned fence proof chain differs')
            v=doc['fence']
            require(type(v) is dict and set(v)==set(f.e.edge.FenceReceipt.__dataclass_fields__) and
                    v['scope']==m.SCOPE and v['probe_id']==s.probe_id and v['edge_uid']==uid and
                    v['identity_sha256']==s.edge_sha256 and v['services_sha256']==prior_intent['edge_services_sha256'] and
                    isinstance(v['edge_rv'],str) and f.e.op.RV.fullmatch(v['edge_rv']),'planned fence exact source identity differs')
        return doc

    def retain(self,kind,raw):
        require(not self.sealed and len(self.digests)<len(KINDS) and kind==KINDS[len(self.digests)],'unexpected or repeated planned fence retention')
        self._validate_post(kind,raw);fd=self._open_dir();name=kind+'.json'
        try:
            for k,digest in self.digests.items():require(j.digest(self._read(fd,k+'.json'))==digest,'previous planned fence receipt changed')
            item=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            try:
                with os.fdopen(item,'wb',closefd=False) as handle:handle.write(raw);handle.flush();os.fsync(item)
            finally:os.close(item)
            os.fsync(fd);require(self._read(fd,name)==raw,'independently retained planned fence bytes differ')
            self.digests[kind]=j.digest(raw);return self.digests[kind]
        finally:os.close(fd)

    def verify_complete(self):
        require(tuple(self.digests)==KINDS and self.prior.verify_complete()==self.pin.candidate_sha256,
                'independently retained planned fence chain incomplete')
        fd=self._open_dir()
        try:
            require(set(os.listdir(fd))=={k+'.json' for k in KINDS},'planned fence receipt directory differs')
            for kind,digest in self.digests.items():require(j.digest(self._read(fd,kind+'.json'))==digest,'retained planned fence receipt changed')
            return dict(attempt_sha256=self.digests[KINDS[0]],proof_sha256=self.digests[KINDS[1]])
        finally:os.close(fd)


def _bytes(payload):
    require(type(payload) is str,'expected canonical bounded receipt encoding')
    raw=base64.b64decode(payload,validate=True)
    require(0<len(raw)<=private.MAX_BYTES and base64.b64encode(raw).decode('ascii')==payload,'invalid bounded receipt encoding')
    return raw


class Client(rpc.Client):
    METHODS=METHODS
    def prior_external(self,expected):
        v=self.call('prior-external',{})
        require(type(v) is dict and set(v)=={'raw'},'independent prior external receipt missing')
        raw=_bytes(v['raw']);require(j.digest(raw)==expected,'prior external receipt differs from pin');return raw
    def positive(self):
        v=self.call('confirm-accepted',{})
        require(type(v) is dict and set(v)==set(f.e.ExternalAcceptance.__dataclass_fields__) and v['probe_id']==self.probe,
                'independent accepted-data observation differs')
        v['observed_at']=rpc._timestamp(v['observed_at']);return f.e.ExternalAcceptance(**v)
    def retain(self,kind,raw):
        require(kind in KINDS and type(raw) is bytes and 0<len(raw)<=private.MAX_BYTES,'exact planned fence receipt required')
        ans=self.call('retain',{'kind':kind,'raw':base64.b64encode(raw).decode('ascii')})
        require(ans=={'sha256':j.digest(raw)},'independent planned fence retention differs');return ans['sha256']
    def finish(self,result):
        _result(result)
        require(self.call('finish',result)=={k:result[k] for k in ('attempt_sha256','proof_sha256')},'planned fence completion differs')


def _result(result):
    require(type(result) is dict and set(result)==RESULT_KEYS and result['status']=='real-source-planned-post-fence' and
            result['activation'] is result['backup_verified'] is result['restore_verified'] is result['data_rollback'] is False and
            all(m.identity.matches(j.SHA,result[k]) for k in ('attempt_sha256','proof_sha256')),'source planned fence completion differs')


class Server(rpc.Server):
    METHODS=METHODS
    STORE_TYPE=Store
    def __init__(self,channel,*,pin,observer,credentials,store,ssh):
        require(type(pin) is Pin and type(store) is Store and store.pin==pin,'exact planned fence session required')
        super().__init__(channel,session=pin.session,observer=observer,credentials=credentials,store=store,ssh=ssh)
        self.prior_sent=False;self.positive=None;self.negatives=[];self.negative_requests=0
    def _dispatch(self,method,data):
        require(type(data) is dict,'invalid planned fence payload')
        if method=='prior-external':
            require(not self.prior_sent and data=={},'prior external receipt already requested')
            self.prior_sent=True
            return {'raw':base64.b64encode(self.store.prior.read_complete('real-source-external-acceptance')).decode('ascii')}
        if method=='confirm-accepted':
            require(self.prior_sent and self.positive is None and data=={},'positive observation already requested or missing prior receipt')
            self.positive=False # do not retry failed fresh observation
            actual=self.observer.confirm_accepted(self.credentials);require(type(actual) is f.e.ExternalAcceptance,'positive observation differs')
            self.positive=asdict(actual);return self.positive
        if method=='fence':
            require(KINDS[0] in self.store.digests and self.negative_requests<2 and data=={},'unexpected negative observation request')
            self.negative_requests+=1
            actual=self.observer.observe_fence();require(type(actual) is m.OutsideFence and actual.reachable is False,'external fence not confirmed')
            self.negatives.append(asdict(actual));return self.negatives[-1]
        if method=='retain':
            require(set(data)=={'kind','raw'} and data['kind'] in KINDS,'unexpected independent retention')
            raw=_bytes(data['raw']);doc=json.loads(raw,object_pairs_hook=m.identity._pairs)
            if data['kind']==KINDS[0]:
                require(self.positive and rpc._frame(doc.get('positive'))==rpc._frame(self.positive),'planned fence positive proof differs from actual read')
            else:
                require(len(self.negatives)==1 and type(doc.get('fence')) is dict and
                        rpc._frame({k:doc['fence'][k] for k in ('probe_id','observed_at')})==
                        rpc._frame({k:self.negatives[0][k] for k in ('probe_id','observed_at')}),
                        'planned fence proof differs from actual negative observation')
            return {'sha256':self.store.retain(data['kind'],raw)}
        require(method=='finish' and len(self.negatives)==2,'planned fence completion before second negative observation')
        _result(data);verified=self.store.verify_complete()
        require(verified=={k:data[k] for k in verified},'source planned fence completion differs from independent bytes')
        self.finished=True;return verified
