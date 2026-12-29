"""Independent, separately pinned final real HTTPS exposure receipt protocol."""
from dataclasses import asdict,dataclass
from datetime import datetime
import base64
import os
from pathlib import Path

from scripts.vps import (cnpg_nats_real_final_exposure as final,
                         cnpg_nats_post_drain_channel as drain_rpc)

rpc,t,m,j,private,source=drain_rpc.rpc,drain_rpc.t,drain_rpc.m,drain_rpc.j,drain_rpc.private,drain_rpc.source
require=t.require
KINDS=('real-final-restored-source-proof','real-final-exposure-intent','real-final-exposure-start',
       'real-final-exposure-external-read','real-final-exposure-candidate')
DOCS=('external','completion','stage','replay','pair','gateway-reads')
METHODS={'restore-doc','fence','retain','confirm-accepted','gateway','finish'}
MAX_NEGATIVES=16
RESULT_KEYS={'status','candidate_sha256','restore_proof_sha256','activation','data_rollback'}


@dataclass(frozen=True)
class Pin:
    drain_pin:drain_rpc.Pin
    session:str
    drain_attempt_sha256:str
    backup_candidate_sha256:str
    completion_sha256:str
    stage_sha256:str
    replay_sha256:str
    new_pair_sha256:str
    gateway_reads_sha256:str
    recipient_uid:str
    new_message_sha256:str
    restore_proof_sha256:str

    def __post_init__(self):
        require(type(self.drain_pin) is drain_rpc.Pin and self.session not in (self.drain_pin.session,self.drain_pin.fence_pin.session,
                      self.drain_pin.fence_pin.source_pin.session) and m.identity.matches(j.UID,self.recipient_uid) and
                all(m.identity.matches(j.SHA,getattr(self,k)) for k in ('session','drain_attempt_sha256','backup_candidate_sha256',
                    'completion_sha256','stage_sha256','replay_sha256','new_pair_sha256','gateway_reads_sha256','new_message_sha256','restore_proof_sha256')),
                'exact independent final exposure session and fresh restore pins required')

    def encode(self):return private._canonical(asdict(self))

    @classmethod
    def decode(cls,raw):
        require(type(raw) is bytes and 0<len(raw)<=16384,'bounded final exposure pin required')
        obj=source.k.strict_json(raw);require(type(obj) is dict and set(obj)==set(cls.__dataclass_fields__),'final exposure pin schema differs')
        obj['drain_pin']=drain_rpc.Pin.decode(private._canonical(obj['drain_pin']));result=cls(**obj)
        require(result.encode()==raw,'final exposure pin must be canonical');return result

    def doc_hash(self,kind):
        return {'external':self.drain_pin.fence_pin.external_sha256,'completion':self.completion_sha256,'stage':self.stage_sha256,
                'replay':self.replay_sha256,'pair':self.new_pair_sha256,'gateway-reads':self.gateway_reads_sha256}[kind]


def _gateway_reads(raw):
    obj=source.k.strict_json(raw)
    require(type(obj) is list and 2<=len(obj)<=j.MAX_REPLICAS and private._canonical(obj)==raw,'bounded exact fresh Gateway list required')
    values=[]
    for value in obj:
        require(type(value) is dict and set(value)==set(final.c.pair.GatewayRead.__dataclass_fields__),'fresh Gateway observation schema differs')
        value={**value,'observed_at':rpc._timestamp(value['observed_at'])};values.append(final.c.pair.GatewayRead(**value))
    return tuple(values)


def _result(result):
    require(type(result) is dict and set(result)==RESULT_KEYS and result['status']=='real-source-final-exposure-candidate' and
            result['activation'] is result['data_rollback'] is False and all(m.identity.matches(j.SHA,result[x]) for x in ('candidate_sha256','restore_proof_sha256')),
            'final exposure completion differs')


class Inputs:
    """Independent real target evidence, original/drain store reopened read-only."""
    def __init__(self,*,pin,drained,record,journal,original_pair_raw,stage_raw,replay_raw,paired_raw,gateway_reads):
        require(type(pin) is Pin and type(drained) is drain_rpc.Store and drained.sealed and drained.pin==pin.drain_pin and
                drained.completion_sha==pin.completion_sha256 and type(record) is m.identity.RuntimeIdentity and type(journal) is j.Journal,
                'exact completed independent real drain and fresh restore evidence required')
        require(type(original_pair_raw) is bytes and j.digest(original_pair_raw)==pin.drain_pin.fence_pin.source_pin.paired_sha256,
                'independent original paired receipt required')
        self.pin,self.drained,self.record,self.journal=pin,drained,record,journal
        self._original_pair_raw=original_pair_raw
        self.docs={'stage':stage_raw,'replay':replay_raw,'pair':paired_raw,'gateway-reads':private._canonical([asdict(x) for x in gateway_reads])}
        require(_gateway_reads(self.docs['gateway-reads'])==gateway_reads,'typed fresh Gateway observations required')
        self.gateway_reads=gateway_reads;self.proof=self.verify()

    def _read_drain(self,name):
        fd=self.drained._open_dir()
        try:return self.drained._read(fd,name)
        finally:os.close(fd)

    def read(self,kind):
        require(kind in DOCS,'unknown final exposure input');self.drained.verify_complete()
        value=self.drained.fenced.prior.read_complete('real-source-external-acceptance') if kind=='external' else (
              self._read_drain(drain_rpc.COMPLETION_NAME) if kind=='completion' else self.docs[kind])
        require(type(value) is bytes and 0<len(value)<=private.MAX_BYTES and j.digest(value)==self.pin.doc_hash(kind),'independent final exposure input differs')
        return value

    def verify(self):
        p=self.pin;s=p.drain_pin.fence_pin.source_pin;terminal=self.drained.verify_complete()
        require(self.drained.digests[drain_rpc.KINDS[0]]==p.drain_attempt_sha256 and terminal['candidate_sha256']==p.backup_candidate_sha256 and
                j.digest(self.record.encode())==s.runtime_sha256 and j.digest(self.journal.encode())==s.journal_sha256,'independent final exposure source differs')
        self.read('external');self.read('gateway-reads')
        proof=final.v.verify(record=self.record,journal=self.journal,drain_pin=p.drain_pin,
                attempt_raw=self._read_drain(drain_rpc.KINDS[0]+'.json'),attempt_sha256=p.drain_attempt_sha256,
                candidate_raw=self._read_drain(drain_rpc.KINDS[1]+'.json'),candidate_sha256=p.backup_candidate_sha256,
                completion_raw=self.read('completion'),completion_sha256=p.completion_sha256,
                original_pair_raw=self._original_pair_raw,original_pair_sha256=s.paired_sha256,
                stage_raw=self.read('stage'),stage_sha256=p.stage_sha256,replay_raw=self.read('replay'),replay_sha256=p.replay_sha256,
                paired_raw=self.read('pair'),paired_sha256=p.new_pair_sha256,gateway_reads=self.gateway_reads,
                recipient_uid=p.recipient_uid,new_message_sha256=p.new_message_sha256,now=private._now())
        require(j.digest(proof)==p.restore_proof_sha256,'independent fresh restore proof differs');return proof



class Store(t.EvidenceStore):
    def __init__(self,directory,*,inputs):
        require(type(inputs) is Inputs and inputs.verify()==inputs.proof,'independent real final restore proof required')
        p=inputs.pin;s=p.drain_pin.fence_pin.source_pin
        require(Path(directory) not in (inputs.drained.directory,inputs.drained.fenced.directory,inputs.drained.fenced.prior.directory),
                'distinct final exposure evidence directory required')
        self.inputs,self.pin=inputs,p;self.docs={}
        super().__init__(directory,cluster_uid=s.cluster_uid,probe_id=s.probe_id,challenge_sha256=inputs.drained.fenced.challenge_sha256)

    def _validate_final(self,kind,raw):
        p=self.pin;s=p.drain_pin.fence_pin.source_pin;d=private._canonical
        require(self.inputs.verify()==self.inputs.proof and kind in KINDS,'independent real final restore input changed')
        doc=source.k.strict_json(raw)
        require(type(doc) is dict and d(doc)==raw,'noncanonical final exposure receipt')
        if kind==KINDS[0]:require(raw==self.inputs.proof,'final source restored proof differs from independent verification');return doc
        core={'version':1,'scope':m.SCOPE,'cluster_uid':s.cluster_uid,'activation':False}
        if kind==KINDS[1]:
            value={**core,'kind':'real-source-final-exposure-intent','runtime_identity_sha256':s.runtime_sha256,'operation_id':p.drain_pin.operation_id,
             'restore_proof_sha256':p.restore_proof_sha256,'backup_candidate_sha256':p.backup_candidate_sha256,'completion_sha256':p.completion_sha256,
             'probe_id':s.probe_id,'challenge_sha256':self.challenge_sha256,'data_rollback':False}
        elif kind==KINDS[2]:
            request=doc.get('request');require(type(request) is dict and set(request)==set(final.e.op.Request.__dataclass_fields__),'invalid final CAS request')
            start=source.k.strict_json(self.inputs.drained.fenced.prior.read_complete('real-source-edge-start'))['request']['body']
            uid,zero=start[0]['value'],start[2]['value']
            fd=self.inputs.drained.fenced._open_dir()
            try:proof=source.k.strict_json(self.inputs.drained.fenced._read(fd,drain_rpc.prior.KINDS[1]+'.json'))
            finally:os.close(fd)
            final.e.transport._shape(final.e.op.Request(**request),final.e.edge.PATH,uid,zero,1)
            require(request['body'][1]['value']==proof['fence']['edge_rv'],'final CAS version differs from planned zero edge')
            created=rpc._timestamp(doc.get('created_at'));require(created<=private._now(),'future final start timestamp')
            value={**core,'kind':'real-source-final-exposure-start','intent_sha256':self.digests[KINDS[1]],
                   'restore_proof_sha256':p.restore_proof_sha256,'created_at':created,'request':request,'data_rollback':False}
        elif kind==KINDS[3]:
            proof=doc.get('proof');require(type(proof) is dict and set(proof)==set(final.e.ExternalAcceptance.__dataclass_fields__) and
                  proof['probe_id']==s.probe_id and proof['tls_validated'] is True and type(proof['ready_http']) is int and proof['ready_http']==200 and
                  all(proof[k]==v for k,v in s.challenge.items()),'final independent accepted HTTPS proof differs')
            require(rpc._timestamp(proof['observed_at'])>rpc._timestamp(self.docs[KINDS[2]]['created_at']),'final outside receipt predates start')
            value={**core,'kind':'real-source-final-exposure-external-read','intent_sha256':self.digests[KINDS[1]],'start_sha256':self.digests[KINDS[2]],'proof':proof}
        else:
            reads=doc.get('gateway_reads');require(type(reads) is list and len(reads)==next(r.replicas for r in self.inputs.journal.identity.deployments if r.name=='gateway') and
                len(reads)>=2 and all(type(r) is dict and set(r)==set(final.c.pair.GatewayRead.__dataclass_fields__) and m.identity.matches(j.UID,r['pod_uid']) and
                    type(r['ready_http']) is int and r['ready_http']==200 and
                    (r['restored_message_sha256'],r['restored_attachment_sha256'],r['new_message_sha256'])==
                    (s.challenge['old_message_sha256'],s.challenge['attachment_sha256'],s.challenge['new_message_sha256']) for r in reads) and
                len({r['pod_uid'] for r in reads})==len(reads),'final exact Gateway restored data differs')
            value={**core,'kind':'real-source-final-exposure-candidate','runtime_identity_sha256':s.runtime_sha256,
                   'intent_sha256':self.digests[KINDS[1]],'start_sha256':self.digests[KINDS[2]],'restore_proof_sha256':p.restore_proof_sha256,
                   'external_sha256':self.digests[KINDS[3]],'gateway_reads':reads,'independent_restore_pair_verified':True,'data_rollback':False}
        require(d(value)==raw,'final exposure receipt differs from independent pins');return doc

    def retain(self,kind,raw):
        require(not self.sealed and len(self.digests)<len(KINDS) and kind==KINDS[len(self.digests)],'unexpected final exposure retention')
        doc=self._validate_final(kind,raw);fd=self._open_dir();name=kind+'.json'
        try:
            for k,digest in self.digests.items():require(j.digest(self._read(fd,k+'.json'))==digest,'previous final receipt changed')
            f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            try:
                with os.fdopen(f,'wb',closefd=False) as out:out.write(raw);out.flush();os.fsync(f)
            finally:os.close(f)
            os.fsync(fd);require(self._read(fd,name)==raw,'independent final receipt changed');self.docs[kind]=doc;self.digests[kind]=j.digest(raw);return self.digests[kind]
        finally:os.close(fd)

    def verify_complete(self):
        require(tuple(self.digests)==KINDS,'independent final exposure chain incomplete');fd=self._open_dir()
        try:
            require(set(os.listdir(fd))=={k+'.json' for k in KINDS},'final exposure directory differs')
            for k,digest in self.digests.items():
                raw=self._read(fd,k+'.json');require(j.digest(raw)==digest and self._validate_final(k,raw)==self.docs[k],'independent final evidence changed')
            return {'candidate_sha256':self.digests[KINDS[-1]],'restore_proof_sha256':self.digests[KINDS[0]]}
        finally:os.close(fd)


class Client(rpc.Client):
    METHODS=METHODS
    def document(self,kind,expected):
        v=self.call('restore-doc',{'kind':kind});require(type(v) is dict and set(v)=={'raw'},'missing bounded final input')
        raw=drain_rpc.prior._bytes(v['raw']);require(j.digest(raw)==expected,'independent final input digest differs');return raw
    def retain(self,kind,raw):
        require(kind in KINDS and type(raw) is bytes and 0<len(raw)<=private.MAX_BYTES,'exact bounded final exposure receipt required')
        ans=self.call('retain',{'kind':kind,'raw':base64.b64encode(raw).decode('ascii')});require(ans=={'sha256':j.digest(raw)},'independent final receipt digest differs');return ans['sha256']
    def confirm(self):
        ans=self.call('confirm-accepted',{});require(type(ans) is dict and set(ans)==set(final.e.ExternalAcceptance.__dataclass_fields__) and
            ans['probe_id']==self.probe,'independent final read differs')
        ans['observed_at']=rpc._timestamp(ans['observed_at']);return final.e.ExternalAcceptance(**ans)
    def finish(self,result):
        _result(result);require(self.call('finish',result)=={k:result[k] for k in ('candidate_sha256','restore_proof_sha256')},'independent final completion differs')


class Server(rpc.Server):
    METHODS=METHODS;STORE_TYPE=Store
    def __init__(self,channel,*,pin,observer,credentials,store,ssh):
        require(type(pin) is Pin and type(store) is Store and store.pin==pin,'exact final exposure session required')
        super().__init__(channel,session=pin.session,observer=observer,credentials=credentials,store=store,ssh=ssh)
        self.sent=[];self.negatives=0;self.positive=None;self.actual_reads=[]
    def _dispatch(self,method,data):
        require(type(data) is dict,'invalid final exposure payload')
        if method=='restore-doc':
            require(set(data)=={'kind'} and len(self.sent)<len(DOCS) and data['kind']==DOCS[len(self.sent)],'unexpected repeated final input request')
            raw=self.store.inputs.read(data['kind']);self.sent.append(data['kind']);return {'raw':base64.b64encode(raw).decode('ascii')}
        require(tuple(self.sent)==DOCS,'independent restore inputs not supplied')
        if method=='fence':
            require(data=={} and self.negatives<MAX_NEGATIVES,'unexpected final fence request');self.negatives+=1;result=self.observer.observe_fence()
            require(type(result) is m.OutsideFence and result.probe_id==self.store.probe_id and result.reachable is False,'final outside fence not confirmed');return asdict(result)
        if method=='confirm-accepted':
            require(data=={} and KINDS[2] in self.store.digests and self.positive is None and self.negatives>=2,'final source opening not independently bound')
            self.positive=False;result=self.observer.confirm_accepted(self.credentials,retain_for_gateway=True)
            require(type(result) is final.e.ExternalAcceptance,'final outside accepted data differs');self.positive=asdict(result);return self.positive
        if method=='gateway':
            require(set(data)=={'name','uid'} and KINDS[3] in self.store.digests and self.positive and
                    len(self.actual_reads)<next(r.replicas for r in self.store.inputs.journal.identity.deployments if r.name=='gateway') and
                    all(r['pod_uid']!=data['uid'] for r in self.actual_reads),'unexpected final direct Gateway request')
            pod=m.q.PodIdentity(**data);value=asdict(t.read_gateway(ssh=self.ssh,cluster_uid=self.store.cluster_uid,observer=self.observer,pod=pod));self.actual_reads.append(value);return value
        if method=='retain':
            require(set(data)=={'kind','raw'} and data['kind'] in KINDS and self.negatives>=1,'unexpected final evidence retention')
            raw=drain_rpc.prior._bytes(data['raw']);doc=source.k.strict_json(raw)
            if data['kind']==KINDS[3]:require(self.positive and private._canonical(doc.get('proof'))==private._canonical(self.positive),'final outside receipt differs from actual independent observation')
            if data['kind']==KINDS[4]:require(self.actual_reads and private._canonical(doc.get('gateway_reads'))==private._canonical(self.actual_reads),'final direct Gateway receipts differ from actual observations')
            return {'sha256':self.store.retain(data['kind'],raw)}
        require(method=='finish','unexpected final completion method');_result(data);verified=self.store.verify_complete()
        require(verified=={k:data[k] for k in verified},'final source completion differs from independent bytes');self.finished=True;return verified
