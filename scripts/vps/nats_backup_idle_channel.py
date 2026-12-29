"""Bounded idle backup RPC over the existing independent pinned SSH channel.

Only fixed observations, retained receipts, exact encrypted transfer and the
terminal authenticated result cross the channel. The off-host age identity
and dedicated credentials remain on the independent observer's computer.
"""
from dataclasses import asdict
import base64,os
from pathlib import Path
from scripts.vps import (cnpg_nats_observer_channel as rpc,nats_backup_idle_store as store,
    nats_backup_idle_observer as observer,nats_backup_idle_artifacts as artifacts,nats_backup_idle_authenticate as auth,
    nats_backup_idle_complete as complete,nats_backup_idle_journal as ledger,nats_quiesce as q,nats_quiesce_k3s as k)

require=ledger.require
j,private=ledger.j,ledger.private
METHODS={'baseline','fence','retain','gateway','outside','offhost','finish'}
MAX_NEGATIVES=160
MAX_OUTSIDE=16


def _result(value):
    require(type(value) is dict and set(value)==set(complete.Completed.__dataclass_fields__) and value['activation'] is value['restore_verified'] is False and
        value['backup_authenticated'] is True and all(type(value[n]) is str and j.SHA.fullmatch(value[n]) for n in ('proof_sha256','phase_sha256')),'idle terminal result differs');artifacts.base.receipt.timestamp(value['backup_id'])


def _read(value,probe_id,pod_uid):
    require(type(value) is dict and set(value)==set(observer.Read.__dataclass_fields__) and value['probe_id']==probe_id and value['pod_uid']==pod_uid and
        value['tls_validated'] is True and type(value['ready_http']) is int and value['ready_http']==200 and value['new_message_sent'] is False,'idle read-only TLS response differs')
    return observer.Read(**{**value,'observed_at':rpc._timestamp(value['observed_at'])})


class Client(rpc.Client):
    METHODS=METHODS
    def call(self,method,payload):
        if method!='offhost':return super().call(method,payload)
        # Off-host copies and full age authentication can take longer than a
        # narrow TLS RPC. Still one bounded response, never reconnect/retry.
        require(not self.broken,'idle channel unavailable');self.seq+=1
        try:
            self.channel.send({'version':1,'session':self.session,'seq':self.seq,'method':method,'payload':payload});v=self.channel.receive(timeout=900)
            require(set(v)=={'version','session','seq','ok','payload'} and type(v['version']) is int and v['version']==1 and v['session']==self.session and
                type(v['seq']) is int and v['seq']==self.seq and type(v['ok']) is bool,'idle offhost response identity differs')
        except Exception:self.broken=True;raise
        require(v['ok'] is True,'independent idle authentication failed');return v['payload']
    def retain(self,raw):
        require(type(raw) is bytes and 0<len(raw)<=private.MAX_BYTES,'exact bounded idle evidence required')
        v=self.call('retain',{'raw':base64.b64encode(raw).decode('ascii')});require(v=={'sha256':j.digest(raw)},'independent idle retained digest differs');return v['sha256']
    def direct_reader(self,pod):
        require(type(pod) is q.PodIdentity,'exact idle Gateway Pod required');return _read(self.call('gateway',asdict(pod)),self.probe,pod.uid)
    def outside_read(self,pod_uids):
        require(type(pod_uids) is tuple,'exact idle Gateway UID set required');return _read(self.call('outside',{'pod_uids':list(pod_uids)}),self.probe,None)
    def offhost_authenticate(self,pin,intent,fence_sha256,media_phase_sha256):
        require(type(pin) is artifacts.Pin and type(intent) is ledger.Intent and pin.intent_sha256==j.digest(intent.encode()),'exact idle artifact source intent required')
        v=self.call('offhost',{'pin':asdict(pin),'fence_sha256':fence_sha256,'media_phase_sha256':media_phase_sha256});require(type(v) is dict and set(v)=={'receipt','sha256'} and type(v['receipt']) is dict and
            set(v['receipt'])==set(auth.Authenticated.__dataclass_fields__) and j.digest(private._canonical(v['receipt']))==v['sha256'],'independent idle offhost receipt digest differs')
        return auth.Authenticated(**v['receipt']),v['sha256']
    def finish(self,result):
        require(type(result) is complete.Completed,'exact idle completed result required');value=asdict(result);_result(value)
        require(self.call('finish',value)=={'proof_sha256':result.proof_sha256},'independent idle completion differs')


class Server(rpc.Server):
    METHODS=METHODS
    def __init__(self,channel,*,pin,probe,credentials,evidence,ssh,parent,identity):
        require(type(channel) is rpc.Channel and type(pin) is store.Pin and type(probe) is observer.IdleProbe and type(credentials) is observer.probe.Credentials and
            type(evidence) is store.Store and evidence.pin==pin and type(ssh) is artifacts.source.t.PinnedSsh and ssh.user=='root' and probe.probe_id==pin.probe_id and
            asdict(probe._probe.challenge)==pin.challenge,'exact independent idle session/observer/root SSH required')
        self.channel,self.session,self.pin,self.observer,self.credentials,self.store,self.ssh=channel,pin.session,pin,probe,credentials,evidence,ssh
        self.parent,self.identity=Path(parent),Path(identity);fd=artifacts.framed._directory(self.parent,source_side=False);os.close(fd)
        with artifacts.framed.meta._open_private(self.identity):pass
        self.seq=0;self.baseline_attempted=False;self.positive=None;self.negative=None;self.direct=[];self.outside=None;self.negatives=0;self.outsides=0;self.offhost_attempted=False;self.authenticated=None;self.finished=False;self.terminal=None
    def _gateway_pods(self):
        docs=self.store.docs;require(store.KINDS[8] in docs,'idle applications not independently recovered');rows=store._apps(docs[store.KINDS[8]]['applications'],self.store.intent)
        gw=next(x for x in rows if x.name=='gateway');require(2<=gw.replicas<=j.MAX_REPLICAS,'idle exact Gateways required');return gw.pods
    def _dispatch(self,method,data):
        require(type(data) is dict,'invalid idle observer payload');d=self.store.digests;docs=self.store.docs;n=store.KINDS
        if method=='baseline':
            require(data=={} and not self.baseline_attempted and self.positive is None and not d,'idle positive baseline already requested');self.baseline_attempted=True;self.positive=self.observer.prepare(self.credentials);return asdict(self.positive)
        if method=='fence':
            require(data=={} and self.positive is not None and n[2] in d and self.negatives<MAX_NEGATIVES,'unexpected idle fence request')
            self.negatives+=1;self.negative=self.observer.observe_fence();return asdict(self.negative)
        if method=='retain':
            require(set(data)=={'raw'} and type(data['raw']) is str,'invalid idle retained raw payload');raw=base64.b64decode(data['raw'],validate=True)
            require(base64.b64encode(raw).decode('ascii')==data['raw'],'noncanonical idle retained base64')
            return {'sha256':self.store.retain(raw,positive=self.positive,negative=self.negative,direct_reads=self.direct,outside=self.outside,authenticated=self.authenticated)}
        if method=='gateway':
            pods=self._gateway_pods();require(set(data)=={'name','uid'} and n[9] not in d and len(self.direct)<len(pods) and (data['name'],data['uid'])==pods[len(self.direct)],'unexpected idle direct Gateway identity/order')
            pod=q.PodIdentity(**data);read=observer.read_gateway(ssh=self.ssh,cluster_uid=self.pin.cluster_uid,observer=self.observer,pod=pod,credentials=self.credentials if not self.direct else None)
            value=asdict(read);self.direct.append(value);return value
        if method=='outside':
            pods=self._gateway_pods();require(set(data)=={'pod_uids'} and n[9] in d and self.outsides<MAX_OUTSIDE and data['pod_uids']==[uid for _,uid in pods] and len(self.direct)==len(pods),'unexpected idle public TLS request')
            self.outsides+=1;self.outside=asdict(self.observer.confirm_external(tuple(data['pod_uids'])));return self.outside
        if method=='offhost':
            require(set(data)=={'pin','fence_sha256','media_phase_sha256'} and n[10] in d and not self.offhost_attempted,'unexpected or repeated idle offhost request')
            self.offhost_attempted=True;pin=artifacts.Pin(**data['pin']);i=self.store.intent;c=docs[n[6]]
            require((pin.operation_id,pin.intent_sha256,pin.candidate_sha256,pin.exposed_sha256,pin.backup_id,pin.manifest_sha256,pin.checkpoint_ciphertext_sha256,pin.code_sha256)==
                (i.operation_id,d[n[0]],d[n[6]],d[n[10]],c['base_backup_id'],c['base_manifest_sha256'],c['checkpoint_ciphertext_sha256'],self.pin.code_sha256) and
                data['fence_sha256']==d[n[3]] and type(data['media_phase_sha256']) is str and j.SHA.fullmatch(data['media_phase_sha256']),'idle transfer differs from independently retained receipts')
            phase=ledger.STATE/('nats-idle-backup-'+i.operation_id)/ledger._phase_name(3)
            require(self.ssh.read(['sha256sum','--',str(phase)])==data['media_phase_sha256']+'  '+str(phase)+'\n','idle remote media phase differs')
            stage=artifacts.transfer(ssh=self.ssh,pin=pin,parent=self.parent)
            self.authenticated=auth.authenticate(directory=stage,identity=self.identity,intent=i,expected_candidate_sha256=pin.candidate_sha256,
                fence_sha256=data['fence_sha256'],media_phase_sha256=data['media_phase_sha256'])
            raw=private._canonical(asdict(self.authenticated));fd=artifacts.framed._directory(stage,source_side=False)
            try:
                out=os.open('offhost-authentication.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
                try:
                    with os.fdopen(out,'wb',closefd=False) as stream:stream.write(raw);stream.flush();os.fsync(out)
                finally:os.close(out)
                os.fsync(fd)
            finally:os.close(fd)
            return {'receipt':asdict(self.authenticated),'sha256':j.digest(raw)}
        require(method=='finish','unknown idle source message');_result(data)
        require(self.store.verify_complete()==data['proof_sha256'] and docs[n[6]]['base_backup_id']==data['backup_id'] and self.authenticated is not None,'idle terminal source result differs from independent evidence')
        self.finished=True;self.terminal=data;return {'proof_sha256':data['proof_sha256']}
