"""Bounded structured RPC over a preauthenticated point-to-point SSH session.

The independent observer launches the reviewed source process over pinned SSH
and exclusively owns the channel endpoints. The source receives only typed
probe/retention receipts, never credentials. The caller must independently
pin this session nonce and probe identity; there is no network listener, no
arbitrary RPC command, no reconnect/retry or fallback.
"""
from dataclasses import asdict
from datetime import datetime
import base64
import json
import os
import select
import struct
import time

from scripts.vps import cnpg_nats_observer_transport as t

m,j,c,private=t.m,t.j,t.c,t.private
MAX_FRAME=2*private.MAX_BYTES+4096
TIMEOUT=90
METHODS={'baseline','fence','retain','accept','gateway','finish'}
RESULT_KEYS={'status','candidate_sha256','activation','restore_verified','backup_verified'}


def require(ok,message):t.require(ok,message)

def _frame(obj):
    raw=private.locked.canonical(private.source._primitive(obj))+b'\n'
    require(len(raw)<=MAX_FRAME,'observer frame exceeds bound');return raw


class Channel:
    def __init__(self,read_fd,write_fd):
        require(type(read_fd) is int and type(write_fd) is int and read_fd>=0 and write_fd>=0,'dedicated channel FDs required')
        self.r,self.w=read_fd,write_fd
        os.set_blocking(self.r,False);os.set_blocking(self.w,False)

    def _read(self,n,end):
        out=bytearray()
        while len(out)<n:
            remaining=end-time.monotonic();require(remaining>0,'observer channel deadline exceeded')
            ready,_,_=select.select([self.r],[],[],remaining);require(bool(ready),'observer channel deadline exceeded')
            try:block=os.read(self.r,min(65536,n-len(out)))
            except BlockingIOError:continue
            require(bool(block),'observer channel closed');out.extend(block)
        return bytes(out)

    def receive(self,*,timeout=TIMEOUT):
        require(type(timeout) in (int,float) and 0<timeout<=900,'invalid bounded observer response timeout')
        end=time.monotonic()+timeout
        n=struct.unpack('!I',self._read(4,end))[0];require(0<n<=MAX_FRAME,'observer channel frame exceeds bound')
        raw=self._read(n,end)
        try:obj=json.loads(raw,object_pairs_hook=m.identity._pairs)
        except (ValueError,TypeError):raise t.probe.ProbeError('invalid observer channel frame') from None
        require(type(obj) is dict and _frame(obj)==raw,'observer channel frame is not canonical')
        return obj

    def send(self,obj):
        raw=_frame(obj);require(len(raw)<=MAX_FRAME,'observer message exceeds bound')
        data=memoryview(struct.pack('!I',len(raw))+raw);end=time.monotonic()+TIMEOUT
        while data:
            remaining=end-time.monotonic();require(remaining>0,'observer channel deadline exceeded')
            _,ready,_=select.select([],[self.w],[],remaining);require(bool(ready),'observer channel deadline exceeded')
            try:n=os.write(self.w,data[:4096])
            except BlockingIOError:continue
            require(n>0,'observer channel closed');data=data[n:]


def _timestamp(value):
    try:stamp=datetime.fromisoformat(value)
    except (ValueError,TypeError):raise t.probe.ProbeError('invalid observer timestamp') from None
    require(stamp.tzinfo is not None,'observer timestamp lacks timezone');return stamp


class Client:
    """Source-side adapter. Each request is unique; never retry a failed send."""
    METHODS=METHODS
    def __init__(self,channel,*,session,probe_id):
        require(type(channel) is Channel and all(m.identity.matches(j.SHA,x) for x in (session,probe_id)),
                'pinned observer session and probe required')
        self.channel,self.session,self.probe=channel,session,probe_id;self.seq=0;self.broken=False

    def call(self,method,payload):
        require(not self.broken and method in self.METHODS,'observer channel unavailable or method invalid')
        self.seq+=1
        try:
            self.channel.send({'version':1,'session':self.session,'seq':self.seq,'method':method,'payload':payload})
            value=self.channel.receive()
            require(set(value)=={'version','session','seq','ok','payload'} and type(value['version']) is int and value['version']==1 and
                value['session']==self.session and type(value['seq']) is int and value['seq']==self.seq and
                type(value['ok']) is bool,'observer response sequence or identity differs')
        except Exception:
            self.broken=True;raise
        require(value['ok'] is True,'independent observer operation failed')
        return value['payload']

    def _fence(self,method):
        v=self.call(method,{})
        require(type(v) is dict and set(v)=={'probe_id','observed_at','reachable'} and v['probe_id']==self.probe and
                type(v['reachable']) is bool,'observer fence response differs')
        return m.OutsideFence(v['probe_id'],_timestamp(v['observed_at']),v['reachable'])
    def baseline(self):return self._fence('baseline')
    def outside_observer(self):return self._fence('fence')
    def retain(self,kind,raw):
        require(kind in t.KINDS and type(raw) is bytes and 0<len(raw)<=private.MAX_BYTES,'exact bounded receipt required')
        v=self.call('retain',{'kind':kind,'raw':base64.b64encode(raw).decode('ascii')})
        require(type(v) is dict and set(v)=={'sha256'} and v['sha256']==j.digest(raw),'independent retained digest differs')
        return v['sha256']
    def outside_acceptance(self):
        v=self.call('accept',{})
        require(type(v) is dict and set(v)=={'probe_id','observed_at','tls_validated','ready_http','old_message_sha256',
                'attachment_sha256','new_message_sha256'} and v['probe_id']==self.probe,'independent acceptance response differs')
        v['observed_at']=_timestamp(v['observed_at']);return c.e.ExternalAcceptance(**v)
    def gateway_reader(self,pod):
        require(type(pod) is m.q.PodIdentity,'exact Gateway requested')
        v=self.call('gateway',asdict(pod))
        require(type(v) is dict and set(v)=={'pod_uid','observed_at','ready_http','restored_message_sha256',
                'restored_attachment_sha256','new_message_sha256'} and v['pod_uid']==pod.uid,'direct Gateway response differs')
        v['observed_at']=_timestamp(v['observed_at']);return m.pair.GatewayRead(**v)

    def finish(self,result):
        require(type(result) is dict and set(result)==RESULT_KEYS and
                result['status']=='real-source-cutover-accepted-candidate' and
                m.identity.matches(j.SHA,result['candidate_sha256']) and
                result['activation'] is result['restore_verified'] is result['backup_verified'] is False,
                'source acceptance candidate completion differs')
        value=self.call('finish',result)
        require(value=={'candidate_sha256':result['candidate_sha256']},'observer completion acknowledgement differs')


class Server:
    """Independent observer adapter: credentials and SSH trust stay here."""
    METHODS=METHODS
    STORE_TYPE=t.EvidenceStore
    def __init__(self,channel,*,session,observer,credentials,store,ssh):
        require(type(channel) is Channel and m.identity.matches(j.SHA,session) and type(observer) is t.probe.Probe and
                type(credentials) is t.probe.Credentials and type(store) is self.STORE_TYPE and type(ssh) is t.PinnedSsh and
                store.probe_id==observer.probe_id and store.challenge_sha256==c.e._challenge(observer.challenge),
                'pinned observer session, durable directory and canary required')
        self.channel,self.session,self.observer,self.credentials,self.store,self.ssh=channel,session,observer,credentials,store,ssh
        self.seq=0;self.baseline_requested=False;self.accept_requested=False;self.actual_external=None;self.actual_reads=[]
        self.finished=False

    def _dispatch(self,method,data):
        require(type(data) is dict,'invalid observer payload')
        if method=='finish':
            require(set(data)==RESULT_KEYS and data['status']=='real-source-cutover-accepted-candidate' and
                    data['activation'] is data['restore_verified'] is data['backup_verified'] is False and
                    data['candidate_sha256']==self.store.verify_complete(),
                    'source completion does not bind retained candidate')
            self.finished=True
            return {'candidate_sha256':data['candidate_sha256']}
        if method in ('baseline','fence','accept'):
            require(data=={},'unexpected observer payload')
            if method=='baseline':
                require(not self.baseline_requested,'baseline already attempted');self.baseline_requested=True
                return asdict(self.observer.prepare(self.credentials))
            if method=='fence':return asdict(self.observer.observe_fence())
            require(not self.accept_requested and 'real-source-edge-start' in self.store.digests,'start not retained or acceptance already attempted')
            self.accept_requested=True;self.actual_external=asdict(self.observer.accept(self.credentials));return self.actual_external
        if method=='retain':
            require(set(data)=={'kind','raw'} and data['kind'] in t.KINDS and type(data['raw']) is str,'invalid retained payload')
            raw=base64.b64decode(data['raw'],validate=True)
            require(base64.b64encode(raw).decode('ascii')==data['raw'],'noncanonical retained payload')
            doc=json.loads(raw,object_pairs_hook=m.identity._pairs)
            if data['kind']=='real-source-edge-start':require(self.observer._fenced,'actual independent negative fence missing')
            if data['kind']=='real-source-external-acceptance':
                require(self.actual_external is not None and _frame(doc.get('proof'))==_frame(self.actual_external),
                        'source receipt differs from actual outside observation')
            if data['kind']=='real-source-cutover-candidate':
                require(self.actual_reads and _frame(doc.get('gateway_reads'))==_frame(self.actual_reads),
                        'source receipt differs from actual direct Gateway reads')
            return {'sha256':self.store.retain(data['kind'],raw)}
        require(method=='gateway' and set(data)=={'name','uid'},'unexpected direct Gateway request')
        pod=m.q.PodIdentity(**data)
        require('real-source-external-acceptance' in self.store.digests and
                all(x['pod_uid']!=pod.uid for x in self.actual_reads),'external proof not retained or Gateway already observed')
        value=asdict(t.read_gateway(ssh=self.ssh,cluster_uid=self.store.cluster_uid,
                      observer=self.observer,pod=pod))
        self.actual_reads.append(value);return value

    def serve_one(self):
        require(not self.finished,'observer channel completion already received')
        value=self.channel.receive()
        require(set(value)=={'version','session','seq','method','payload'} and type(value['version']) is int and value['version']==1 and
                value['session']==self.session and type(value['seq']) is int and value['seq']==self.seq+1 and
                value['method'] in self.METHODS,'observer request sequence, identity or method differs')
        self.seq=value['seq']
        try: payload=self._dispatch(value['method'],value['payload']);ok=True
        except Exception:payload={};ok=False # sanitized; later negative fence may still be necessary
        self.channel.send({'version':1,'session':self.session,'seq':self.seq,'ok':ok,'payload':payload})
        return ok
