"""Independent append-only receipts for explicitly recovering an idle abort.

This store cannot accept a normal backup completion. The original independent
history remains immutable in its own directory; a separate supplied phase pin
must be derived by the independent caller from actual source phase readback.
"""
from dataclasses import asdict,dataclass
import os
from pathlib import Path
from scripts.vps import (nats_backup_idle_abort_observer as history,nats_backup_idle_abort_recover as recovery,nats_backup_idle_abort_media as abort_media,
    nats_backup_idle_store as store,nats_backup_idle_artifacts as artifacts,nats_backup_idle_edge as edge,
    nats_quiesce as q,nats_quiesce_read as read,nats_quiesce_stop as stop,nats_quiesce_k3s as k)

require=store.require
j,private=store.j,store.private
ATTEMPT='real-idle-abort-recovery-attempt'
MEDIA='real-idle-abort-media-resume-attempt'
APP='real-idle-abort-app-resume-attempt'
RECOVERED='real-idle-abort-applications-recovered'
COMMON={'version','kind','intent_sha256','activation'}


def _sha(x):return type(x) is str and j.SHA.fullmatch(x) is not None


@dataclass(frozen=True)
class AbortPin:
    original:history.RecoveryPin
    phase_count:int
    phase_sha256:str
    media_pause_sha256:str|None=None

    def __post_init__(self):
        require(type(self.original) is history.RecoveryPin and type(self.phase_count) is int and 1<=self.phase_count<=5 and _sha(self.phase_sha256) and
            (self.media_pause_sha256 is None if self.phase_count<3 else _sha(self.media_pause_sha256)), 'exact independently observed idle abort phase pin required')
        count=len(self.original.prefix)
        minimum,maximum={1:(4,6),2:(6,6),3:(6,6),4:(6,7),5:(7,9)}[self.phase_count]
        require(minimum<=count<=maximum,'original independent prefix cannot bind the pinned abort phase')

    def encode(self):return private._canonical({'original':k.strict_json(self.original.encode()),'phase_count':self.phase_count,'phase_sha256':self.phase_sha256,'media_pause_sha256':self.media_pause_sha256})

    @classmethod
    def decode(cls,raw):
        require(type(raw) is bytes and 0<len(raw)<=16384,'bounded idle abort pin required');obj=k.strict_json(raw)
        require(type(obj) is dict and set(obj)==set(cls.__dataclass_fields__),'idle abort pin schema differs')
        pin=cls(history.RecoveryPin.decode(private._canonical(obj['original'])),obj['phase_count'],obj['phase_sha256'],obj['media_pause_sha256'])
        require(pin.encode()==raw,'noncanonical independent idle abort pin');return pin


def _observed(rows,intent):
    require(type(rows) is list and len(rows)==len(j.DEPLOYMENTS),'abort observed app inventory incomplete')
    states={};seen={intent.cluster_uid,intent.edge_uid,*[d.uid for d in intent.deployments]};old={p[1]:d.name for d in intent.deployments for p in d.pods}
    for row,wanted in zip(rows,intent.deployments):
        require(type(row) is dict and set(row)==set(q.DeploymentState.__dataclass_fields__) and type(row['pods']) is list,'abort observed app schema differs')
        state=q.DeploymentState(**{**row,'pods':tuple(q.PodIdentity(**p) for p in row['pods'])});state=q._validate_deployment_state(state,wanted.name)
        require(state.uid==wanted.uid and state.replicas in (0,wanted.replicas) and all(j.UID.fullmatch(p.uid) and j.VOLUME.fullmatch(p.name) and
            p.uid not in seen and old.get(p.uid,wanted.name)==wanted.name for p in state.pods),'abort observed original controller or Pod differs')
        seen.update(p.uid for p in state.pods);states[wanted.name]=state
    return states


def _recovered(rows,intent,states):
    require(type(rows) is list and len(rows)==len(j.DEPLOYMENTS),'abort recovered app inventory incomplete')
    result=tuple(j.DeploymentIdentity(**{**d,'pods':tuple(tuple(p) for p in d['pods'])}) for d in rows)
    require(tuple((x.name,x.uid,x.replicas) for x in result)==tuple((x.name,x.uid,x.replicas) for x in intent.deployments),'abort original controller/count differs')
    seen={intent.cluster_uid,intent.edge_uid,*[x.uid for x in intent.deployments]};old={p[1] for x in intent.deployments for p in x.pods}
    for x in result:
        observed=states[x.name];uids={p[1] for p in x.pods}
        require(not seen&uids and (x.pods==tuple(sorted((p.name,p.uid) for p in observed.pods)) if observed.replicas else not old&uids),
            'abort recovered original running or new Pod differs');seen.update(uids)
    return result


class Store(store.Store):
    def __init__(self,directory,pin,original_directory):
        require(type(pin) is AbortPin,'independent idle abort pin required');self.abort_pin=AbortPin.decode(pin.encode());self.original_directory=Path(original_directory)
        info=self.original_directory.lstat();self.original_identity=(info.st_dev,info.st_ino)
        docs=self._original();history._history(self.abort_pin.original,docs);self.original_docs=docs
        super().__init__(directory,self.abort_pin.original.original);self.intent=artifacts._intent(docs[store.KINDS[0]])

    def _original(self):
        path=self.original_directory;require(path.is_absolute() and path.resolve()==path,'exact independent original evidence directory required')
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            info=os.fstat(fd);store.safe._owned_private(info,directory=True);require((info.st_dev,info.st_ino)==self.original_identity,'original independent evidence directory replaced')
            return history._read(fd,self.abort_pin.original)
        finally:os.close(fd)

    def _validate(self,raw,*,positive=None,negative=None,direct_reads=None,outside=None,authenticated=None):
        require(type(raw) is bytes and 0<len(raw)<=private.MAX_BYTES and authenticated is None and positive is None and direct_reads is None and outside is None,'only independent pre-exposure abort receipt allowed')
        doc=k.strict_json(raw);require(type(doc) is dict and private._canonical(doc)==raw and type(doc.get('version')) is int and doc.get('activation') is False and
            doc.get('intent_sha256')==dict(self.abort_pin.original.prefix)[store.KINDS[0]],'canonical original abort receipt required')
        require(self._original()==self.original_docs,'original independent abort prefix changed')
        require(type(negative) is edge.real.m.OutsideFence and negative.probe_id==self.pin.probe_id and negative.reachable is False,'independent current original fence required')
        q._require_fresh(negative.observed_at,private._now(),'independent abort fence',code='invalid_idle_backup_journal')
        kind=doc.get('kind');d=self.digests;p=self.abort_pin;fence=dict(p.original.prefix)[store.KINDS[3]];i=self.intent
        if kind==ATTEMPT:
            require(not d and doc['version']==1 and set(doc)==COMMON|{'phase_sha256','fence_sha256','reviewed_apps_sha256','observed','backup_authenticated'} and doc['phase_sha256']==p.phase_sha256 and
                doc['fence_sha256']==fence and _sha(doc['reviewed_apps_sha256']) and doc['backup_authenticated'] is False,'exact initial idle abort recovery attempt differs')
            _observed(doc['observed'],i);return kind,doc,None
        require(ATTEMPT in d and RECOVERED not in d,'idle abort recovery receipt out of order');states=_observed(self.docs[ATTEMPT]['observed'],i)
        pending=[name for name in ('auth',*reversed(q.STOP_ORDER)) if states[name].replicas==0 and APP+'-'+name not in d]
        if kind==MEDIA:
            require(doc['version']==1 and set(doc)==COMMON|{'pause_sha256','identity'} and p.phase_count==3 and doc['pause_sha256']==p.media_pause_sha256 and
                MEDIA not in d and not any(n.startswith(APP+'-') for n in d) and doc['identity']==k.strict_json(self.original_docs[store.KINDS[4]])['media_identity'],
                'abort original MinIO resume attempt differs');return kind,doc,None
        if kind==APP:
            require(doc['version']==1 and set(doc)==COMMON|{'recovery_sha256','name','reviewed_apps_sha256','patch'} and pending and doc['name']==pending[0] and
                doc['recovery_sha256']==d[ATTEMPT] and _sha(doc['reviewed_apps_sha256']),'abort Auth-first original controller attempt differs')
            name=doc['name'];wanted=recovery._targets(i)[name];ops=doc['patch'];require(type(ops) is list and len(ops)==4 and type(ops[1]) is dict and type(ops[1].get('value')) is str,'abort resume CAS malformed')
            version=read.DeploymentVersion(name,wanted.uid,ops[1]['value'],0)
            expected=(stop.build_final_auth_scale_patch if name=='auth' else stop.build_scale_patch)(wanted,version,action='resume')
            require(ops==expected,'abort original app CAS differs');return APP+'-'+name,doc,None
        require(kind==RECOVERED and doc['version']==2 and not pending and set(doc)==COMMON|{'attempt_sha256','phase_sha256','fence_sha256','storage_sha256','applications','backup_authenticated','edge_reopened'} and
            doc['attempt_sha256']==d[ATTEMPT] and doc['phase_sha256']==p.phase_sha256 and doc['fence_sha256']==fence and _sha(doc['storage_sha256']) and
            doc['backup_authenticated'] is doc['edge_reopened'] is False,'abort recovered receipt differs or original scale missing')
        _recovered(doc['applications'],i,states);return kind,doc,None

    def media_requirement(self,raw):
        require(type(raw) is bytes and 0<len(raw)<=private.MAX_BYTES,'exact bounded abort receipt required');doc=k.strict_json(raw)
        require(type(doc) is dict,'abort receipt schema differs');kind=doc.get('kind');p=self.abort_pin
        if p.phase_count!=3 or kind not in (MEDIA,APP,RECOVERED):return None
        original=k.strict_json(self.original_docs[store.KINDS[4]])['media_identity']
        require(type(original) is dict and set(original)==set(abort_media.media.Identity.__dataclass_fields__),'independent original MinIO identity schema differs')
        return abort_media.Requirement(self.intent.cluster_uid,p.phase_sha256,p.media_pause_sha256,j.digest(raw),abort_media.media.Identity(**original),'PAUSED' if kind==MEDIA else 'RUNNING')

    def require_media(self,raw,observation):
        expected=self.media_requirement(raw)
        if expected is None:require(observation is None,'unexpected independent phase-three MinIO observation')
        else:abort_media.require_observation(expected,observation)

    def retain(self,raw,*,media_observation=None,**observations):
        # Observer-owned observation is checked before the append-only ACK.
        # Source receipt schemas and the exact recovery/phase hashes remain
        # unchanged; no fake resume CAS is required when already RUNNING.
        self.require_media(raw,media_observation)
        digest=super().retain(raw,**observations)
        require(self._original()==self.original_docs,'original independent prefix changed during abort retention')
        self.require_media(raw,media_observation)
        return digest

    def verify_recovered(self):
        require(RECOVERED in self.digests and list(self.digests)[-1]==RECOVERED and self._original()==self.original_docs,'independent abort application recovery incomplete')
        fd=self._open()
        try:self._check(fd);return self.digests[RECOVERED]
        finally:os.close(fd)

    def verify_complete(self):require(False,'abort recovery is not a successful backup')
