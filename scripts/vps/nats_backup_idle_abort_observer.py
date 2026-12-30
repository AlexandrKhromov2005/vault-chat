"""Re-arm a no-send idle observer only from independently retained history.

The caller must supply its own original Pin and previously retained digest
prefix, not a source-supplied receipt. A new endpoint/CA/nonce or unexpected
source exposure cannot become a replacement positive baseline.
"""
from dataclasses import asdict,dataclass
from datetime import datetime
import os
from pathlib import Path
from scripts.vps import (nats_backup_idle_store as store,nats_backup_idle_observer as idle,
    nats_backup_idle_artifacts as artifacts,nats_backup_idle_edge as edge,nats_quiesce_k3s as k)

require=store.require
j,private=store.j,store.private


@dataclass(frozen=True)
class RecoveryPin:
    original:store.Pin
    prefix:tuple[tuple[str,str],...]

    def __post_init__(self):
        require(type(self.original) is store.Pin and type(self.prefix) is tuple and 4<=len(self.prefix)<=9 and
            all(type(x) is tuple and len(x)==2 and type(x[1]) is str and j.SHA.fullmatch(x[1]) for x in self.prefix) and
            tuple(x[0] for x in self.prefix)==store.KINDS[:len(self.prefix)],'exact independent pre-exposure idle prefix required')

    @classmethod
    def capture(cls,evidence):
        """Capture from the original independent process before losing it."""
        require(type(evidence) is store.Store and not evidence.failed,'original independent idle evidence required')
        fd=evidence._open()
        try:
            evidence._check(fd)
            return cls(store.Pin.decode(evidence.pin.encode()),tuple(evidence.digests.items()))
        finally:os.close(fd)

    def encode(self):return private._canonical({'original':asdict(self.original),'prefix':self.prefix})

    @classmethod
    def decode(cls,raw):
        require(type(raw) is bytes and 0<len(raw)<=8192,'bounded independent recovery pin required');obj=k.strict_json(raw)
        require(type(obj) is dict and set(obj)=={'original','prefix'} and type(obj['prefix']) is list,'recovery pin schema differs')
        pin=cls(store.Pin.decode(private._canonical(obj['original'])),tuple(tuple(x) for x in obj['prefix']))
        require(pin.encode()==raw,'noncanonical independent recovery pin');return pin


def _read(fd,pin):
    require(set(os.listdir(fd))=={n+'.json' for n,_ in pin.prefix},'independent pre-exposure prefix changed')
    docs={}
    for name,digest in pin.prefix:
        with store.safe._open_private(name+'.json',directory_fd=fd) as stream:raw=stream.read(private.MAX_BYTES+1)
        require(len(raw)<=private.MAX_BYTES and j.digest(raw)==digest,'independently retained prefix hash differs')
        docs[name]=raw
    require(set(os.listdir(fd))=={n+'.json' for n,_ in pin.prefix},'independent evidence set changed during read');return docs


def _history(pin,docs):
    names=store.KINDS;i=artifacts._intent(docs[names[0]]);p=pin.original;d=dict(pin.prefix)
    require((i.cluster_uid,i.deployed_commit,i.combined_sha256)==(p.cluster_uid,p.deployed_commit,p.combined_sha256),'historical idle runtime pin differs')
    row=k.strict_json(docs[names[1]])
    require(type(row) is dict and set(row)==store.SCHEMAS[names[1]] and type(row['observed_at']) is str,'historical idle baseline schema differs')
    baseline=edge.Baseline(d[names[0]],private._canonical(row['spec']),row['services_sha256'],row['probe_id'],datetime.fromisoformat(row['observed_at']))
    spec=edge._bound(i,baseline);require(baseline.probe_id==p.probe_id and baseline.encode()==docs[names[1]],'historical independent positive baseline differs')
    attempt=private._canonical({'version':1,'kind':names[2],'intent_sha256':d[names[0]],'baseline_sha256':d[names[1]],
        'request':asdict(edge.real._request(i.edge_uid,i.edge_resource_version,spec,0)),'activation':False})
    require(attempt==docs[names[2]],'historical original edge attempt differs')
    row=k.strict_json(docs[names[3]]);require(type(row) is dict and set(row)==store.SCHEMAS[names[3]] and type(row['outside']) is dict and
        set(row['outside'])=={'probe_id','observed_at','reachable'},'historical fence schema differs')
    negative=row['outside'];stamp=datetime.fromisoformat(negative['observed_at'])
    require(negative['probe_id']==p.probe_id and negative['reachable'] is False and stamp.tzinfo is not None and stamp>=i.created_at and stamp>baseline.observed_at,
        'historical negative fence not bound to independent positive')
    edge.real._request(i.edge_uid,row['edge_rv'],dict(spec,replicas=0),1) # validate exact historical version shape
    proof=private._canonical({'version':1,'kind':names[3],'intent_sha256':d[names[0]],'attempt_sha256':d[names[2]],'edge_uid':i.edge_uid,
        'edge_rv':row['edge_rv'],'outside':asdict(edge.real.m.OutsideFence(p.probe_id,stamp,False)),'activation':False})
    require(proof==docs[names[3]],'historical independent negative fence differs');return baseline,stamp


def arm(*,observer,pin,directory):
    """Fresh actual negative TLS on original endpoint; no login or send here."""
    require(type(observer) is idle.IdleProbe and type(pin) is RecoveryPin,'exact independent recovery observer inputs required')
    pin=RecoveryPin.decode(pin.encode());p=observer._guard()
    require(observer.probe_id==pin.original.probe_id and asdict(p.challenge)==pin.original.challenge and not p._prepared and not p._fenced and
        observer._token is None and not observer._direct,'fresh observer must preserve original endpoint and canary challenge')
    path=Path(directory);require(path.is_absolute() and path.resolve()==path,'exact independent evidence directory required')
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(fd);store.safe._owned_private(info,directory=True);docs=_read(fd,pin);baseline,previous=_history(pin,docs)
        # Only the independently pinned historical positive may arm this
        # fresh observer. Actual negative TCP is still mandatory and TLS
        # failure/timeout is not accepted as a fence.
        p._baseline=baseline.observed_at;p._prepared=True
        result=observer.observe_fence()
        require(result.probe_id==pin.original.probe_id and result.reachable is False and result.observed_at>previous and p._fenced,
            'fresh original endpoint is not independently fenced')
        current=path.lstat();require((info.st_dev,info.st_ino)==(current.st_dev,current.st_ino) and _read(fd,pin)==docs,'independent historical evidence changed during observation')
        return result
    except BaseException:
        observer.close();raise
    finally:os.close(fd)
