"""Independent read-only MinIO task/PVC observation for phase-three abort.

Kubernetes Pod Running does not prove a containerd task is not PAUSED. The
observer, not the source receipt, must read the exact original retained local
PVC/controller/Pod/container identity across the actual runtime status. Only
fixed pinned SSH inventory reads and `ctr tasks list` are permitted here.
"""
from dataclasses import dataclass
from datetime import datetime
from scripts.vps import (nats_ha_media_capture as media,cnpg_nats_observer_transport as transport,
    nats_cutover_edge_fence as edge,nats_backup_idle_journal as ledger,nats_quiesce as q,nats_quiesce_k3s as k)

require=ledger.require
j,private=ledger.j,ledger.private
MAX_SECONDS=60


@dataclass(frozen=True)
class Requirement:
    cluster_uid:str
    phase_sha256:str
    pause_sha256:str
    receipt_sha256:str
    identity:media.Identity
    status:str

    def __post_init__(self):
        require(type(self.cluster_uid) is str and j.UID.fullmatch(self.cluster_uid) and all(type(x) is str and j.SHA.fullmatch(x) for x in
            (self.phase_sha256,self.pause_sha256,self.receipt_sha256)) and type(self.identity) is media.Identity and type(self.identity.container_id) is str and
            k.CID.fullmatch(self.identity.container_id) and self.status in ('PAUSED','RUNNING'),'exact phase-three MinIO observation requirement differs')


@dataclass(frozen=True)
class Observation:
    requirement:Requirement
    identity:media.Identity
    status:str
    observed_at:datetime


def require_observation(expected,actual):
    require(type(expected) is Requirement and type(actual) is Observation and actual.requirement==expected and type(actual.identity) is media.Identity and
        actual.identity==expected.identity and type(actual.status) is str and actual.status==expected.status,'independent exact phase-three MinIO identity/status observation required')
    q._require_fresh(actual.observed_at,private._now(),'independent phase-three MinIO task',code='invalid_idle_backup_journal')


def observe(*,ssh,expected,timeout=MAX_SECONDS):
    require(type(ssh) is transport.PinnedSsh and ssh.user=='root' and type(expected) is Requirement and type(timeout) in (float,int) and 0<timeout<=MAX_SECONDS,
        'exact pinned independent MinIO observation inputs required');end=k.deadline(timeout)
    def read(command):
        # Bounded by the actual inventory parser limits. Never pass arbitrary
        # source-provided commands, container names, paths, or credentials.
        return k.bounded_output(ssh.command(command),timeout=min(20,k.remaining(end)),limit=media.broker.MAX_LIST_BYTES)
    def get(kind,*names,namespace=None):
        return read(['k3s','kubectl',*(['-n',namespace] if namespace else []),'get',kind,*names,'-o','json'])
    def cluster():
        uid,_=edge._reference(k.strict_json(get('namespace','kube-system')),'v1','Namespace',None,'kube-system')
        require(uid==expected.cluster_uid,'independent MinIO cluster identity changed')
    def snapshot():
        cluster();nodes=k.strict_json(get('nodes'));meta=nodes.get('metadata',{}) if type(nodes) is dict else None
        require(type(nodes) is dict and nodes.get('apiVersion')=='v1' and nodes.get('kind') in ('List','NodeList') and type(meta) is dict and not meta.get('continue') and
            not meta.get('remainingItemCount') and type(nodes.get('items')) is list and len(nodes['items'])==1,'independent exact single-node MinIO inventory required')
        actual=media.identity(pods=get('pods',namespace=media.NAMESPACE),statefulsets=get('statefulsets',namespace=media.NAMESPACE),claims=get('persistentvolumeclaims',namespace=media.NAMESPACE),
            pvs=get('persistentvolumes'),node=nodes['items'][0],storage_class=k.strict_json(get('storageclass',media.STORAGE_CLASS)))
        require(actual==expected.identity,'independent original MinIO controller/Pod/container/PVC identity differs');cluster();return actual
    def status():
        cluster();raw=read(['k3s','ctr','-n','k8s.io','tasks','list']);observed_at=private._now()
        try:rows=[line.split() for line in raw.decode('ascii').splitlines() if line.split() and line.split()[0]==expected.identity.container_id.removeprefix('containerd://')]
        except UnicodeError:raise q.QuiesceError('invalid independent MinIO runtime task inventory',code='invalid_idle_backup_journal') from None
        require(len(rows)==1 and len(rows[0])==3 and rows[0][1].isdigit() and 0<len(rows[0][1])<=12 and int(rows[0][1])>0 and
            rows[0][2]==expected.status,'independent exact MinIO runtime task not in required state');cluster();return rows[0][2],observed_at
    actual=snapshot();first,_=status();require(snapshot()==actual,'independent MinIO identity changed during observation')
    last,observed_at=status();require(last==first,'independent MinIO runtime status changed during observation')
    observation=Observation(expected,actual,last,observed_at);require_observation(expected,observation);return observation
