"""Read-only broker identity gate and direct authenticated /jsz observation.

This never uses the load-balanced NATS Service to sample brokers. The trusted
transport reads Kubernetes resource identity and executes only the fixed
loopback monitor request in the exact NATS container. Before/after inventory
binds the query to the same Pod/controller/container/PVC and Service endpoint
set. No migration, scaling or broker configuration action is performed here.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import math
import re
import time
from typing import Protocol

from scripts.vps import nats_ha_migration as m
from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_inventory as inv

NATS_IMAGE = 'nats:2.15.4-alpine@sha256:fa092d225d8f01cf6a2e8dd0cb51f2dc9457a4cabc47996c18eb1c0bd79aa523'
JSZ_PATH = 'http://127.0.0.1:8222/jsz?streams=true&consumers=true'
HA_JSZ_PATH = JSZ_PATH + '&raft=true'
NAMESPACE = q.NAMESPACE
MAX_LIST_BYTES = 8 * 1024 * 1024
MAX_LIST_ITEMS = 256
MAX_TIMEOUT = 30.0


@dataclass(frozen=True)
class Broker:
    statefulset: str
    statefulset_uid: str
    pod: str
    pod_uid: str
    container_id: str
    restart_count: int
    pvc: str
    pvc_uid: str
    volume: str


@dataclass(frozen=True)
class BrokerInventory:
    topology: q.TopologyIdentity
    services: tuple[tuple[str, str], ...]
    brokers: tuple[Broker, ...]


class Transport(Protocol):
    def read_list(self, kind: str, namespace: str, *, timeout: float) -> str | bytes: ...
    def read_broker(self, broker: Broker, *, timeout: float) -> str | bytes: ...


def _fail(message: str):
    raise q.QuiesceError(message, code='invalid_nats_observation')


def _items(raw, api: str, kind: str):
    return inv._extract_list_items(raw, max_bytes=MAX_LIST_BYTES, max_items=MAX_LIST_ITEMS,
        allowed_headers=(('v1','List'),(api,kind+'List')), label=kind)


def _objects(raw, api, kind):
    out = {}; seen_uids = set()
    for obj in _items(raw,api,kind):
        _, meta = inv._typed_object(obj,api_version=api,kind=kind,label=kind)
        name, uid = inv._common_metadata(meta,kind,seen_uids)
        if name in out:
            _fail('duplicate Kubernetes resource name')
        out[name]=(obj,meta,uid)
    return out


def _controller(meta, kind, expected):
    name,uid=inv._controller_owner(meta,kind=kind,api_version='apps/v1',label='broker Pod')
    if (name,uid)!=expected:
        _fail('broker Pod controller identity mismatch')


def _labels(meta, expected):
    actual=meta.get('labels')
    if type(actual) is not dict or any(actual.get(k)!=v for k,v in expected.items()):
        _fail('broker labels differ from reviewed topology')


def _service_selector(topology):
    return {'app':'nats'} if topology.kind is q.TopologyKind.STANDALONE else {'app':'nats','broker':'nats-ha'}


def _stateful_labels(topology, name):
    if topology.kind is q.TopologyKind.STANDALONE:
        return {'app':'nats'}
    return {'app':'nats','broker':'nats-ha','peer':name}


def _is_nats(labels):
    return type(labels) is dict and labels.get('app')=='nats'


def _parse_inventory(topology, *, services, statefulsets, pods, claims, slices) -> BrokerInventory:
    if not isinstance(topology,q.TopologyIdentity) or topology!=q.expected_topology(topology.kind):
        _fail('unexpected broker topology')
    sid=_objects(services,'v1','Service'); sts=_objects(statefulsets,'apps/v1','StatefulSet')
    pod=_objects(pods,'v1','Pod'); pvc=_objects(claims,'v1','PersistentVolumeClaim')
    eps=_objects(slices,'discovery.k8s.io/v1','EndpointSlice')
    expected_services={topology.client_service,topology.metrics_service}
    if topology.peer_service:expected_services.add(topology.peer_service)
    # Any other Service whose selector matches reviewed broker labels could
    # expose an unintended route. A retained old store may exist only stopped.
    selector=_service_selector(topology)
    for name,(obj,_,_) in sid.items():
        spec=obj.get('spec',{}); sel=spec.get('selector')
        if name in expected_services:
            required_ports={4222} if name==topology.client_service else {7777} if name==topology.metrics_service else {4222,6222}
            ports=spec.get('ports',[])
            if (sel!=selector or spec.get('type','ClusterIP')!='ClusterIP'
                    or spec.get('externalIPs') or spec.get('externalName')
                    or any(p.get('protocol','TCP')!='TCP' or p.get('nodePort') is not None for p in ports)
                    or len(ports)!=len(required_ports) or {p.get('port') for p in ports}!=required_ports):
                _fail('broker Service selector or exposure differs from reviewed topology')
        elif isinstance(sel,dict) and sel and any(all(l.get(k)==v for k,v in sel.items()) for l in
                                                  [_stateful_labels(topology,n) for n in topology.statefulsets]):
            _fail('unexpected Service selects active NATS broker')
    if not expected_services<=set(sid):_fail('broker Services missing')
    all_names=set(q.expected_topology('standalone').statefulsets)|set(q.expected_topology('ha').statefulsets)
    for name,(obj,meta,_) in sts.items():
        if name in all_names and name not in topology.statefulsets:
            if type(obj.get('spec',{}).get('replicas')) is not int or obj.get('spec',{}).get('replicas')!=0 or type(obj.get('status',{}).get('replicas',0)) is not int or obj.get('status',{}).get('replicas',0)!=0:
                _fail('alternate NATS StatefulSet is not stopped')
        elif name not in all_names and _is_nats(obj.get('spec',{}).get('template',{}).get('metadata',{}).get('labels')):
            _fail('unexpected NATS StatefulSet')
    if {name for name,(_,meta,_) in pod.items() if _is_nats(meta.get('labels')) or any(x.get('kind')=='StatefulSet' and x.get('name') in all_names for x in meta.get('ownerReferences',[]))}!=set(topology.broker_pods):
        _fail('active broker Pod inventory is not exact')
    out=[]; used_volumes=set(); used_containers=set()
    for name,pod_name,claim_name in zip(topology.statefulsets,topology.broker_pods,topology.pvcs,strict=True):
        if name not in sts or pod_name not in pod or claim_name not in pvc:
            _fail('broker controller, Pod or PVC is missing')
        obj,meta,uid=sts[name]; spec=obj.get('spec',{});status=obj.get('status',{})
        labels=_stateful_labels(topology,name)
        if (type(spec.get('replicas')) is not int or spec.get('replicas')!=1 or type(status.get('readyReplicas')) is not int or status.get('readyReplicas')!=1
                or spec.get('selector')!={'matchLabels':labels}
                or spec.get('template',{}).get('metadata',{}).get('labels')!=labels):
            _fail('broker StatefulSet is not in exact ready state')
        pobj,pmeta,puid=pod[pod_name]; _controller(pmeta,'StatefulSet',(name,uid)); _labels(pmeta,labels)
        ps=pobj.get('spec',{}); pst=pobj.get('status',{})
        if pmeta.get('deletionTimestamp') is not None or pst.get('phase')!='Running':
            _fail('broker Pod is not running')
        ready=[x for x in pst.get('conditions',[]) if x.get('type')=='Ready']
        if len(ready)!=1 or ready[0].get('status')!='True':_fail('broker Pod is not ready')
        containers=[x for x in ps.get('containers',[]) if x.get('name')=='nats']
        if len(containers)!=1 or containers[0].get('image')!=NATS_IMAGE:
            _fail('broker image differs from reviewed pinned source')
        mounts=[x for x in containers[0].get('volumeMounts',[]) if x.get('name')=='data']
        if len(mounts)!=1 or mounts[0].get('mountPath')!='/data' or mounts[0].get('readOnly',False) is not False:
            _fail('broker data directory differs from reviewed mount')
        cs=[x for x in pst.get('containerStatuses',[]) if x.get('name')=='nats']
        if len(cs)!=1 or cs[0].get('ready') is not True or 'running' not in cs[0].get('state',{}):
            _fail('broker container is not ready')
        cid=cs[0].get('containerID');restart=cs[0].get('restartCount')
        if (type(cid) is not str or not re.fullmatch(r'containerd://[a-f0-9]{64}',cid)
                or cid in used_containers or type(restart) is not int or restart<0):
            _fail('invalid or duplicate broker runtime identity')
        used_containers.add(cid)
        data=[v for v in ps.get('volumes',[]) if v.get('name')=='data']
        if len(data)!=1 or data[0].get('persistentVolumeClaim',{}).get('claimName')!=claim_name:
            _fail('broker Pod data mount is not the expected retained PVC')
        cobj,cmeta,cuid=pvc[claim_name]; csp=cobj.get('spec',{}); cst=cobj.get('status',{})
        volume=csp.get('volumeName')
        if (cmeta.get('deletionTimestamp') is not None or cst.get('phase')!='Bound'
                or csp.get('storageClassName')!='vault-retain' or csp.get('accessModes')!=['ReadWriteOnce']
                or type(volume) is not str or not volume or volume in used_volumes):
            _fail('broker PVC is not a unique bound retained store')
        used_volumes.add(volume)
        out.append(Broker(name,uid,pod_name,puid,cid,restart,claim_name,cuid,volume))
    pod_uids={x.pod:x.pod_uid for x in out}
    for service in expected_services:
        suid=sid[service][2]; observed=set()
        for _,(obj,meta,_) in eps.items():
            if meta.get('labels',{}).get('kubernetes.io/service-name')!=service:continue
            owners=[x for x in meta.get('ownerReferences',[]) if x.get('kind')=='Service' and x.get('apiVersion')=='v1']
            if len(owners)!=1 or owners[0].get('name')!=service or owners[0].get('uid')!=suid:
                _fail('broker EndpointSlice Service identity mismatch')
            for endpoint in obj.get('endpoints',[]):
                ref=endpoint.get('targetRef',{}); condition=endpoint.get('conditions',{}); pn=ref.get('name')
                if (ref.get('kind')!='Pod' or ref.get('namespace')!=NAMESPACE
                        or pn not in pod_uids or ref.get('uid')!=pod_uids[pn]
                        or condition.get('ready') is not True or condition.get('terminating') is True):
                    _fail('unexpected or unready broker Service endpoint')
                observed.add(pn)
        if observed!=set(pod_uids):_fail('broker Service endpoint set is incomplete')
    return BrokerInventory(topology,tuple(sorted((name,sid[name][2]) for name in expected_services)),tuple(out))


def parse_inventory(topology, **raw) -> BrokerInventory:
    try:
        return _parse_inventory(topology,**raw)
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise q.QuiesceError('malformed broker inventory',code='invalid_nats_observation') from exc


def observe(transport: Transport, topology: q.TopologyIdentity, *, timeout: float,
            monotonic=time.monotonic, now=lambda:datetime.now(timezone.utc)) -> q.NatsObservation:
    if isinstance(timeout,bool) or not isinstance(timeout,(int,float)) or not math.isfinite(timeout) or not 0<timeout<=MAX_TIMEOUT:
        _fail('broker observation timeout is invalid')
    deadline=monotonic()+timeout
    def remaining():
        t=deadline-monotonic()
        if t<=0:_fail('broker observation deadline expired')
        return t
    def read():
        kinds={'services':'services','statefulsets':'statefulsets','pods':'pods','claims':'persistentvolumeclaims','slices':'endpointslices'}
        return parse_inventory(topology,**{name:transport.read_list(kind,NAMESPACE,timeout=remaining()) for name,kind in kinds.items()})
    before=read(); payloads={}; servers=set()
    for broker in before.brokers:
        data=transport.read_broker(broker,timeout=remaining())
        try: _,server,stamp=m._parse_snapshot(data)
        except m.NatsMigrationError as exc:raise q.QuiesceError('invalid broker /jsz payload',code='invalid_nats_observation') from exc
        q._require_fresh(stamp,now(),'NATS direct snapshot',code='stale_nats_observation')
        if server in servers:_fail('duplicate NATS server identity')
        servers.add(server);payloads[broker.pod]=data
    if read()!=before:_fail('broker identity changed during observation')
    remaining()
    return q.NatsObservation(True,topology,now(),payloads)
