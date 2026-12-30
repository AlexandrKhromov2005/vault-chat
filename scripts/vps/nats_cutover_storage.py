"""Read-only retained-store evidence for the staged NATS cutover.

Reuse the accepted broker inventory parser; strengthen storage and endpoint
identity at the boundary where a controller may later be removed. No mutation,
network I/O, secret read, or authorization to perform the cutover.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Any

from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_broker as b
from scripts.vps import nats_quiesce_inventory as inv

OLD = 'data-nats-0'
HA = q.expected_topology('ha')
STANDALONE = q.expected_topology('standalone')
EXPORTER = 'natsio/prometheus-nats-exporter:0.20.2@sha256:c623b608e148e31e1c1c878673a197f1828e58ce90de4f01d22f1baa84c8fee9'


@dataclass(frozen=True)
class RetainedClaim:
    pvc: str
    uid: str
    volume: str
    volume_uid: str


@dataclass(frozen=True)
class StorageEvidence:
    topology: b.BrokerInventory
    original: RetainedClaim
    active: tuple[RetainedClaim, ...]



@dataclass(frozen=True)
class FreshStorageEvidence:
    """Three independently retained HA stores on a genuinely new cluster."""
    topology: b.BrokerInventory
    active: tuple[RetainedClaim, ...]


def require(condition, label):
    if not condition:
        raise q.QuiesceError(label, code='invalid_cutover_storage')


def _list_document(raw, label):
    doc = inv._parse_json_document(raw, max_bytes=b.MAX_LIST_BYTES, label=label)
    require(isinstance(doc, Mapping), 'inventory document is malformed')
    meta = doc.get('metadata', {})
    require(isinstance(meta, Mapping) and not meta.get('continue') and not meta.get('remainingItemCount'),
            'partial Kubernetes inventory')


def _volumes(raw):
    _list_document(raw, 'PV inventory')
    items = inv._extract_list_items(raw, max_bytes=b.MAX_LIST_BYTES, max_items=b.MAX_LIST_ITEMS,
        allowed_headers=(('v1','List'),('v1','PersistentVolumeList')),label='PV inventory')
    out = {}; seen = set()
    for item in items:
        obj, meta = inv._typed_object(item,api_version='v1',kind='PersistentVolume',label='PV')
        name, uid = meta.get('name'), meta.get('uid')
        require(isinstance(name,str) and bool(name) and isinstance(uid,str) and bool(uid) and
                name not in out and uid not in seen and meta.get('namespace') is None, 'duplicate or invalid PV identity')
        out[name]=(obj,meta,uid);seen.add(uid)
    return out


def _claim(name, claims, volumes):
    require(name in claims, 'preserved broker claim missing')
    obj, meta, uid = claims[name]; spec=obj['spec']; pv_name=spec.get('volumeName')
    require(obj['status'].get('phase')=='Bound' and spec.get('storageClassName')=='vault-retain' and
            spec.get('accessModes')==['ReadWriteOnce'] and not meta.get('ownerReferences') and
            isinstance(pv_name,str) and pv_name in volumes, 'broker claim not safely retained')
    pv, pm, puid=volumes[pv_name]; psp=pv['spec'];ref=psp.get('claimRef',{})
    require(pm.get('deletionTimestamp') is None and not pm.get('ownerReferences') and
            pv['status'].get('phase')=='Bound' and psp.get('persistentVolumeReclaimPolicy')=='Retain' and
            psp.get('storageClassName')=='vault-retain' and psp.get('accessModes')==['ReadWriteOnce'] and
            all(ref.get(k)==v for k,v in {'namespace':q.NAMESPACE,'name':name,'uid':uid}.items()),
            'PV retention or claimRef differs')
    return RetainedClaim(name,uid,pv_name,puid)


def _retention(st):
    policy=st['spec'].get('persistentVolumeClaimRetentionPolicy',{})
    require(isinstance(policy,Mapping) and all(policy.get(k,'Retain')=='Retain' for k in ('whenScaled','whenDeleted')),
            'broker controller can delete its claim')


def _verify(stage, *, original, pvs, **raw):
    require(stage in ('prepare','ha','rollback','fresh-ha'), 'unknown cutover storage stage')
    topo=HA if stage in ('ha','fresh-ha') else STANDALONE
    for label,value in raw.items():_list_document(value,label)
    parsed=b.parse_inventory(topo,**raw)
    sts=b._objects(raw['statefulsets'],'apps/v1','StatefulSet')
    pods=b._objects(raw['pods'],'v1','Pod')
    claims=b._objects(raw['claims'],'v1','PersistentVolumeClaim')
    services=b._objects(raw['services'],'v1','Service')
    slices=b._objects(raw['slices'],'discovery.k8s.io/v1','EndpointSlice')
    volumes=_volumes(pvs)
    if stage=='fresh-ha':
        require(original is None and OLD not in claims, 'fresh HA cluster contains standalone claim')
        require(not any(pv.get('spec',{}).get('claimRef',{}).get('namespace')==q.NAMESPACE and
                        pv.get('spec',{}).get('claimRef',{}).get('name')==OLD
                        for pv,_,_ in volumes.values()), 'fresh HA cluster contains standalone volume')
        old=None
    else:
        old=_claim(OLD,claims,volumes)
    if stage=='prepare':
        require(original is None and not (set(HA.pvcs)&claims.keys()), 'fresh cutover has pre-existing alternate stores')
    elif stage!='fresh-ha':
        require(isinstance(original,RetainedClaim) and old==original, 'original retained store identity changed')
    alternate=STANDALONE if stage in ('ha','fresh-ha') else HA
    alternate_services={alternate.metrics_service,alternate.peer_service}-{None}
    require(not(set(alternate.statefulsets)&sts.keys()) and not(alternate_services&services.keys()),
            'alternate broker controller or service remains')
    active=tuple(_claim(br.pvc,claims,volumes) for br in parsed.brokers)
    for br,storage in zip(parsed.brokers,active,strict=True):
        require((storage.uid,storage.volume)==(br.pvc_uid,br.volume), 'broker claim changed')
        st=sts[br.statefulset][0]; _retention(st)
        pod=pods[br.pod][0]; containers=pod['spec'].get('containers',[])
        require(len(containers)==2 and {c.get('name'):c.get('image') for c in containers}==
                {'nats':b.NATS_IMAGE,'nats-exporter':EXPORTER}, 'unexpected broker/exporter image or sidecar')
    stores={c.pvc:c for c in (*active, *((old,) if old is not None else ()))}
    require(len({c.volume for c in stores.values()})==len(stores) and len({c.volume_uid for c in stores.values()})==len(stores),
            'active and preserved stores overlap')
    permitted={br.pvc:br.pod for br in parsed.brokers}
    all_broker_claims=set(HA.pvcs)|set(STANDALONE.pvcs)
    for name,(pod,_,_) in pods.items():
        for vol in pod['spec'].get('volumes',[]):
            pvc=vol.get('persistentVolumeClaim',{}).get('claimName')
            if pvc in all_broker_claims:
                require(permitted.get(pvc)==name, 'broker claim mounted by unexpected Pod')
    for service,_ in parsed.services:
        observed=set()
        for sl,meta,_ in slices.values():
            if meta.get('labels',{}).get('kubernetes.io/service-name')!=service:continue
            for endpoint in sl.get('endpoints',[]):
                name=endpoint['targetRef']['name']; address=endpoint.get('addresses')
                require(isinstance(address,list) and len(address)==1, 'unexpected endpoint address')
                addr=ip_address(address[0]); family=f'IPv{addr.version}'
                ips=pods[name][0]['status'].get('podIPs',[])
                key=(name,family)
                require(sl.get('addressType')==family and any(x.get('ip')==str(addr) for x in ips) and key not in observed,
                        'incorrect or duplicate broker endpoint IP')
                observed.add(key)
        require({name for name,_ in observed}==set(topo.broker_pods), 'incomplete endpoint identity')
    if stage=='fresh-ha':
        return FreshStorageEvidence(parsed,active)
    return StorageEvidence(parsed,old,active)


def verify(stage: str, *, original: RetainedClaim | None = None, pvs: str | bytes, **raw: Any) -> StorageEvidence:
    """Validate complete read-only observations, before or after cutover."""
    try:
        require(stage in ('prepare','ha','rollback'), 'unknown cutover storage stage')
        return _verify(stage,original=original,pvs=pvs,**raw)
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise q.QuiesceError('malformed retained store observation',code='invalid_cutover_storage') from exc



def verify_fresh_ha(*,pvs: str | bytes,**raw: Any) -> FreshStorageEvidence:
    """Require three bound Retain stores, reviewed controllers and endpoints.

    Unlike a migration/rollback, fresh recovery must not reuse or synthesize
    the old standalone disk. No call here can select a runtime or make writes.
    """
    try:
        return _verify('fresh-ha',original=None,pvs=pvs,**raw)
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise q.QuiesceError('malformed fresh HA store observation',code='invalid_cutover_storage') from exc


def verify_standalone_inactive(*, original: RetainedClaim, controller_uid: str,
                               service_uids: tuple[tuple[str,str],...], removed_resources: tuple[str,...],
                               pvs: str | bytes, **raw: Any) -> None:
    """Verify stopped/removed old broker and preserved disk before HA apply.

    This is distinct from a healthy broker topology: endpoint sets must now
    be empty, no pod may mount old or target store, and no HA controller/store
    may already exist in a fresh forward cutover.
    """
    try:
        order=('statefulset/nats','service/nats-metrics','service/nats')
        require(type(removed_resources) is tuple and removed_resources==order[:len(removed_resources)] and type(original) is RetainedClaim, 'invalid transition observation')
        removed=set(removed_resources)
        require(tuple(n for n,_ in service_uids)==('nats','nats-metrics') and len({u for _,u in service_uids})==2,
                'invalid standalone Service identities')
        for name,value in raw.items():_list_document(value,name)
        sts=b._objects(raw['statefulsets'],'apps/v1','StatefulSet')
        pods=b._objects(raw['pods'],'v1','Pod')
        claims=b._objects(raw['claims'],'v1','PersistentVolumeClaim')
        services=b._objects(raw['services'],'v1','Service')
        slices=b._objects(raw['slices'],'discovery.k8s.io/v1','EndpointSlice')
        require(_claim(OLD,claims,_volumes(pvs))==original, 'old claim identity changed')
        require(not(set(HA.statefulsets)&sts.keys()) and not(set(HA.pvcs)&claims.keys()) and
                not({HA.peer_service,HA.metrics_service}&services.keys()), 'HA resources already exist')
        if 'statefulset/nats' in removed:
            require('nats' not in sts, 'standalone controller remains')
        else:
            require('nats' in sts, 'standalone controller missing')
            st,meta,uid=sts['nats']; _retention(st)
            status=st.get('status',{}); spec=st['spec']
            require(uid==controller_uid and type(meta.get('generation')) is int and
                    status.get('observedGeneration')==meta['generation'] and
                    type(spec.get('replicas')) is int and spec['replicas']==0 and
                    all(type(status.get(key,0)) is int and status.get(key,0)==0 for key in ('replicas','currentReplicas','readyReplicas','updatedReplicas')),
                    'standalone controller is not observed at zero')
        for name,uid in service_uids:
            if 'service/'+name in removed:
                require(name not in services, 'standalone Service remains')
            else:
                require(name in services and services[name][2]==uid and services[name][0]['spec'].get('selector')=={'app':'nats'}, 'standalone Service changed')
        broker_names=set(STANDALONE.statefulsets)|set(HA.statefulsets)
        for name,(st,meta,_) in sts.items():
            if name!='nats':require(not b._is_nats(st.get('spec',{}).get('template',{}).get('metadata',{}).get('labels')), 'unexpected broker controller')
        for name,(pod,meta,_) in pods.items():
            require(not (b._is_nats(meta.get('labels')) or name in (*STANDALONE.broker_pods,*HA.broker_pods) or
                    any(ref.get('kind')=='StatefulSet' and ref.get('name') in broker_names for ref in meta.get('ownerReferences',[]))), 'broker Pod still exists')
            for vol in pod['spec'].get('volumes',[]):
                require(vol.get('persistentVolumeClaim',{}).get('claimName') not in {OLD,*HA.pvcs}, 'broker store still mounted')
        for _,(sl,meta,_) in slices.items():
            label=meta.get('labels',{}).get('kubernetes.io/service-name')
            if label in {'nats','nats-metrics',HA.peer_service,HA.metrics_service}:
                require('service/'+label not in removed and label in dict(service_uids) and not sl.get('endpoints'), 'stale or nonempty broker EndpointSlice')
                owners=[ref for ref in meta.get('ownerReferences',[]) if ref.get('kind')=='Service']
                require(len(owners)==1 and owners[0].get('name')==label and owners[0].get('uid')==dict(service_uids)[label], 'stopped EndpointSlice owner changed')
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise q.QuiesceError('malformed inactive broker observation',code='invalid_cutover_storage') from exc
