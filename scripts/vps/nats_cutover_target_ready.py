"""Pure pre-client HA readiness evidence; never creates a stream or activates.

The caller must hold the operation lock and obtain direct, fresh observations
from each bound Pod through trusted transport. The receipt is a checkpoint
candidate, not an authorization or evidence of provider delivery.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
import json
import re
from typing import Any

from scripts.vps import nats_cutover_journal as j, nats_cutover_operations as op
from scripts.vps import nats_cutover_storage as storage,nats_ha_migration as m,nats_quiesce as q

PODS=tuple(m.HA_PODS)
CLUSTER='vault-chat-push'
URLS={n+'.nats-ha-peer.vault-chat.svc.cluster.local:6222' for n in PODS}
ENDPOINTS=('routez','varz','jsz')
INVENTORY_KEYS=frozenset({'services','statefulsets','pods','claims','slices','pvs'})
SERVER=re.compile(r'N[A-Z2-7]{55}\Z')
PEER=re.compile(r'[A-Za-z0-9_-]{1,64}\Z')
STAMP=re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z\Z')


def require(value,label):
    if not value:raise q.QuiesceError(label,code='invalid_ha_target_ready')


def _timestamp(value):
    require(isinstance(value,str) and STAMP.fullmatch(value) is not None,'invalid direct monitoring timestamp')
    return datetime.fromisoformat(value.replace('Z','+00:00'))


def _count(value,expected):return type(value) is int and value==expected


def _server(value):
    require(isinstance(value,str) and SERVER.fullmatch(value) is not None,'invalid NATS server ID')
    return value


def _peer(value):
    require(isinstance(value,str) and PEER.fullmatch(value) is not None,'invalid NATS meta peer ID')
    return value


def _timestamp_bound(payload,observed):
    stamp=_timestamp(payload.get('now'));age=(observed-stamp).total_seconds()
    require(-2<=age<=m.MAX_HA_OBSERVATION_AGE_SECONDS,'stale direct HA observation')
    return stamp


MAX_VARZ_ROOT_KEYS=96  # Actual pinned NATS 2.15.4 varz has 67 top-level keys.


def _parse_endpoint(endpoint,raw):
    if endpoint!='varz':return m._parse_monitoring_json(raw)
    # Preserve the existing strict drain/route/jsz parser and the same byte,
    # nesting, scalar and nested-object bounds. Only varz's documented broad
    # root object needs an endpoint-specific allowance.
    doc=json.loads(m._monitoring_text(raw),object_pairs_hook=m._object_without_duplicate_keys,
                   parse_constant=m._reject_json_constant)
    require(isinstance(doc,dict) and len(doc)<=MAX_VARZ_ROOT_KEYS,'varz root exceeds its bound')
    for value in doc.values():m._bounded_json_shape(value,depth=1)
    return doc


def _round(raw,at):
    require(isinstance(raw,Mapping) and set(raw)==set(PODS),'HA round must directly observe every broker')
    identities={};timestamps={};parsed={};hashes=[]
    for name in PODS:
        item=raw[name];require(isinstance(item,Mapping) and set(item)==set(ENDPOINTS),'missing or extra broker endpoint')
        docs={}
        for endpoint in ENDPOINTS:
            body=item[endpoint];require(type(body) in (str,bytes),'monitoring input must be bounded raw JSON')
            doc=_parse_endpoint(endpoint,body);docs[endpoint]=doc
            timestamps[(name,endpoint)]=_timestamp_bound(doc,at)
            hashes.append((name,endpoint,j.digest(body.encode() if isinstance(body,str) else body)))
        route,var,js=(docs[p] for p in ENDPOINTS);sid=_server(var.get('server_id'))
        require(route.get('server_name')==var.get('server_name')==name and route.get('server_id')==js.get('server_id')==sid,'inconsistent direct broker identity')
        identities[name]=sid;parsed[name]=(route,var,js)
    require(len(set(identities.values()))==3,'duplicate HA server ID')
    require((max(timestamps.values())-min(timestamps.values())).total_seconds()<=m.MAX_HA_ROUND_SKEW_SECONDS,'HA round skew exceeds bound')
    leaders=set();peer_ids={};reported_leader_peers=set();mesh=[]
    for name,(route,var,js) in parsed.items():
        cluster=var.get('cluster');require(isinstance(cluster,Mapping),'missing direct cluster status')
        urls=cluster.get('urls');require(isinstance(urls,list) and len(urls)==3 and set(urls)==URLS,'unexpected configured route peers')
        require(cluster.get('name')==CLUSTER and _count(cluster.get('cluster_port'),6222) and _count(cluster.get('pool_size'),1)
                and cluster.get('tls_required') is True and cluster.get('tls_verify') is True and var.get('tls_required') is True,
                'reviewed route/client TLS configuration is not active')
        require(_timestamp(cluster.get('tls_cert_not_after'))>at,'route certificate is expired')
        routes=route.get('routes');require(isinstance(routes,list) and len(routes)==4 and _count(route.get('num_routes'),4) and _count(var.get('routes'),4),'incomplete route mesh')
        seen=set();rids=set();links=[]
        for link in routes:
            require(isinstance(link,Mapping),'malformed direct route')
            peer=link.get('remote_name');account=link.get('account');rid=link.get('rid')
            require(peer in set(PODS)-{name} and link.get('remote_id')==identities[peer]
                    and account in (None,'$SYS') and (peer,account) not in seen
                    and type(rid) is int and rid>0 and rid not in rids
                    and type(link.get('did_solicit')) is bool and type(link.get('is_configured')) is bool,
                    'unknown, duplicate or unbound HA route')
            seen.add((peer,account));rids.add(rid);links.append((peer,account or '',rid))
        require(seen=={(p,a) for p in PODS if p!=name for a in (None,'$SYS')},'incomplete peer/account route mesh')
        mesh.append((name,tuple(sorted(links))))
        require(all(_count(js.get(k),0) for k in ('streams','consumers','messages')),'target JetStream is not empty before client staging')
        details=js.get('account_details',[]);require(isinstance(details,list) and all(isinstance(a,Mapping) and not a.get('stream_detail') for a in details),'unexpected target stream details')
        meta=js.get('meta_cluster');require(isinstance(meta,Mapping),'missing meta raft topology');leader=meta.get('leader')
        require(meta.get('name')==CLUSTER and leader in PODS and _count(meta.get('cluster_size'),3) and _count(meta.get('quorum_needed'),2)
                and all(_count(meta.get(k),0) for k in ('pending','pending_infos','pending_requests')),'unexpected or busy metacluster')
        leaders.add(leader);reported_leader_peers.add(_peer(meta.get('peer')));replicas=meta.get('replicas');require(isinstance(replicas,list) and len(replicas)==2,'missing meta peer views')
        names=set()
        for replica in replicas:
            require(isinstance(replica,Mapping),'malformed meta peer');peer=replica.get('name');peer_id=_peer(replica.get('peer'));current=replica.get('current')
            require(peer in set(PODS)-{name} and peer not in names and type(current) is bool,'unexpected meta peer')
            # The leader sees both followers; a follower sees its leader, but
            # may report the other follower as current=false (actual 2.15.4).
            require((name!=leader and peer!=leader) or current is True,'meta leader/follower not current')
            require(peer not in peer_ids or peer_ids[peer]==peer_id,'meta peer ID changed across broker views')
            names.add(peer);peer_ids[peer]=peer_id
        require(names==set(PODS)-{name},'meta peer set incomplete')
    require(len(leaders)==1 and set(peer_ids)==set(PODS) and len(set(peer_ids.values()))==3,'meta leader or peer identities disagree')
    leader=next(iter(leaders));require(reported_leader_peers=={peer_ids[leader]},'reported meta leader peer ID differs')
    identity=(tuple(sorted(identities.items())),leader,tuple(sorted(peer_ids.items())),tuple(sorted(mesh)))
    return identity,timestamps,tuple(hashes)


@dataclass(frozen=True)
class TargetReadyReceipt:
    journal_sha256: str
    cluster_uid: str
    deployed_commit: str
    cnpg_marker_sha256: str
    observed_at: str
    leader: str
    brokers: tuple
    services: tuple
    round_digests: tuple

    def sha256(self) -> str:
        return j.digest(json.dumps(asdict(self),sort_keys=True,separators=(',',':'),allow_nan=False).encode())


def verify_target_ready(*,journal:j.Journal,states_before:Sequence[q.DeploymentState],
                        states_after:Sequence[q.DeploymentState],cluster_uid:str,deployed_commit:str,
                        cnpg_marker_raw:bytes,before:Mapping,after:Mapping,rounds:Any,
                        observed_at:datetime) -> TargetReadyReceipt:
    """Reconcile actual storage before/after three or more direct empty-cluster views."""
    try:
        require(isinstance(journal,j.Journal) and journal.phase=='standalone_resources_removed','target-ready evidence requires removed standalone phase')
        i=journal.identity
        require(cluster_uid==i.cluster_uid and deployed_commit==i.deployed_commit and type(cnpg_marker_raw) is bytes
                and j.digest(cnpg_marker_raw)==i.cnpg_marker_sha256,'cutover identity changed')
        op.require_applications_stopped(journal,states_before);op.require_applications_stopped(journal,states_after)
        require(isinstance(before,Mapping) and isinstance(after,Mapping) and set(before)==set(after)==INVENTORY_KEYS,'complete before/after storage inventories required')
        original=storage.RetainedClaim(storage.OLD,i.standalone_pvc_uid,i.standalone_volume,i.standalone_volume_uid)
        first=storage.verify('ha',original=original,**before);last=storage.verify('ha',original=original,**after)
        require(first==last and first.original==original,'target broker or durable storage identity changed during observation')
        require(isinstance(observed_at,datetime) and observed_at.tzinfo is not None,'timezone-aware observation time required')
        require(isinstance(rounds,Sequence) and not isinstance(rounds,(str,bytes,bytearray)) and m.DRAIN_ZERO_CHECKS<=len(rounds)<=m.MAX_DRAIN_CHECKS,'bounded repeated direct HA observations required')
        previous=None;times={};digests=[]
        for raw in rounds:
            current,stamps,hashes=_round(raw,observed_at)
            if previous is not None:
                require(current==previous,'HA route or metacluster identity changed between rounds')
                require(all((stamps[k]-times[k]).total_seconds()>=1 for k in stamps),'HA endpoint observations are not fresh rounds')
            previous,times=current,stamps;digests.append(hashes)
        servers,leader,peer_ids,_mesh=previous;sv=dict(servers);peers=dict(peer_ids);claims={x.pvc:x for x in first.active}
        durable=tuple(sorted((b.pod,sv[b.pod],peers[b.pod],b.statefulset_uid,b.pod_uid,b.container_id,b.restart_count,b.pvc,b.pvc_uid,b.volume,claims[b.pvc].volume_uid) for b in first.topology.brokers))
        require(len(durable)==3,'target storage evidence incomplete')
        return TargetReadyReceipt(j.digest(journal.encode()),cluster_uid,deployed_commit,i.cnpg_marker_sha256,
            observed_at.isoformat(),leader,durable,first.topology.services,tuple(digests))
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise q.QuiesceError('invalid HA target-ready observation',code='invalid_ha_target_ready') from exc


def _source_checkpoint(journal):
    require(isinstance(journal,j.Journal) and journal.phase=='ha_brokers_ready',
            'verified HA-ready journal required')
    return j.Journal(journal.identity,'standalone_resources_removed',journal.sequence-1,journal.evidence[:-1])


def _receipt_shape(receipt):
    require(type(receipt) is TargetReadyReceipt and receipt.leader in PODS and
            type(receipt.brokers) is tuple and len(receipt.brokers)==3 and
            all(type(row) is tuple and len(row)==11 for row in receipt.brokers),
            'malformed target broker receipt')
    require({row[0] for row in receipt.brokers}==set(PODS) and
            len({_server(row[1]) for row in receipt.brokers})==3 and
            len({_peer(row[2]) for row in receipt.brokers})==3,'duplicate target NATS identities')
    require(type(receipt.round_digests) is tuple and m.DRAIN_ZERO_CHECKS<=len(receipt.round_digests)<=m.MAX_DRAIN_CHECKS,
            'invalid target-ready observation digest count')
    for round_ in receipt.round_digests:
        require(type(round_) is tuple and len(round_)==9 and all(type(x) is tuple and len(x)==3 and
                isinstance(x[2],str) and j.SHA.fullmatch(x[2]) for x in round_) and
                {(x[0],x[1]) for x in round_}=={(n,e) for n in PODS for e in ENDPOINTS},
                'malformed ready receipt observation digests')


def _binding(journal,receipt,*,original):
    previous=_source_checkpoint(journal);i=journal.identity
    _receipt_shape(receipt)
    require(receipt.journal_sha256==j.digest(previous.encode()) and
            (receipt.cluster_uid,receipt.deployed_commit,receipt.cnpg_marker_sha256)==
            (i.cluster_uid,i.deployed_commit,i.cnpg_marker_sha256),
            'HA-ready receipt does not match the durable checkpoint')
    if original:
        require(journal.evidence[-1]==('ha_brokers_ready',receipt.sha256()),
                'HA-ready receipt does not match the durable checkpoint')


def _current(journal,receipt,current,observed_at):
    require(isinstance(current,storage.StorageEvidence),'verified HA storage required')
    require(isinstance(observed_at,datetime) and observed_at.tzinfo is not None,'timezone-aware staging observation required')
    stamp=datetime.fromisoformat(receipt.observed_at);require(stamp.tzinfo is not None,'receipt has no timezone')
    age=(observed_at-stamp).total_seconds();require(-2<=age<=m.MAX_HA_OBSERVATION_AGE_SECONDS,
            'HA-ready receipt stale; explicit recovery required')
    i=journal.identity
    require(receipt.services==current.topology.services and current.original==
            storage.RetainedClaim(storage.OLD,i.standalone_pvc_uid,i.standalone_volume,i.standalone_volume_uid),
            'target Service or retained old storage changed after readiness')
    active_claims={x.pvc:x for x in current.active}
    expect=tuple(sorted((b.pod,b.statefulset_uid,b.pod_uid,b.container_id,b.restart_count,b.pvc,b.pvc_uid,b.volume,active_claims[b.pvc].volume_uid)
                         for b in current.topology.brokers))
    require(tuple(sorted((r[0],*r[3:]) for r in receipt.brokers))==expect,
            'target Pod/container or durable store changed after readiness')


def require_staging_receipt(journal: j.Journal, receipt: TargetReadyReceipt,
                            current: storage.StorageEvidence, observed_at: datetime) -> None:
    """Require the original fresh durable HA-ready checkpoint."""
    try:
        _binding(journal,receipt,original=True)
        _current(journal,receipt,current,observed_at)
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise q.QuiesceError('invalid HA-ready staging receipt',code='invalid_ha_target_ready') from exc


def require_revalidated_staging_receipt(journal:j.Journal, original:TargetReadyReceipt,
        fresh:TargetReadyReceipt,current:storage.StorageEvidence,observed_at:datetime) -> None:
    """Check explicit new direct evidence without rewriting original history.

    The caller must obtain and authenticate fresh observations under the
    operation lock and preserve both receipts with the actual staging intent.
    A broker Pod/container may restart before any client can publish, but the
    same Service, StatefulSet, PVC/PV and meta peer identities must remain.
    """
    try:
        _binding(journal,original,original=True);_binding(journal,fresh,original=False)
        old_time=datetime.fromisoformat(original.observed_at);new_time=datetime.fromisoformat(fresh.observed_at)
        require(old_time.tzinfo is not None and new_time.tzinfo is not None and new_time>old_time,
                'revalidation must be a new direct observation')
        def persistent(receipt):
            return tuple(sorted((row[0],row[2],row[3],*row[7:]) for row in receipt.brokers))
        require(original.services==fresh.services and persistent(original)==persistent(fresh),
                'durable HA identity changed since original ready checkpoint')
        _current(journal,fresh,current,observed_at)
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise q.QuiesceError('invalid explicit HA revalidation',code='invalid_ha_target_ready') from exc
