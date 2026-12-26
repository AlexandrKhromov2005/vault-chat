"""Pure, identity-constrained Kubernetes request builders for NATS cutover.

No subprocess, credentials or effect. A reviewed executor must hold the host
operation lock, read fresh complete inventories and durable journal, and use
server-side preconditions on the exact returned request. No PVC/PV delete
request can be constructed here.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import re
from typing import Any

from scripts.vps import nats_cutover_journal as j
from scripts.vps import nats_cutover_storage as s
from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_broker as b

RV=re.compile(r'[1-9][0-9]{0,30}\Z')


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    body: dict | list


def require(condition, label):
    if not condition:raise q.QuiesceError(label,code='invalid_cutover_action')


def require_applications_stopped(journal: j.Journal, states: Sequence[q.DeploymentState]):
    require(isinstance(journal,j.Journal) and isinstance(states,(tuple,list)) and len(states)==len(j.DEPLOYMENTS), 'durable/actual deployment inventories required')
    actual={x.name:x for x in states if type(x) is q.DeploymentState}
    require(set(actual)==set(j.DEPLOYMENTS), 'workload inventory changed')
    for original in journal.identity.deployments:
        state=actual[original.name]
        require(state.namespace==q.NAMESPACE and state.uid==original.uid and type(state.replicas) is int and state.replicas==0 and state.pods==(), 'application is not exact original UID at zero')


def _reference(obj, api, kind, name, uid):
    require(isinstance(obj,Mapping) and obj.get('apiVersion')==api and obj.get('kind')==kind, 'wrong Kubernetes resource type')
    meta=obj.get('metadata')
    require(isinstance(meta,Mapping) and meta.get('namespace')==q.NAMESPACE and meta.get('name')==name and meta.get('uid')==uid and meta.get('deletionTimestamp') is None, 'wrong Kubernetes resource identity')
    version=meta.get('resourceVersion')
    require(isinstance(version,str) and RV.fullmatch(version) is not None, 'invalid resourceVersion')
    return version


def _original(journal):
    i=journal.identity
    return s.RetainedClaim(s.OLD,i.standalone_pvc_uid,i.standalone_volume,i.standalone_volume_uid)


def scale_standalone_to_zero(journal: j.Journal, states: Sequence[q.DeploymentState],
                             observed: Mapping, *, pvs: str | bytes, **raw: Any) -> Request:
    require(isinstance(journal,j.Journal) and journal.phase=='applications_quiesced', 'application quiesce journal phase required')
    require_applications_stopped(journal,states)
    i=journal.identity
    evidence=s.verify('prepare',pvs=pvs,**raw)
    require(isinstance(evidence,s.StorageEvidence) and evidence.topology.topology==s.STANDALONE and evidence.original==_original(journal) and evidence.topology.services==i.standalone_services and
            len(evidence.topology.brokers)==1 and evidence.topology.brokers[0].statefulset_uid==i.standalone_controller_uid, 'standalone inventory changed')
    resource_version=_reference(observed,'apps/v1','StatefulSet','nats',i.standalone_controller_uid)
    bound=b._objects(raw['statefulsets'],'apps/v1','StatefulSet')['nats'][0]
    require(_reference(bound,'apps/v1','StatefulSet','nats',i.standalone_controller_uid)==resource_version,'direct resource observation changed since inventory')
    spec=observed.get('spec')
    require(isinstance(spec,Mapping) and type(spec.get('replicas')) is int and spec['replicas']==1, 'source broker not at one replica')
    s._retention(observed)
    return Request('PATCH','/apis/apps/v1/namespaces/vault-chat/statefulsets/nats',[
        {'op':'test','path':'/metadata/uid','value':i.standalone_controller_uid},
        {'op':'test','path':'/metadata/resourceVersion','value':resource_version},
        {'op':'test','path':'/spec/replicas','value':1},
        {'op':'replace','path':'/spec/replicas','value':0},
    ])


def delete_standalone_resource(journal: j.Journal, states: Sequence[q.DeploymentState],
                               *, kind: str, name: str, observed: Mapping,
                               pvs: str | bytes, **raw: Any) -> Request:
    require(isinstance(journal,j.Journal), 'durable cutover journal required')
    sequence={
        'standalone_stopped':((), 'StatefulSet','nats'),
        'standalone_controller_removed':(('statefulset/nats',),'Service','nats-metrics'),
        'standalone_metrics_removed':(('statefulset/nats','service/nats-metrics'),'Service','nats'),
    }
    require(journal.phase in sequence, 'standalone deletion phase required')
    prior,expected_kind,expected_name=sequence[journal.phase]
    require((kind,name)==(expected_kind,expected_name),'resource not eligible for this broker cutover phase')
    require_applications_stopped(journal,states)
    i=journal.identity
    s.verify_standalone_inactive(original=_original(journal),controller_uid=i.standalone_controller_uid,
        service_uids=i.standalone_services,removed_resources=prior,pvs=pvs,**raw)
    if kind=='StatefulSet':
        api,uid,path='apps/v1',i.standalone_controller_uid,'/apis/apps/v1/namespaces/vault-chat/statefulsets/nats'
        bound=b._objects(raw['statefulsets'],api,kind)[name][0]
    else:
        api,uid,path='v1',dict(i.standalone_services)[name],f'/api/v1/namespaces/vault-chat/services/{name}'
        bound=b._objects(raw['services'],api,kind)[name][0]
    rv=_reference(observed,api,kind,name,uid)
    require(_reference(bound,api,kind,name,uid)==rv,'direct resource observation changed since inventory')
    return Request('DELETE',path,{'apiVersion':'v1','kind':'DeleteOptions','preconditions':{'uid':uid,'resourceVersion':rv},'propagationPolicy':'Foreground'})
