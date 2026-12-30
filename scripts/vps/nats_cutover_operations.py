"""Pure, identity-constrained Kubernetes request builders for NATS cutover.

No subprocess, credentials or effect. A reviewed executor must hold the host
operation lock, read fresh complete inventories and durable journal, and use
server-side preconditions on the exact returned request. No PVC/PV delete
request can be constructed here.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass
import re
from typing import Any

from scripts.vps import nats_cutover_journal as j
from scripts.vps import nats_cutover_storage as s
from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_broker as b
from scripts.vps import cnpg_active_profile as active, cnpg_nats_stage_render as render
from scripts.vps import cnpg_operational_profile as cnpg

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


# Only the fixed namespace and exact broker subset of an independently
# reviewed render can be created. Policies precede any controller that could
# start a Pod. POST (not apply/replace) fails on a resource-name collision.
_HA_CREATE_PATHS = {
    'NetworkPolicy': '/apis/networking.k8s.io/v1/namespaces/vault-chat/networkpolicies',
    'ConfigMap': '/api/v1/namespaces/vault-chat/configmaps',
    'Service': '/api/v1/namespaces/vault-chat/services',
    'StatefulSet': '/apis/apps/v1/namespaces/vault-chat/statefulsets',
}
_HA_CREATE_ORDER = tuple(_HA_CREATE_PATHS)
_REMOVED_STANDALONE = ('statefulset/nats','service/nats-metrics','service/nats')


def _reviewed_combined_plan(i, *, cluster_uid, deployed_commit, cnpg_marker_raw,
                            profile, data, source, target, jobs):
    require(cluster_uid==i.cluster_uid and deployed_commit==i.deployed_commit,
            'cluster identity or deployed commit changed')
    require(type(cnpg_marker_raw) is bytes and j.digest(cnpg_marker_raw)==i.cnpg_marker_sha256,
            'CNPG active marker changed')
    marker=active.parse_active_profile(cnpg_marker_raw)
    require(isinstance(profile,active.CnpgActiveProfile) and profile.stage_only
            and not profile.active_marker and marker.as_dict()==profile.as_dict(),
            'stage profile does not match the retained CNPG marker')
    # The existing exact render validator independently pins the broker subset.
    plan=render.compose(profile,data,source,target,jobs,
        source_reviewed=i.standalone_render_sha256,target_reviewed=i.ha_render_sha256)
    require(plan['stage_only'] is True and plan['activation'] is False,
            'only a reviewed stage-only render is eligible')
    return plan


def create_ha_broker_requests(*, journal: j.Journal,
                              states: Sequence[q.DeploymentState],
                              cluster_uid: str, deployed_commit: str,
                              cnpg_marker_raw: bytes, profile: active.CnpgActiveProfile,
                              data: list, source: list, target: list, jobs: list,
                              configmaps: str | bytes, networkpolicies: str | bytes,
                              pvs: str | bytes, **raw: Any) -> tuple[Request, ...]:
    """Prepare ten create-only requests, never execute a cutover.

    This is deliberately not a partial-apply recovery or marker writer. The
    future executor must hold the host operation lock, authenticate the
    reviewed input, obtain fresh complete inventories and verify the actual
    TLS secrets before executing any request. Use POST and stop on collision;
    preserve partial resources for a separately reviewed recovery procedure.
    """
    require(isinstance(journal,j.Journal) and journal.phase=='standalone_resources_removed',
            'standalone resources must be removed before HA creation')
    require_applications_stopped(journal,states)
    i=journal.identity
    try:
        plan=_reviewed_combined_plan(i,cluster_uid=cluster_uid,deployed_commit=deployed_commit,
            cnpg_marker_raw=cnpg_marker_raw,profile=profile,data=data,source=source,target=target,jobs=jobs)
        s.verify_standalone_inactive(original=_original(journal),
            controller_uid=i.standalone_controller_uid,service_uids=i.standalone_services,
            removed_resources=_REMOVED_STANDALONE,pvs=pvs,**raw)
        s._list_document(configmaps,'ConfigMap inventory')
        s._list_document(networkpolicies,'NetworkPolicy inventory')
        cms=b._objects(configmaps,'v1','ConfigMap')
        policies=b._objects(networkpolicies,'networking.k8s.io/v1','NetworkPolicy')
        items=render.objects(plan['app']['items'])
        expected=render.objects(target)
        cm=render.cm_key(expected,r'nats-ha-config-[a-z0-9]{10}')
        keys=render.ADD|{cm,render.NATS}
        require(len(keys)==10 and all(items.get(k)==expected[k] for k in keys),
                'reviewed HA resource subset changed')
        require(cm[1] not in cms and not any(k[0]=='NetworkPolicy' and k[1] in policies for k in keys),
                'target ConfigMap or NetworkPolicy already exists')
        ordered=sorted(keys,key=lambda k:(_HA_CREATE_ORDER.index(k[0]),k[1]))
        # render.objects returned deep copies; the request body cannot mutate
        # any supplied render or allow a caller to change the source digest.
        return tuple(Request('POST',_HA_CREATE_PATHS[k[0]],expected[k]) for k in ordered)
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise q.QuiesceError('invalid reviewed HA creation input',code='invalid_cutover_action') from exc


def _declared_fields_equal(reviewed, observed):
    """Check every declared field; list additions are not implicit defaults."""
    if isinstance(reviewed,dict):
        return isinstance(observed,Mapping) and all(k in observed and
            _declared_fields_equal(v,observed[k]) for k,v in reviewed.items())
    if isinstance(reviewed,list):
        return isinstance(observed,list) and len(reviewed)==len(observed) and all(
            _declared_fields_equal(x,y) for x,y in zip(reviewed,observed))
    return type(reviewed) is type(observed) and reviewed==observed


def stage_auth_ha_client_request(*, journal: j.Journal,
                                 states: Sequence[q.DeploymentState],
                                 cluster_uid: str, deployed_commit: str,
                                 cnpg_marker_raw: bytes, profile: active.CnpgActiveProfile,
                                 data: list, source: list, target: list, jobs: list,
                                 observed: Mapping, source_spec_dryrun: Mapping,
                                 target_ready_receipt: Any, observed_at: Any,
                                 revalidated_receipt: Any = None,
                                 pvs: str | bytes, **raw: Any) -> Request:
    """Prepare only a preconditioned Auth replica-count configuration patch.

    This cannot start an application, publish a signal, establish provider
    health, or write a profile marker. A future executor must authenticate
    the review, independently create a server-side dry run of the reviewed
    source at zero replicas (source_spec_dryrun), verify TLS prerequisites,
    and hold the operation lock while taking fresh inventories.
    """
    require(isinstance(journal,j.Journal) and journal.phase=='ha_brokers_ready',
            'ready HA broker journal phase required')
    require_applications_stopped(journal,states)
    i=journal.identity
    try:
        plan=_reviewed_combined_plan(i,cluster_uid=cluster_uid,deployed_commit=deployed_commit,
            cnpg_marker_raw=cnpg_marker_raw,profile=profile,data=data,source=source,target=target,jobs=jobs)
        receipt=s.verify('ha',original=_original(journal),pvs=pvs,**raw)
        require(isinstance(receipt,s.StorageEvidence) and receipt.topology.topology==s.HA
                and receipt.original==_original(journal) and len(receipt.active)==3,
                'HA storage or endpoints are not verified')
        from scripts.vps import nats_cutover_target_ready as readiness
        if revalidated_receipt is None:
            readiness.require_staging_receipt(journal,target_ready_receipt,receipt,observed_at)
        else:
            readiness.require_revalidated_staging_receipt(journal,target_ready_receipt,revalidated_receipt,receipt,observed_at)
        standalone=cnpg.build_operational_plan(profile,data,source,jobs)
        old=render.objects(standalone['app']['items'])[render.AUTH]
        new=render.objects(plan['app']['items'])[render.AUTH]
        addition={'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'}
        candidate=copy.deepcopy(old);render.env(candidate).append(addition)
        require(candidate==new,'unreviewed Auth config changes')
        uid=next(d.uid for d in i.deployments if d.name=='auth')
        rv=_reference(observed,'apps/v1','Deployment','auth',uid)
        expected_spec=copy.deepcopy(old['spec']);expected_spec['replicas']=0
        require(isinstance(source_spec_dryrun,Mapping) and
                _declared_fields_equal(expected_spec,source_spec_dryrun) and
                observed['spec']==source_spec_dryrun,
                'live Auth spec differs from independently defaulted stopped source')
        containers=observed['spec']['template']['spec']['containers']
        require(len(containers)==1 and containers[0]['name']=='auth',
                'unexpected Auth container identity')
        env=render.env(observed)
        require(env==render.env(old) and not any(v['name']==addition['name'] for v in env),
                'Auth source environment changed')
        require([v for v in env if v['name']=='AUTH_PUSH_NATS_URL']==[
            {'name':'AUTH_PUSH_NATS_URL','value':'tls://nats:4222'}],
            'Auth must retain its TLS broker URL')
        return Request('PATCH','/apis/apps/v1/namespaces/vault-chat/deployments/auth',[
            {'op':'test','path':'/metadata/uid','value':uid},
            {'op':'test','path':'/metadata/resourceVersion','value':rv},
            {'op':'test','path':'/spec/replicas','value':0},
            {'op':'test','path':'/spec/template/spec/containers/0/name','value':'auth'},
            {'op':'test','path':'/spec/template/spec/containers/0/env','value':copy.deepcopy(env)},
            {'op':'add','path':'/spec/template/spec/containers/0/env/-','value':addition},
        ])
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise q.QuiesceError('invalid reviewed Auth client staging input',code='invalid_cutover_action') from exc
