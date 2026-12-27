"""Pure, fail-closed internal resume plan; no cluster IO or ingress activation.

The locked executor must authenticate the appropriate broker receipt, hold the
host lock, persist an exact resume intent before mutation, verify the target
secrets/provider scope separately, and collect independent server defaulted
zero-replica specs and full live workload inventories. This helper cannot
start a workload or certify provider/queue readiness.
"""
from __future__ import annotations

import copy
from scripts.vps import (
    nats_cutover_journal as j, nats_cutover_operations as op,
    nats_quiesce as q,
    cnpg_nats_stage_render as render,
)

ORDER=('auth','chat','calls','media')
PATH='/apis/apps/v1/namespaces/vault-chat/deployments/'


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_internal_resume')


def reviewed_zero_apps(*,journal,marker,profile,data,source,target,jobs):
    """Use the same locked reviewed render and original stored replica counts."""
    require(isinstance(journal,j.Journal) and journal.phase in ('ha_clients_staged','rollback_standalone_ready'),
            'authenticated target/source checkpoint required before internal resume')
    i=journal.identity
    combined=op._reviewed_combined_plan(i,cluster_uid=i.cluster_uid,deployed_commit=i.deployed_commit,
        cnpg_marker_raw=marker,profile=profile,data=data,source=source,target=target,jobs=jobs)
    if journal.phase=='rollback_standalone_ready':
        from scripts.vps import cnpg_operational_profile as cnpg
        combined=cnpg.build_operational_plan(profile,data,source,jobs)
    items=render.objects(combined['app']['items']);result={}
    for identity in i.deployments:
        obj=copy.deepcopy(items[('Deployment',identity.name,q.NAMESPACE)])
        require(obj['spec']['replicas']==identity.replicas,'reviewed replica count differs from original identity')
        obj['spec']['replicas']=0;result[identity.name]=obj
    return result


def validate_internal_prefix(*,journal,reviewed,defaults,observed,states,resumed):
    """Choose only the next original internal Deployment; Gateway stays zero.

    `resumed` must be a durable, authenticated, observed prefix supplied by
    the locked executor, never operator-entered names or an unverified hint.
    Exact pod identities and ready counts must be present in the independent
    live inventory at each step. An ambiguous previous request cannot be retried.
    """
    require(isinstance(journal,j.Journal) and journal.phase in ('ha_clients_staged','rollback_standalone_ready'),
            'wrong journal phase for internal resume')
    require(type(resumed) is tuple and len(resumed)<=len(ORDER) and resumed==ORDER[:len(resumed)],
            'resume receipts are not the exact internal prefix')
    required=set(j.DEPLOYMENTS)
    require(all(type(x) is dict and set(x)==required for x in (reviewed,defaults,observed)) and
            type(states) in (tuple,list) and len(states)==len(required), 'incomplete exact app inventory')
    actual={x.name:x for x in states if type(x) is q.DeploymentState}
    require(set(actual)==required,'unexpected app inventory')
    pod_ids=[p.uid for state in actual.values() for p in state.pods]
    require(len(pod_ids)==len(set(pod_ids)),'duplicate live Pod identities across applications')
    identity={x.name:x for x in journal.identity.deployments}
    versions={}
    for n in j.DEPLOYMENTS:
        item,default,live=reviewed[n],defaults[n],observed[n];original=identity[n];state=actual[n]
        require(item.get('apiVersion')=='apps/v1' and item.get('kind')=='Deployment' and
                item.get('metadata',{}).get('name')==n and item['metadata'].get('namespace')==q.NAMESPACE and
                item['spec']['replicas']==0 and type(default) is dict and default.get('replicas')==0 and
                op._declared_fields_equal(item['spec'],default),'reviewed independently defaulted stopped spec differs')
        versions[n]=op._reference(live,'apps/v1','Deployment',n,original.uid)
        wanted=copy.deepcopy(default);wanted['replicas']=original.replicas if n in resumed else 0
        require(live.get('spec')==wanted and state.namespace==q.NAMESPACE and state.uid==original.uid and
                type(state.replicas) is int and state.replicas==wanted['replicas'],'live Deployment identity or full spec differs')
        if n in resumed:
            require(state.ready is True and len(state.pods)==original.replicas and
                    not ({p.uid for p in state.pods}&{uid for _,uid in original.pods}) and
                    len({p.uid for p in state.pods})==original.replicas,'resumed Deployment is not independently ready/new')
        else:require(state.pods==(),'stopped Deployment has a Pod')
    return identity,versions


def next_internal_request(*,journal,reviewed,defaults,observed,states,resumed):
    require(len(resumed)<len(ORDER),'all internal services are already ready; gateway is not authorized')
    identity,versions=validate_internal_prefix(journal=journal,reviewed=reviewed,defaults=defaults,observed=observed,states=states,resumed=resumed)
    name=ORDER[len(resumed)]
    # The observed full spec is an additional CAS precondition: UID/RV alone
    # must not authorize a changed or unexpected workload spec.
    spec=copy.deepcopy(observed[name]['spec']);original=identity[name]
    return op.Request('PATCH',PATH+name,[
        {'op':'test','path':'/metadata/uid','value':original.uid},
        {'op':'test','path':'/metadata/resourceVersion','value':versions[name]},
        {'op':'test','path':'/spec','value':spec},
        {'op':'replace','path':'/spec/replicas','value':original.replicas}])
