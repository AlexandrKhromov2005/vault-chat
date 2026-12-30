"""Deterministic combined CNPG/NATS reconciliation candidate.

The existing trusted CNPG adapter transforms all four database domains,
then the accepted NATS overlay replaces only the exact reviewed broker
resources. Public CA placeholders are never in apply streams, and the live
runtime is independently checked before and after rendering. This helper
never applies, installs, opens ingress, or selects a normal active profile.
"""
from scripts.vps import (cnpg_active_profile as active,cnpg_runtime as db,
    cnpg_nats_stage_render as render,cnpg_nats_runtime_identity as identity,
    cnpg_nats_combined_runtime as runtime,cnpg_nats_combined_intent as intent,
    nats_cutover_provider_intent as canonical,nats_cutover_journal as j,
    nats_combined_fresh_restore as fresh,nats_quiesce as q)


def require(ok,message):
    if not ok:raise q.QuiesceError(message,code='invalid_combined_reconciliation_plan')


def build(*,record,journal,marker_raw,data,source,ha,jobs,data_sha256,jobs_sha256):
    """Pure exact render; data and jobs require separately reviewed digests."""
    require(type(record) is identity.RuntimeIdentity and type(journal) is j.Journal and journal.phase=='ha_clients_staged',
            'exact staged runtime record required')
    i=journal.identity
    require((record.deployed_commit,record.cnpg_marker_sha256,record.standalone_render_sha256,record.ha_render_sha256)==
            (i.deployed_commit,i.cnpg_marker_sha256,i.standalone_render_sha256,i.ha_render_sha256) and
            (record.cluster_uid==i.cluster_uid)==(record.origin=='migration'), 'runtime does not match reviewed operation')
    require(type(marker_raw) is bytes and j.digest(marker_raw)==record.cnpg_marker_sha256,'source marker differs')
    require(all(identity.matches(j.SHA,x) for x in (data_sha256,jobs_sha256)) and
            render.digest(data)==data_sha256 and render.digest(jobs)==jobs_sha256,'reviewed data or migration Job render differs')
    marker=active.parse_active_profile(marker_raw)
    profile=active.parse_stage_only_profile(postgres_image=marker.postgres_image,operator_image=marker.operator_image,
        storage_profile=marker.storage_profile,nats_profile=marker.nats_profile)
    plan=render.compose(profile,data,source,ha,jobs,source_reviewed=record.standalone_render_sha256,target_reviewed=record.ha_render_sha256)
    require(plan['activation'] is False and plan['stage_only'] is True,'unexpected active render')
    omitted,_=db._filter_plan_ca_and_secrets(plan,verified_ca_configmaps=None)
    streams=db.render_apply_streams(plan)
    # The candidate is not an active profile and cannot be passed directly to
    # the ordinary singleton CNPG or standalone NATS reconciliation functions.
    return {'status':'combined-reconciliation-candidate','scope':record.scope,'activation':False,'stage_only':True,
            'runtime_identity_sha256':j.digest(record.encode()),'data_sha256':data_sha256,'jobs_sha256':jobs_sha256,
            'omitted_public_ca_configmaps':omitted,'layer_sha256':{k:j.digest(v.encode()) for k,v in streams.items()},
            'apply':streams}


def prepare(*,cluster,expected_intent_sha256,record,journal,marker_raw,data,source,ha,jobs,
            data_sha256,jobs_sha256,scope,paired_raw,paired_sha256):
    """Verify locked intent and live runtime on both sides of pure render."""
    root=cluster.ROOT
    bound=dict(root=root,expected_sha256=expected_intent_sha256,record=record,journal=journal,marker_raw=marker_raw,
        scope=scope,paired_raw=paired_raw,paired_sha256=paired_sha256)
    observed=dict(root=root,record=record,journal=journal,marker_raw=marker_raw,source=source,ha=ha,
        kubectl=cluster.kubectl,scope=scope,paired_raw=paired_raw,paired_sha256=paired_sha256)
    first=intent.require_bound(**bound);fresh._edge_and_apps_zero(cluster,staged=False)
    live=runtime.verify_paired_runtime(**observed)
    candidate=build(record=record,journal=journal,marker_raw=marker_raw,data=data,source=source,ha=ha,jobs=jobs,
        data_sha256=data_sha256,jobs_sha256=jobs_sha256)
    require(live==runtime.verify_paired_runtime(**observed),'paired runtime changed across rendering')
    fresh._edge_and_apps_zero(cluster,staged=False);require(first==intent.require_bound(**bound),'durable intent changed')
    require(candidate['runtime_identity_sha256']==live['identity_sha256'] and scope==candidate['scope']==live['scope'] and
            live['activation'] is False and live['restore_verified'] is False,'candidate differs from live verified runtime')
    candidate['intent_sha256']=expected_intent_sha256
    candidate['plan_sha256']=j.digest(canonical._canonical({k:v for k,v in candidate.items() if k!='apply'}))
    return candidate


def _objects(stream):
    objects=db.parse_json_stream(stream,label='combined reconciliation API response')
    result={}
    for obj in objects:
        m=obj['metadata'];key=(obj['apiVersion'],obj['kind'],m.get('namespace'),m['name'])
        require(key not in result,'duplicate reconciliation resource')
        result[key]=obj
    return result


def _steady(obj):
    """Keep every persisted desired field, except API bookkeeping/status."""
    import copy
    result=copy.deepcopy(obj);result.pop('status',None)
    meta=result['metadata']
    for name in ('resourceVersion','managedFields','creationTimestamp','generation','selfLink'):
        meta.pop(name,None)
    return result


def preflight_stream(cluster,layer,stream):
    """Shared existing-only server dry run; never changes Kubernetes objects."""
    require(layer in ('data','app'),'only data/app existing reconciliation supported')
    expected=_objects(stream)
    before=_objects(cluster.kubectl('get','-f','-','-o','json',namespace=None,stdin=stream,capture=True))
    require(set(before)==set(expected),'missing or unexpected live reconciliation resources in '+layer)
    dry=_objects(cluster.kubectl('apply','--server-side','--dry-run=server','--field-manager=vault-chat','-f','-','-o','json',namespace=None,stdin=stream,capture=True))
    require(set(dry)==set(before),'API dry-run resource set differs in '+layer)
    for key in before:
        name='/'.join(str(part) for part in key)
        meta=before[key]['metadata'];uid=meta.get('uid')
        require(identity.matches(j.UID,uid) and meta.get('deletionTimestamp') is None and dry[key]['metadata'].get('uid')==uid,'missing, replaced or deleting resource: '+name)
        require(_steady(before[key])==_steady(dry[key]),'server reconciliation would change reviewed live resource: '+name)
    after=_objects(cluster.kubectl('get','-f','-','-o','json',namespace=None,stdin=stream,capture=True))
    require(set(after)==set(before) and all(_steady(after[key])==_steady(before[key]) for key in before),'resource changed during reconciliation dry run')
    return {'objects':len(before),'stream_sha256':j.digest(stream.encode())},stream


def preflight_existing(*,cluster,expected_plan_sha256,**args):
    """Exercise the normal server-side reconciliation contract while fenced.

    This is the last safe opportunity to detect field manager conflicts,
    missing resources, or a render that would silently rescale an accepted
    deployment. Never reapply CNPG CRs, run migration Jobs, overwrite CA or
    secret material, or create/recreate a resource as part of this check.
    Normal data/app reconciliation uses the same server-side field manager.
    """
    import copy,json
    candidate=prepare(cluster=cluster,**args)
    require(candidate['plan_sha256']==expected_plan_sha256,'independently accepted plan differs')
    journal=args['journal'];desired_replicas={x.name:x.replicas for x in journal.identity.deployments}
    checked={};streams={}
    for layer in ('data','app'):
        desired=_objects(candidate['apply'][layer]);items=[]
        for key,obj in desired.items():
            adjusted=copy.deepcopy(obj)
            if key[1]=='Deployment' and key[2]=='vault-chat' and key[3] in desired_replicas:
                adjusted['spec']['replicas']=desired_replicas[key[3]]
            items.append(adjusted)
        stream=json.dumps({'apiVersion':'v1','kind':'List','items':items},sort_keys=True,separators=(',',':'))
        checked[layer],normalized=preflight_stream(cluster,layer,stream)
        streams[layer]=normalized
    # Verify the exact same paired runtime and durable intent again, even if
    # the API accepted every desired field. A dry-run cannot grant activation.
    require(prepare(cluster=cluster,**args)==candidate,'combined candidate changed during API preflight')
    return {'status':'combined-existing-reconciliation-preflight','activation':False,'plan_sha256':expected_plan_sha256,
            'checked':checked,'apply':streams}
