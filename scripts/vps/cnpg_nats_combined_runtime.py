"""Read-only combined CNPG + HA candidate guard and deterministic render.

This is deliberately unavailable to ordinary up/down/restore/backup. The
caller holds the pending transition lock, authenticates the exact source
marker and journal, and verifies all applications, three broker PVCs/PVs,
retained original store, and all four PostgreSQL domains. No marker/phase is
written and no apply occurs. Final activation still needs independently
verified application acceptance and paired backup/restore.
"""
import json
from pathlib import Path

from scripts.vps import (cnpg_active_profile as active,cnpg_runtime as runtime,
    cnpg_nats_runtime_identity as identity,
    cnpg_nats_stage_render as render,nats_cutover_journal as j,
    nats_cutover_locked_source as locked,nats_cutover_storage as storage,
    nats_cutover_operations as op,nats_cutover_locked_target as target,
    nats_quiesce as q,nats_quiesce_read as read,nats_quiesce_k3s as k)


def require(value,message):
    if not value:
        raise q.QuiesceError(message,code='invalid_combined_runtime_candidate')


def candidate(*,journal,marker_raw,data,source,ha,jobs,verified_ca_configmaps=None):
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            type(marker_raw) is bytes and j.digest(marker_raw)==journal.identity.cnpg_marker_sha256,
            'combined candidate not bound to staged source CNPG marker')
    marker=active.parse_active_profile(marker_raw)
    stage=active.parse_stage_only_profile(postgres_image=marker.postgres_image,
        operator_image=marker.operator_image,storage_profile=marker.storage_profile,nats_profile=marker.nats_profile)
    i=journal.identity
    plan=render.compose(stage,data,source,ha,jobs,source_reviewed=i.standalone_render_sha256,target_reviewed=i.ha_render_sha256)
    omitted,preserved=runtime._filter_plan_ca_and_secrets(plan,verified_ca_configmaps=verified_ca_configmaps)
    streams=runtime.render_apply_streams(plan)
    return {'status':'combined-runtime-candidate-only','stage_only':True,'activation':False,
        'journal':j.digest(journal.encode()),'cnpg_profile':marker.as_dict(),'nats_profile':'ha',
        'source_sha256':i.standalone_render_sha256,'target_sha256':i.ha_render_sha256,
        'omitted_pending_ca_configmaps':omitted,'preserved_ca_configmaps':preserved,
        'candidate_streams':streams,'candidate_sha256':j.digest(locked.canonical(streams))}


def require_apps_ready(journal,states):
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            type(states) in (tuple,list) and len(states)==len(j.DEPLOYMENTS),'complete staged application inventory required')
    actual={x.name:x for x in states if type(x) is q.DeploymentState}
    require(set(actual)==set(j.DEPLOYMENTS),'unexpected app inventory')
    pods=set()
    for old in journal.identity.deployments:
        state=actual[old.name];ids={x.uid for x in state.pods}
        require(state.namespace==q.NAMESPACE and state.uid==old.uid and state.ready is True and
                type(state.replicas) is int and state.replicas==old.replicas and len(state.pods)==old.replicas and
                len(ids)==old.replicas and not ids.intersection(pods) and not ids.intersection(uid for _,uid in old.pods),
                'application is not at exact ready replacement inventory')
        pods.update(ids)
    return tuple(sorted(states,key=lambda x:x.name))


def require_only_reviewed_nats_and_no_siem(kubectl,ha):
    siem=runtime._kubectl_get_json(kubectl,('namespace','vault-siem','--ignore-not-found'),namespace=None,
        label='SIEM namespace observation',allow_empty=True)
    require(siem is None,'SIEM must remain independent of HA staging')
    inventory=runtime._kubectl_get_json(kubectl,('deployments,statefulsets,daemonsets,services,networkpolicies,configmaps','--all-namespaces'),
        namespace=None,label='combined workload inventory')
    require(not inventory.get('metadata',{}).get('continue'),'partial cluster inventory')
    items=runtime._list_items(inventory,'combined workload inventory',kinds=('List',),api_versions=('v1',),max_items=runtime.MAX_GUARD_OBJECTS)
    review=render.objects(ha);base=target._base_policies();review.update(base)
    allowed={key for key,obj in review.items() if key[1].startswith('nats-ha') or key[1]=='nats' or runtime._has_nats_ha_marker(obj)}|set(base)
    seen=set();observed={};labels=[{'app':'nats','broker':'nats-ha','peer':'nats-ha-'+letter} for letter in 'abc']
    for item in items:
        meta=item.get('metadata',{});name=meta.get('name');ns=meta.get('namespace');kind=item.get('kind')
        require(isinstance(name,str) and name and isinstance(kind,str),'invalid cluster resource identity')
        require(not (isinstance(ns,str) and ns.startswith('vault-siem') or name.startswith('vault-siem') or name=='opensearch'),
                'SIEM must remain separate')
        key=kind,name,ns
        if ns==q.NAMESPACE:
            require(key not in observed,'duplicate application namespace resource');observed[key]=item
        if key in base or name.startswith('nats-ha') or runtime._has_nats_ha_marker(item) or (ns==q.NAMESPACE and name=='nats'):
            require(key in allowed and key not in seen,'unexpected NATS resource or alternate broker');seen.add(key)
        if ns==q.NAMESPACE and kind=='Service' and key not in allowed:
            selector=item.get('spec',{}).get('selector')
            require(not (isinstance(selector,dict) and selector and any(all(label.get(k)==v for k,v in selector.items()) for label in labels)), 'alternate Service selects target broker')
        require(not (ns==q.NAMESPACE and name in ('nats-metrics','nats-config')), 'standalone broker resource remains')
    require(seen==allowed,'reviewed NATS HA resources missing')
    target._policy_guard(observed,review,labels,created=render.ADD)


def inspect(*,root,lock_fd,journal,marker_raw,data,source,ha,jobs,kubectl,timeout=120):
    root=Path(root);locked._guard(root,lock_fd,journal)
    require(not (root/'.env.nats_ha').exists() and not (root/'.env.nats_ha').is_symlink(),'HA marker already present during candidate verification')
    plan=candidate(journal=journal,marker_raw=marker_raw,data=data,source=source,ha=ha,jobs=jobs)
    marker=active.parse_active_profile(marker_raw);db=runtime._guard_database_runtime(marker,kubectl=kubectl)
    require_only_reviewed_nats_and_no_siem(kubectl,ha)
    transport=target.TargetTransport(journal.identity.cluster_uid);end=k.deadline(timeout)
    def inventory():
        return read.collect_inventory(transport,timeout=min(30,k.remaining(end)))
    before=inventory();apps=require_apps_ready(journal,before.snapshot.states)
    raw={name:transport.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(end))) for name,kind in locked.KINDS.items()}
    raw['pvs']=transport.volumes(timeout=min(30,k.remaining(end)))
    broker=storage.verify('ha',original=op._original(journal),**raw)
    after=inventory();require(before.versions==after.versions and require_apps_ready(journal,after.snapshot.states)==apps,
                              'workloads changed during combined inspection')
    locked._guard(root,lock_fd,journal)
    plan['database_guard']=db;plan['broker_count']=len(broker.active);plan['retained_original']=broker.original.name
    return plan


def require_recovered_apps_ready(journal,states):
    """Fresh recovery must never reuse the old Deployment or Pod identities."""
    require(type(journal) is j.Journal and journal.phase in ('ha_clients_staged','ha_verified') and
            type(states) in (tuple,list) and len(states)==len(j.DEPLOYMENTS),'complete recovered application inventory required')
    actual={x.name:x for x in states if type(x) is q.DeploymentState}
    require(set(actual)==set(j.DEPLOYMENTS),'unexpected recovered application inventory')
    old_deployments={x.uid for x in journal.identity.deployments}
    old_pods={uid for x in journal.identity.deployments for _,uid in x.pods}
    seen_deployments=set();seen_pods=set()
    for old in journal.identity.deployments:
        st=actual[old.name];pods={p.uid for p in st.pods}
        require(st.namespace==q.NAMESPACE and st.uid not in old_deployments|seen_deployments and st.ready is True and
                type(st.replicas) is int and st.replicas==old.replicas and len(st.pods)==len(pods)==old.replicas and
                not pods.intersection(old_pods|seen_pods|old_deployments|seen_deployments|{st.uid}),
                'fresh recovered application identity or replicas differ')
        require(st.uid not in seen_pods|old_pods,'recovered Deployment reuses a Pod identity')
        seen_deployments.add(st.uid);seen_pods.update(pods)
    return tuple(sorted(states,key=lambda x:x.name))


def _pending_runtime(root, record, journal, profile):
    """Require the durable pending operation appropriate to the target origin."""
    from scripts.vps import cnpg_activation as activation, cnpg_activation_entry as entry
    from scripts.vps import cnpg_backup_receipt as backup
    entry.require_lock(root)
    def absent(name):
        path=root/name
        require(not path.exists() and not path.is_symlink(), 'unexpected marker or interrupted operation: '+name)
    absent('.env.nats_ha');absent(j.NEXT_NAME)
    if record.origin=='migration':
        absent(j.RECOVERY_INTENT_NAME)
        locked._guard(root,8,journal)
        return journal.encode()
    absent('.env.cnpg');absent('.env.cluster');absent(j.JOURNAL_NAME)
    raw=entry.secure_read(root/j.RECOVERY_INTENT_NAME,j.MAX_BYTES,private=True)
    try:
        intent=json.loads(raw,object_pairs_hook=backup._pairs)
        require(type(intent) is dict and set(intent)=={'backup_id','checkpoint_sha256','target_cluster_uid','operation_id'},
                'invalid fresh recovery intent schema')
        backup.timestamp(intent['backup_id'])
        require(intent['target_cluster_uid']==record.cluster_uid and intent['checkpoint_sha256']==record.checkpoint_sha256,
                'fresh recovery intent differs from authenticated runtime identity')
    except (ValueError,TypeError,KeyError,UnicodeDecodeError,backup.BackupReceiptError) as exc:
        raise q.QuiesceError('invalid fresh recovery intent',code='invalid_combined_runtime_candidate') from exc
    pending=activation.read_transition_journal(root)
    require(pending is not None and pending.phase=='restore' and pending.operation_id==intent['operation_id'] and
            (pending.postgres_image,pending.operator_image,pending.storage_profile,pending.nats_profile)==
            (profile.postgres_image,profile.operator_image,profile.storage_profile,profile.nats_profile),
            'fresh recovery CNPG journal differs from staged intent')
    return raw,pending


def read_runtime_candidate(*,root,record,journal,marker_raw,source,ha,kubectl,scope,timeout=120):
    """Read-only revalidation of a separately authenticated identity record.

    This is an activation preflight component, not a coordinator. It does
    not authenticate the paired backup/recovery receipts, write a marker,
    clear an interrupted operation, open the edge or build an apply plan.
    An ordinary reconciliation must still refuse combined HA.
    """
    from scripts.vps import cnpg_activation_entry as entry
    root=Path(root);entry.require_lock(root)
    require(type(record) is identity.RuntimeIdentity and type(journal) is j.Journal and
            journal.phase=='ha_clients_staged' and record.scope==scope,
            'exact staged journal and authenticated identity record required')
    i=journal.identity
    require((record.deployed_commit,record.cnpg_marker_sha256,record.standalone_render_sha256,
             record.ha_render_sha256)==(i.deployed_commit,i.cnpg_marker_sha256,
             i.standalone_render_sha256,i.ha_render_sha256),'runtime record differs from source journal')
    require(type(marker_raw) is bytes and j.digest(marker_raw)==i.cnpg_marker_sha256,
            'exact source CNPG marker required')
    profile=active.parse_active_profile(marker_raw)
    require(entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()==record.deployed_commit,
            'deployed revision changed')
    uid=runtime._kubectl_get_json(kubectl,('namespace','kube-system'),namespace=None,label='runtime K3s identity')['metadata']['uid']
    require(uid==record.cluster_uid,'runtime K3s identity changed')
    require((uid==i.cluster_uid)==(record.origin=='migration'),'runtime origin differs from source cluster')
    pending=_pending_runtime(root,record,journal,profile)
    db=runtime._guard_database_runtime(profile,kubectl=kubectl)
    require_only_reviewed_nats_and_no_siem(kubectl,ha)
    tr=target.TargetTransport(uid);end=k.deadline(timeout)
    appcheck=require_apps_ready if record.origin=='migration' else require_recovered_apps_ready
    def apps():
        value=read.collect_inventory(tr,timeout=min(30,k.remaining(end)))
        return value,appcheck(journal,value.snapshot.states)
    def stores():
        raw={name:tr.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(end))) for name,kind in locked.KINDS.items()}
        pvs=tr.volumes(timeout=min(30,k.remaining(end)))
        if record.origin=='migration':
            return storage.verify('ha',original=op._original(journal),pvs=pvs,**raw)
        return storage.verify_fresh_ha(pvs=pvs,**raw)
    before,states=apps();first=stores()
    def verify(obs):
        return identity.verify_live(record,scope=scope,cluster_uid=uid,deployed_commit=record.deployed_commit,
            marker_raw=marker_raw,source=source,ha=ha,observation=obs)
    verify(first)
    material=target._tls_material(root);secrets=target._secret_receipt(tr,material,end)
    after,states_after=apps();second=stores();verify(second)
    require(target._tls_material(root)==material and target._secret_receipt(tr,material,end)==secrets,
            'TLS material or live Secret identity changed during observation')
    require_only_reviewed_nats_and_no_siem(kubectl,ha)
    require(runtime._guard_database_runtime(profile,kubectl=kubectl)==db,'database runtime changed during observation')
    require(_pending_runtime(root,record,journal,profile)==pending,'durable pending runtime changed during observation')
    require(entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()==record.deployed_commit,
            'deployed revision changed during observation')
    require(before==after and states==states_after and first==second,'runtime changed across observation')
    require(runtime._kubectl_get_json(kubectl,('namespace','kube-system'),namespace=None,
        label='runtime K3s identity')['metadata']['uid']==uid,'runtime K3s identity changed during observation')
    entry.require_lock(root)
    return {'status':'combined-runtime-read-only-preflight','activation':False,
        'identity_sha256':j.digest(record.encode()),'scope':scope,'database_guard':db,
        'broker_count':len(first.active),'retained_original':None if first.__class__ is storage.FreshStorageEvidence else first.original.pvc}


def verify_paired_runtime(*,root,record,journal,marker_raw,source,ha,kubectl,scope,paired_raw,paired_sha256,timeout=120):
    """Require both a trusted paired recovery candidate and actual live runtime.

    This is still a read-only gate. The caller must independently retain the
    paired digest, ensure the correct real/synthetic scope, and perform the
    separately reviewed activation/rollback protocol before any normal marker.
    """
    from scripts.vps import nats_combined_paired_receipt as pair
    proof=pair.verify_runtime_pair(raw=paired_raw,expected_sha256=paired_sha256,record=record,journal=journal,scope=scope)
    observed=read_runtime_candidate(root=root,record=record,journal=journal,marker_raw=marker_raw,source=source,ha=ha,kubectl=kubectl,scope=scope,timeout=timeout)
    require(proof==pair.verify_runtime_pair(raw=paired_raw,expected_sha256=paired_sha256,record=record,journal=journal,scope=scope),
            'paired proof changed across live verification')
    require(observed['identity_sha256']==j.digest(record.encode()) and observed['scope']==scope and observed['activation'] is False,
            'live preflight differs from paired candidate')
    return {'status':'paired-runtime-read-only-preflight','paired_sha256':paired_sha256,
            'identity_sha256':observed['identity_sha256'],'scope':scope,'broker_count':observed['broker_count'],
            'retained_original':observed['retained_original'],'activation':False,'restore_verified':False}
