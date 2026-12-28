"""Fresh CNPG + drained NATS-HA recovery, stage only, with all apps at zero.

The operator passes a verified private handoff and an independently retained
checkpoint digest. No public edge, active marker, live migration replay or
ordinary restore fallback. All five applications remain stopped until a
separate recovery acceptance verifies the actual provider replay semantics.
"""
import base64
from datetime import datetime,timezone
import json,os,secrets,stat,tarfile,time
from pathlib import Path

from scripts.vps import (archive,cnpg_activation as activation,cnpg_activation_entry as entry,
    cnpg_fresh_restore as fresh,cnpg_runtime as runtime,cnpg_stage_install as staging,
    cnpg_nats_combined_runtime as combined,cnpg_nats_stage_render as render,
    nats_combined_restore_handoff as handoff,nats_cutover_journal as j,
    nats_cutover_locked_target as target,nats_cutover_target_ready as ready,
    nats_cutover_storage as storage,nats_combined_stage_receipt as receipt,
    nats_quiesce as q,nats_quiesce_k3s as k)


def require(ok,message):
    if not ok:raise fresh.FreshRestoreError(message)


def _get(cluster,kind,*names,namespace='vault-chat'):
    return json.loads(cluster.kubectl('get',kind,*names,'-o','json',namespace=namespace,capture=True))


def _uid(cluster):
    uid=_get(cluster,'namespace','kube-system',namespace=None)['metadata']['uid']
    require(isinstance(uid,str) and j.UID.fullmatch(uid),'invalid fresh cluster identity')
    return uid


def _edge_and_apps_zero(cluster,*,staged):
    require(cluster.host_ports_free() and cluster.private_edge_ports_free(),'fresh recovery edge is listening')
    for kind in ('deployment','statefulset','pods'):
        require(not _get(cluster,kind,namespace=cluster.EDGE)['items'],'edge workload present during fresh recovery')
    if staged:
        states=_get(cluster,'deployments')['items'];apps={x['metadata']['name']:x for x in states if x['metadata']['name'] in j.DEPLOYMENTS}
        require(set(apps)==set(j.DEPLOYMENTS) and all(type(x['spec'].get('replicas')) is int and x['spec']['replicas']==0 and x.get('status',{}).get('replicas',0)==0 for x in apps.values()),'applications must stay at zero replicas')
        pods=_get(cluster,'pods')['items'];require(not any(x['metadata'].get('labels',{}).get('app') in j.DEPLOYMENTS for x in pods),'application Pod present during recovery')


def _zero_app_stream(stream):
    obj=json.loads(stream);names=set()
    for item in obj['items']:
        if item['kind']=='Deployment' and item['metadata']['name'] in j.DEPLOYMENTS:
            name=item['metadata']['name'];require(name not in names and type(item['spec'].get('replicas')) is int and item['spec']['replicas']>0,'unexpected app source replica state')
            names.add(name);item['spec']['replicas']=0
    require(names==set(j.DEPLOYMENTS),'incomplete five-app source render')
    return json.dumps(obj,sort_keys=True,separators=(',',':'))


def _new_storage(transport,checkpoint):
    raw={name:transport.read_list(kind,q.NAMESPACE,timeout=20) for name,kind in {'services':'services','statefulsets':'statefulsets','pods':'pods','claims':'persistentvolumeclaims','slices':'endpointslices'}.items()}
    # A fresh restore has no original standalone disk. Still demand actual
    # Retain PV/PVC binding, exact endpoint identities and no alternate store.
    evidence=storage.verify_fresh_ha(pvs=transport.volumes(timeout=20),**raw)
    inventory=evidence.topology
    old=checkpoint['broker_inventory']['brokers'];require(len(old)==3,'source checkpoint broker inventory incomplete')
    for name in ('statefulset_uid','pod_uid','pvc_uid','container_id','volume'):
        require(not ({getattr(x,name) for x in inventory.brokers}&{x[name] for x in old}),'fresh broker reused source identity')
    require(not ({uid for _,uid in inventory.services}&{uid for _,uid in checkpoint['broker_inventory']['services']}),'fresh broker Service reused source identity')
    return evidence


def _new_inventory(transport,checkpoint):
    return _new_storage(transport,checkpoint).topology


def _fresh_broker_gate(cluster,uid,checkpoint,material,*,timeout=180):
    transport=target.TargetTransport(uid);deadline=k.deadline(timeout)
    while True:
        try:
            before=_new_inventory(transport,checkpoint)
            def round_once():
                raw={item.pod:{name:transport.monitor(item,name,timeout=min(15,k.remaining(deadline))) for name in ready.ENDPOINTS} for item in before.brokers}
                return ready._round(raw,datetime.now(timezone.utc))[0]
            a=round_once();time.sleep(2);b=round_once()
            require(a==b and before==_new_inventory(transport,checkpoint),'fresh empty HA identity changed')
            target._secret_receipt(transport,material,deadline)
            _edge_and_apps_zero(cluster,staged=True)
            return before
        except (q.QuiesceError,fresh.FreshRestoreError,ValueError,RuntimeError):
            if k.remaining(deadline)<3:raise
            time.sleep(2)


def stage(*,cluster,directory,expected_sha256,operator_artifact,source,target_render):
    root=cluster.ROOT;entry.require_lock(root)
    require(root==Path('/opt/vault-chat') and cluster.compose_project()=='vault-chat','standard fresh K3s root required')
    cluster.require_fresh_restore_target()
    for name in ('.env.vps','.env.monitoring','.env.rpc','.env.push','.env.email','.env.preview','.env.nats_ha','secrets'):
        p=root/name;require(not p.exists() and not p.is_symlink(),'fresh recovery configuration already exists')
    directory=Path(directory);proof=handoff.verify_prepared(directory,expected_sha256)
    journal=j.decode(entry.secure_read(directory/handoff.JOURNAL,j.MAX_BYTES,private=True))
    checkpoint=json.loads(entry.secure_read(directory/handoff.CHECKPOINT,128*1024,private=True))
    uid=_uid(cluster);require(uid!=journal.identity.cluster_uid,'fresh recovery must use a distinct K3s cluster')
    revision=proof['source_commit'];require(entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()==revision,'source checkout differs from checkpoint revision')
    with tarfile.open(directory/'config.tar.gz') as tar:
        archive._verify_config_archive(tar)
        with tar.extractfile('.env.cnpg') as f:marker=f.read(archive.MAX_CNPG_MARKER_BYTES+1)
        with tar.extractfile('.env.vps') as f:text=f.read(entry.MAX_ENV_BYTES+1).decode('utf-8')
    require(len(text.encode())<=entry.MAX_ENV_BYTES and j.digest(marker)==journal.identity.cnpg_marker_sha256,'archived source marker or selector differs')
    tags=[line.split('=',1)[1] for line in text.splitlines() if line.startswith('VAULT_IMAGE_TAG=')]
    require(len(tags)==1,'unique archived image selector required');entry.verify_image_revisions(cluster,tags[0],revision)
    require(all(f'vault-chat/{name}:{tags[0]}' in (directory/'images.txt').read_text().replace('docker.io/','').splitlines() for name in cluster.IMAGES),'exact original application images absent from backup')
    require(render.digest(source)==journal.identity.standalone_render_sha256 and render.digest(target_render)==journal.identity.ha_render_sha256,'reviewed source or HA render drift')
    profile=fresh.restore_profile(directory);operator=entry.secure_read(operator_artifact,staging.OPERATOR_YAML_BYTES);staging.pinned_operator_yaml(operator,profile)
    cluster.check_restore_archive(directory/'config.tar.gz')
    # No legacy marker or normal activation is ever written, even on failure.
    op=secrets.token_hex(16);identity=activation._create_journal(root,op,profile,'preflight')
    payload=json.dumps({'backup_id':proof['backup_id'],'checkpoint_sha256':expected_sha256,'target_cluster_uid':uid,'operation_id':op},sort_keys=True).encode()+b'\n'
    fd=os.open(root/j.RECOVERY_INTENT_NAME,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(payload);f.flush();os.fsync(f.fileno())
    activation._fsync_directory(root)
    fresh.extract_configuration(directory,root)
    values=cluster.environment(root/'.env.vps');require(values['VAULT_IMAGE_TAG']==tags[0] and cluster.push_enabled(),'restored image selector or push profile differs')
    require(cluster.configured_preview() is None,'fresh combined preview recovery requires separate acceptance')
    require(cluster.monitoring_configured(),'archived monitoring configuration absent')
    cluster.validate_restored_monitoring(root,values);cluster.k3s_transition.preflight(root,values['PUBLIC_IP'],cluster.run,prefer_cached=True,ha=True)
    activation._update_journal_phase(root,identity,op,profile,'operator')
    cluster.stage_base(values);material=target._tls_material(root)
    entries=[{'apiVersion':'v1','kind':'Secret','metadata':{'name':name,'namespace':q.NAMESPACE},'type':'Opaque','data':{key:base64.b64encode(raw).decode() for key,raw in vals.items()}} for name,vals in material.items() if name!='rpc-nats']
    require(len(entries)==3,'three verified leaf route Secrets required');cluster.apply(json.dumps({'apiVersion':'v1','kind':'List','items':entries}))
    staging.FreshRestoreStageInstaller(profile=profile,operator_yaml=operator,kubectl=cluster.kubectl).stage()
    cluster.k3s_runtime._load_verified_application_cas(cluster.kubectl)
    activation._update_journal_phase(root,identity,op,profile,'restore')
    restored=fresh.restore_databases(cluster,directory,profile)
    runtime._guard_database_runtime(profile,kubectl=cluster.kubectl)
    layers={name:runtime._render_layer(name,render=cluster.render,values=values,manifests=cluster.MANIFESTS,kubectl=cluster.kubectl) for name in ('data','jobs')}
    plan=combined.candidate(journal=journal,marker_raw=marker,data=layers['data'],source=source,ha=target_render,jobs=layers['jobs'])
    streams=plan['candidate_streams'];cluster.data_layer(values,plan={'apply':streams})
    media_count=fresh.restore_objects(cluster,directory)
    _edge_and_apps_zero(cluster,staged=False)
    cluster.apply(streams['jobs']);cluster.finish_jobs()
    cluster.apply(_zero_app_stream(streams['app']));cluster.rollout('statefulset',*q.expected_topology('ha').statefulsets)
    combined.require_only_reviewed_nats_and_no_siem(cluster.kubectl,target_render)
    inventory=_fresh_broker_gate(cluster,uid,checkpoint,material)
    runtime._guard_database_runtime(profile,kubectl=cluster.kubectl);_edge_and_apps_zero(cluster,staged=True)
    require(_uid(cluster)==uid and all(not (root/name).exists() and not (root/name).is_symlink() for name in ('.env.cnpg','.env.cluster','.env.nats_ha')),'unexpected active marker or target identity')
    require(handoff.verify_prepared(directory,expected_sha256)==proof,'handoff changed during restore')
    observed=_new_storage(target.TargetTransport(uid),checkpoint)
    require(observed.topology==inventory,'fresh broker identity changed at stage receipt')
    evidence=receipt.bind(journal=journal,handoff=proof,scope=checkpoint['scope'],target_uid=uid,restored=restored,
        media_hashes=fresh.tar_hashes(directory/'media-objects.tar.gz'),media_count=media_count,storage=observed)
    _edge_and_apps_zero(cluster,staged=True);entry.require_lock(root)
    return {'stage_evidence':json.loads(evidence),'stage_evidence_sha256':j.digest(evidence),'recovered_domains':sorted(restored),'database_members_verified':12,'media_objects_verified':media_count,'brokers_verified':len(inventory.brokers),'target_cluster_uid':uid,'applications_zero':True,'edge_fenced':True,'restore_verified':False,'activation':False}
