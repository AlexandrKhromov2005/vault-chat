"""Fresh stage of the NEW contained-runtime backup on an isolated fixture.

This path never pretends that the historical migration journal is the source.
It accepts an independently pinned new private handoff, insists on a different
K3s UID and disjoint real broker storage, and leaves all applications and edge
at zero. No marker activation or provider replay is authorized here.
"""
from dataclasses import asdict
import base64,json,os,secrets,socket,tarfile
from pathlib import Path
from scripts.vps import (archive,cnpg_activation as activation,
    cnpg_activation_entry as entry,cnpg_fresh_restore as fresh,cnpg_runtime as runtime,
    cnpg_stage_install as staging,cnpg_nats_combined_runtime as combined,
    cnpg_nats_post_restore_handoff as handoff,cnpg_nats_runtime_identity as identity,
    cnpg_nats_stage_render as render,nats_combined_fresh_restore as previous,
    nats_cutover_journal as j,nats_cutover_locked_target as target,nats_quiesce as q,
    nats_cutover_provider_intent as canonical)

require=previous.require


def _distinct_storage(record,observation):
    stores,old=identity._evidence(observation,'fresh-recovery')
    require(old is None,'fresh restore cannot retain an earlier store')
    source=record.active_stores
    require(not ({x.uid for x in stores}|{x.volume_uid for x in stores}) &
        ({x.uid for x in source}|{x.volume_uid for x in source}) and
        not {x.volume for x in stores}&{x.volume for x in source},'fresh restore reused source HA storage')
    return stores


def _plan(record,marker,profile,data,source,ha,jobs):
    require(j.digest(marker)==record.cnpg_marker_sha256,'new handoff source marker differs from recovered runtime')
    plan=render.compose(profile,data,source,ha,jobs,source_reviewed=record.standalone_render_sha256,target_reviewed=record.ha_render_sha256)
    runtime._filter_plan_ca_and_secrets(plan,verified_ca_configmaps=None)
    return runtime.render_apply_streams(plan)


def _replicas(stream):
    values={item['metadata']['name']:item['spec']['replicas'] for item in json.loads(stream)['items']
        if item['kind']=='Deployment' and item['metadata']['name'] in j.DEPLOYMENTS}
    require(set(values)==set(j.DEPLOYMENTS) and all(type(n) is int and 0<n<=j.MAX_REPLICAS for n in values.values()),'invalid reviewed application replicas')
    return values


def stage(*,cluster,directory,record_sha256,checkpoint_sha256,receipt_sha256,attempt_sha256,operator_artifact,source,ha):
    root=cluster.ROOT;entry.require_lock(root)
    require(os.geteuid()==0 and socket.gethostname()=='vault-k3s-restore-test' and root==Path('/opt/vault-chat') and
        cluster.compose_project()=='vault-chat','explicit disposable synthetic fresh recovery target required')
    cluster.require_fresh_restore_target()
    for name in ('.env.vps','.env.monitoring','.env.rpc','.env.push','.env.email','.env.preview','.env.nats_ha','secrets'):
        p=root/name;require(not p.exists() and not p.is_symlink(),'fresh recovery configuration already exists')
    directory=Path(directory);pins=dict(record_sha256=record_sha256,checkpoint_sha256=checkpoint_sha256,
        receipt_sha256=receipt_sha256,attempt_sha256=attempt_sha256)
    proof=handoff.verify_prepared(directory,**pins)
    record=identity.decode(entry.secure_read(directory/handoff.RUNTIME,j.MAX_BYTES,private=True),expected_sha256=record_sha256)
    raw=entry.secure_read(directory/handoff.CHECKPOINT,canonical.MAX_BYTES,private=True)
    require(j.digest(raw)==checkpoint_sha256 and record.scope==proof['scope']=='synthetic-fixture' and record.origin=='fresh-recovery',
        'exact new synthetic source checkpoint required')
    checkpoint=json.loads(raw);uid=previous._uid(cluster)
    require(uid!=record.cluster_uid,'fresh restore reused recovered source cluster')
    revision=record.deployed_commit;require(entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()==revision,'source checkout differs from new backup revision')
    with tarfile.open(directory/'config.tar.gz') as tar:
        archive._verify_config_archive(tar)
        with tar.extractfile('.env.cnpg') as f:marker=f.read(archive.MAX_CNPG_MARKER_BYTES+1)
        with tar.extractfile('.env.vps') as f:text=f.read(entry.MAX_ENV_BYTES+1).decode('utf-8')
    require(len(text.encode())<=entry.MAX_ENV_BYTES and j.digest(marker)==record.cnpg_marker_sha256,'archived marker or selector differs from source runtime')
    tags=[line.split('=',1)[1] for line in text.splitlines() if line.startswith('VAULT_IMAGE_TAG=')]
    require(len(tags)==1,'unique archived image selector required');entry.verify_image_revisions(cluster,tags[0],revision)
    require(all(f'vault-chat/{name}:{tags[0]}' in (directory/'images.txt').read_text().replace('docker.io/','').splitlines() for name in cluster.IMAGES),'exact original application images absent from new backup')
    require(render.digest(source)==record.standalone_render_sha256 and render.digest(ha)==record.ha_render_sha256,'new source or HA render drift')
    profile=fresh.restore_profile(directory);operator=entry.secure_read(operator_artifact,staging.OPERATOR_YAML_BYTES);staging.pinned_operator_yaml(operator,profile)
    cluster.check_restore_archive(directory/'config.tar.gz')
    # One-shot durable receipt belongs to the new source, not a fabricated
    # historical migration identity. Ordinary/old recovery paths fail closed.
    op=secrets.token_hex(16);operation=activation._create_journal(root,op,profile,'preflight')
    payload=canonical._canonical({'version':1,'kind':'post-containment-fresh-recovery-intent',
        'scope':record.scope,'source_cluster_uid':record.cluster_uid,'target_cluster_uid':uid,'operation_id':op,
        'backup_id':proof['backup_id'],**pins,'activation':False,'restore_verified':False})
    fd=os.open(root/j.RECOVERY_INTENT_NAME,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(payload);f.flush();os.fsync(f.fileno())
    activation._fsync_directory(root)
    fresh.extract_configuration(directory,root)
    values=cluster.environment(root/'.env.vps');require(values['VAULT_IMAGE_TAG']==tags[0] and cluster.push_enabled(),'restored image selector or push profile differs')
    require(cluster.configured_preview() is None and cluster.monitoring_configured(),'new restore requires accepted monitoring, no preview')
    cluster.validate_restored_monitoring(root,values);cluster.k3s_transition.preflight(root,values['PUBLIC_IP'],cluster.run,prefer_cached=True,ha=True)
    activation._update_journal_phase(root,operation,op,profile,'operator')
    cluster.stage_base(values);material=target._tls_material(root)
    entries=[{'apiVersion':'v1','kind':'Secret','metadata':{'name':name,'namespace':q.NAMESPACE},'type':'Opaque',
        'data':{key:base64.b64encode(raw).decode() for key,raw in vals.items()}} for name,vals in material.items() if name!='rpc-nats']
    require(len(entries)==3,'three verified leaf route Secrets required');cluster.apply(json.dumps({'apiVersion':'v1','kind':'List','items':entries}))
    staging.FreshRestoreStageInstaller(profile=profile,operator_yaml=operator,kubectl=cluster.kubectl).stage()
    cluster.k3s_runtime._load_verified_application_cas(cluster.kubectl)
    activation._update_journal_phase(root,operation,op,profile,'restore')
    restored=fresh.restore_databases(cluster,directory,profile)
    runtime._guard_database_runtime(profile,kubectl=cluster.kubectl)
    layers={name:runtime._render_layer(name,render=cluster.render,values=values,manifests=cluster.MANIFESTS,kubectl=cluster.kubectl) for name in ('data','jobs')}
    streams=_plan(record,marker,profile,layers['data'],source,ha,layers['jobs']);replicas=_replicas(streams['app'])
    cluster.data_layer(values,plan={'apply':streams});media_count=fresh.restore_objects(cluster,directory)
    previous._edge_and_apps_zero(cluster,staged=False)
    cluster.apply(streams['jobs']);cluster.finish_jobs()
    cluster.apply(previous._zero_app_stream(streams['app']));cluster.rollout('statefulset',*q.expected_topology('ha').statefulsets)
    combined.require_only_reviewed_nats_and_no_siem(cluster.kubectl,ha)
    inventory=previous._fresh_broker_gate(cluster,uid,checkpoint,material)
    observation=previous._new_storage(target.TargetTransport(uid),checkpoint)
    require(observation.topology==inventory,'fresh new broker identity changed at stage receipt')
    stores=_distinct_storage(record,observation)
    media_hashes=fresh.tar_hashes(directory/'media-objects.tar.gz')
    require(media_count==len(media_hashes) and set(restored)=={'auth','chat','media','calls'} and all(x['members']==3 for x in restored.values()),'new restore fingerprint inventory incomplete')
    runtime._guard_database_runtime(profile,kubectl=cluster.kubectl);previous._edge_and_apps_zero(cluster,staged=True)
    require(previous._uid(cluster)==uid and all(not (root/name).exists() and not (root/name).is_symlink() for name in ('.env.cnpg','.env.cluster','.env.nats_ha')),'unexpected active marker or target identity')
    require(entry.secure_read(root/j.RECOVERY_INTENT_NAME,canonical.MAX_BYTES,private=True)==payload and handoff.verify_prepared(directory,**pins)==proof,
            'new recovery handoff or pending intent changed')
    entry.require_lock(root)
    evidence=canonical._canonical({'version':1,'kind':'post-containment-fresh-recovery-stage','scope':record.scope,
        'source_cluster_uid':record.cluster_uid,'target_cluster_uid':uid,'source_commit':revision,'backup_id':proof['backup_id'],
        **pins,'intent_sha256':j.digest(payload),'restored_domains':restored,'database_members_verified':12,
        'media_objects':media_count,'media_hashes_sha256':j.digest(canonical._canonical(media_hashes)),
        'active_stores':[asdict(x) for x in stores],'reviewed_replicas':replicas,'applications_zero':True,'edge_fenced':True,
        'activation':False,'restore_verified':False})
    return {'stage_evidence':json.loads(evidence),'stage_evidence_sha256':j.digest(evidence)}
