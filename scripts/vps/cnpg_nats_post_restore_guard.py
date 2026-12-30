"""Locked read-only verification of the new successful restored synthetic runtime.

No ordinary marker, write, scale, provider call, or edge activation. The caller
must supply independent private handoff pins and actual recent per-Gateway TLS
data observations, which the guard binds to the currently observed exact Pods.
"""
from datetime import datetime,timezone
import json,os,socket
from pathlib import Path
from scripts.vps import (cnpg_activation as activation,cnpg_activation_entry as entry,cnpg_active_profile as active,
    cnpg_nats_combined_runtime as combined,cnpg_nats_post_fresh_restore as newstage,cnpg_nats_post_restore_handoff as handoff,
    cnpg_nats_post_restore_pair as pair,cnpg_nats_runtime_identity as identity,cnpg_nats_stage_render as render,
    cnpg_runtime as db,nats_combined_fresh_restore as fresh,nats_cutover_journal as j,
    nats_cutover_locked_target as target,nats_cutover_provider_intent as canonical,nats_quiesce_read as observe)

require=pair.require


def _pending(root,stage,stage_raw,profile,proof):
    entry.require_lock(root)
    require(not any(os.path.lexists(root/name) for name in ('.env.cnpg','.env.cluster','.env.nats_ha',j.JOURNAL_NAME,j.NEXT_NAME,
        j.ROLLBACK_INTENT_NAME,j.SOURCE_RESTORE_INTENT_NAME,j.COMBINED_INTENT_NAME)), 'unexpected active or ordinary transition marker')
    initial=entry.secure_read(root/j.RECOVERY_INTENT_NAME,canonical.MAX_BYTES,private=True)
    doc=json.loads(initial,object_pairs_hook=identity._pairs);expected=json.loads(stage_raw)
    require(j.digest(initial)==expected['intent_sha256'] and canonical._canonical(doc)==initial and
        set(doc)=={'version','kind','scope','source_cluster_uid','target_cluster_uid','operation_id','backup_id','record_sha256','checkpoint_sha256',
            'receipt_sha256','attempt_sha256','activation','restore_verified'} and type(doc['version']) is int and doc['version']==1 and
        doc['kind']=='post-containment-fresh-recovery-intent' and doc['scope']==stage.scope and doc['source_cluster_uid']==expected['source_cluster_uid'] and
        doc['target_cluster_uid']==stage.target_uid and doc['backup_id']==expected['backup_id'] and doc['activation'] is doc['restore_verified'] is False and
        all(doc[k]==proof[k] for k in ('record_sha256','checkpoint_sha256','receipt_sha256','attempt_sha256')),'durable new recovery intent changed')
    pending=activation.read_transition_journal(root)
    require(pending is not None and pending.phase=='restore' and pending.operation_id==doc['operation_id'] and
        (pending.postgres_image,pending.operator_image,pending.storage_profile,pending.nats_profile)==
        (profile.postgres_image,profile.operator_image,profile.storage_profile,profile.nats_profile),'fresh CNPG transition differs from new recovery intent')
    return canonical._canonical({'intent_sha256':j.digest(initial),'cnpg_journal':pending.as_dict()})


def inspect(*,cluster,directory,source_record,marker_raw,source,ha,gateway_reads,**proof):
    return _inspect(cluster=cluster,directory=directory,source_record=source_record,marker_raw=marker_raw,
        source=source,ha=ha,gateway_reads=gateway_reads,
        edge_observer=lambda: fresh._edge_and_apps_zero(cluster,staged=False),**proof)


def _inspect(*,cluster,directory,source_record,marker_raw,source,ha,gateway_reads,edge_observer,edge_fenced=True,**proof):
    root=Path(cluster.ROOT);entry.require_lock(root)
    require(os.geteuid()==0 and socket.gethostname()=='vault-k3s-restore-test' and root==Path('/opt/vault-chat'),
        'new recovery guard restricted to disposable synthetic fixture')
    stage,rv,ap=pair.receipts(record=source_record,**proof)
    pins={k:proof[k] for k in ('record_sha256','checkpoint_sha256','receipt_sha256','attempt_sha256')}
    directory=Path(directory);handoff_proof=handoff.verify_prepared(directory,**pins)
    raw=entry.secure_read(directory/handoff.CHECKPOINT,canonical.MAX_BYTES,private=True)
    require(j.digest(raw)==stage.checkpoint_sha256 and handoff_proof['source_cluster_uid']==source_record.cluster_uid and
        handoff_proof['backup_id']==json.loads(proof['stage_raw'])['backup_id'],'actual new handoff differs')
    checkpoint=json.loads(raw);require(type(marker_raw) is bytes and j.digest(marker_raw)==source_record.cnpg_marker_sha256 and
        render.digest(source)==source_record.standalone_render_sha256 and render.digest(ha)==source_record.ha_render_sha256 and
        entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()==source_record.deployed_commit and fresh._uid(cluster)==stage.target_uid,
        'runtime source pin, render or target identity differs')
    profile=active.parse_active_profile(marker_raw);pending=_pending(root,stage,proof['stage_raw'],profile,proof)
    edge_before=edge_observer();before_db=db._guard_database_runtime(profile,kubectl=cluster.kubectl)
    combined.require_only_reviewed_nats_and_no_siem(cluster.kubectl,ha)
    tr=target.TargetTransport(stage.target_uid);before=observe.collect_inventory(tr,timeout=30)
    stores=fresh._new_storage(tr,checkpoint);require(newstage._distinct_storage(source_record,stores)==stage.stores,'new restored storage differs')
    apps=pair.live_apps(stage,before.snapshot.states,rv)
    material=target._tls_material(root);from scripts.vps import nats_quiesce_k3s as k
    secrets=target._secret_receipt(tr,material,k.deadline(60))
    after=observe.collect_inventory(tr,timeout=30);stores_after=fresh._new_storage(tr,checkpoint)
    require(before==after and stores==stores_after and pair.live_apps(stage,after.snapshot.states,rv)==apps and
        target._tls_material(root)==material and target._secret_receipt(tr,material,k.deadline(60))==secrets and
        db._guard_database_runtime(profile,kubectl=cluster.kubectl)==before_db,'recovered identity changed during read-only guard')
    combined.require_only_reviewed_nats_and_no_siem(cluster.kubectl,ha);require(edge_observer()==edge_before,
        'external edge changed during runtime inspection')
    require(fresh._uid(cluster)==stage.target_uid and handoff.verify_prepared(directory,**pins)==handoff_proof and
        _pending(root,stage,proof['stage_raw'],profile,proof)==pending,'new handoff or pending runtime changed')
    entry.require_lock(root)
    return pair._bind_live(source_record=source_record,storage=stores,states=apps,pending_sha256=j.digest(pending),
        edge_fenced=edge_fenced,gateway_reads=gateway_reads,now=datetime.now(timezone.utc),**proof)
