"""Canonical evidence from the completed fresh stage, before applications run.

The caller is the trusted stage executor, which has actually authenticated the
handoff, restored the four databases and byte-compared MinIO objects. This
receipt preserves the resulting fingerprints and stable new volume identities;
it does not itself authenticate a backup, authorize a provider or activate HA.
"""
from dataclasses import asdict
import json
from scripts.vps import (nats_cutover_journal as j, nats_cutover_provider_intent as canonical,
    cnpg_nats_runtime_identity as identity, nats_quiesce as q,
    cnpg_backup_receipt as backup)


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_combined_stage_receipt')


def bind(*,journal,handoff,scope,target_uid,restored,media_hashes,media_count,storage):
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and scope in identity.SCOPES and
            identity.matches(j.UID,target_uid) and target_uid!=journal.identity.cluster_uid,
            'fresh staged receipt needs exact source journal and distinct cluster')
    require(type(handoff) is dict and set(handoff)=={'backup_id','checkpoint_sha256','journal_sha256','base_manifest_sha256','source_commit','source_cluster_uid','artifacts','activation','restore_verified'} and
            handoff['journal_sha256']==j.digest(journal.encode()) and handoff['source_commit']==journal.identity.deployed_commit and
            handoff['source_cluster_uid']==journal.identity.cluster_uid and type(handoff['artifacts']) is int and handoff['artifacts']==7 and
            handoff['activation'] is False and handoff['restore_verified'] is False and
            all(identity.matches(j.SHA,handoff[name]) for name in ('checkpoint_sha256','base_manifest_sha256')),
            'receipt not bound to exact authenticated backup handoff')
    backup.timestamp(handoff['backup_id'])
    require(type(restored) is dict and set(restored)=={'auth','chat','media','calls'},'incomplete database restore results')
    for result in restored.values():
        require(type(result) is dict and set(result)=={'fingerprint','sequence','members'} and type(result['members']) is int and result['members']==3 and
                all(identity.matches(j.SHA,result[name]) for name in ('fingerprint','sequence')),'invalid restored domain fingerprint')
    require(type(media_hashes) is dict and type(media_count) is int and media_count==len(media_hashes) and
            all(type(name) is str and name and identity.matches(j.SHA,digest) for name,digest in media_hashes.items()),
            'media count or verified hashes differ')
    stores,old=identity._evidence(storage,'fresh-recovery')
    require(old is None and all(x.uid not in (journal.identity.standalone_pvc_uid,journal.identity.standalone_volume_uid) and
            x.volume_uid not in (journal.identity.standalone_pvc_uid,journal.identity.standalone_volume_uid) and
            x.volume!=journal.identity.standalone_volume for x in stores),'fresh storage reused source standalone disk')
    return canonical._canonical({'version':1,'kind':'fresh-recovery-stage-evidence','scope':scope,'backup_id':handoff['backup_id'],
        'journal_sha256':handoff['journal_sha256'],'checkpoint_sha256':handoff['checkpoint_sha256'],
        'base_manifest_sha256':handoff['base_manifest_sha256'],'source_cluster_uid':handoff['source_cluster_uid'],
        'source_commit':handoff['source_commit'],'target_cluster_uid':target_uid,'restored_domains':restored,
        'media_objects':media_count,'media_hashes_sha256':j.digest(json.dumps(media_hashes,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()),
        'active_stores':[asdict(x) for x in stores],'applications_zero':True,'edge_fenced':True,
        'activation':False,'restore_verified':False})
