"""Bind fresh real recovery to exact independently completed source drain.

This is read-only. It does not publish to the provider, open ingress, write an
active marker or make ordinary commands eligible. The independent coordinator
must actually observe the fresh target and authorized recipient; a digest or
synthetic scope is never a substitute for that observation.
"""
from dataclasses import asdict,replace
from datetime import datetime
import os
from pathlib import Path

from scripts.vps import (cnpg_nats_post_drain_channel as drain_rpc,
    cnpg_nats_real_post_drain as drain,nats_combined_paired_receipt as pair,
    cnpg_nats_runtime_identity as identity)

require=drain.require
m,j,private,q=drain.m,drain.j,drain.private,drain.q


def _stores(raw):
    require(type(raw) is list,'fresh recovery broker stores missing')
    values=tuple(identity._decode_store(x) for x in raw)
    identity._stores(values,None,'fresh-recovery');return values


def _disjoint(first,second):
    # Compare PV/PVC identities and names across distinct clusters, not just
    # the cluster UID. Both sets must be genuinely independent.
    return not ({x.uid for x in first}|{x.volume_uid for x in first}) & ({x.uid for x in second}|{x.volume_uid for x in second}) and \
           not {x.volume for x in first}&{x.volume for x in second}


def verify(*,record,journal,drain_pin,attempt_raw,attempt_sha256,candidate_raw,candidate_sha256,
           completion_raw,completion_sha256,original_pair_raw,original_pair_sha256,
           stage_raw,stage_sha256,replay_raw,replay_sha256,paired_raw,paired_sha256,
           gateway_reads,recipient_uid,new_message_sha256,now):
    """Authenticate independently pinned old/source/new evidence; no live IO."""
    require(type(record) is identity.RuntimeIdentity and record.scope==m.SCOPE and record.origin=='migration' and
            record.retained_original is not None and type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            type(drain_pin) is drain_rpc.Pin,'exact real source migration and independent drain pin required')
    sp=drain_pin.fence_pin.source_pin;fp=drain_pin.fence_pin;rs=j.digest(record.encode());js=j.digest(journal.encode())
    require((sp.runtime_sha256,sp.journal_sha256,sp.cluster_uid,sp.paired_sha256)==
            (rs,js,record.cluster_uid,original_pair_sha256) and record.recovery_receipt_sha256==original_pair_sha256 and
            record.cluster_uid==journal.identity.cluster_uid,'real source record or original paired pin differs')
    pair.verify_runtime_pair(raw=original_pair_raw,expected_sha256=original_pair_sha256,record=record,journal=journal,scope=m.SCOPE)
    previous=pair._document(original_pair_raw,original_pair_sha256,pair.PAIRED_KEYS)
    attempt=pair._document(attempt_raw,attempt_sha256,drain_rpc.ATTEMPT_KEYS)
    candidate=pair._document(candidate_raw,candidate_sha256,drain_rpc.CANDIDATE_KEYS)
    for value,kind in ((attempt,'real-source-post-drain-attempt'),(candidate,'real-source-post-authenticated-backup-candidate')):
        require(type(value['version']) is int and value['version']==1 and value['kind']==kind and value['scope']==m.SCOPE and
                value['cluster_uid']==sp.cluster_uid and value['runtime_identity_sha256']==rs and value['candidate_sha256']==fp.candidate_sha256 and
                value['fence_proof_sha256']==drain_pin.fence_proof_sha256 and value['operation_id']==drain_pin.operation_id and
                value['activation'] is value['data_rollback'] is False,'source drain evidence differs')
    require(attempt['fence_attempt_sha256']==drain_pin.fence_attempt_sha256 and candidate['drain_attempt_sha256']==attempt_sha256 and
            candidate['journal_sha256']==js and candidate['restore_verified'] is False and
            all(identity.matches(j.SHA,candidate[k]) for k in ('manifest_sha256','base_receipt_sha256','checkpoint_sha256','ciphertext_sha256')) and
            type(candidate['archive_bytes']) is int and 0<candidate['archive_bytes']<=drain_rpc.artifacts.MAX_ARCHIVE and
            type(candidate['ciphertext_bytes']) is int and 0<candidate['ciphertext_bytes']<=drain_rpc.artifacts.envelope.MAX_CIPHER_BYTES,
            'authenticated source backup candidate differs')
    drain_rpc.artifacts.receipt.timestamp(candidate['backup_id'])
    terminal=pair._document(completion_raw,completion_sha256,drain_rpc.COMPLETION_KEYS);drain_rpc._result(terminal['result'])
    expected={'version':1,'kind':'independent-real-post-drain-completion','scope':m.SCOPE,'cluster_uid':sp.cluster_uid,
              'operation_id':drain_pin.operation_id,'journal_sha256':js,'fence_proof_sha256':drain_pin.fence_proof_sha256,
              'drain_attempt_sha256':attempt_sha256,'source_exit_verified':True,'source_hashes_verified':True,'artifacts_verified':True,
              'result':{'status':'real-source-post-authenticated-backup-candidate','candidate_sha256':candidate_sha256,
                        'backup_id':candidate['backup_id'],'checkpoint_sha256':candidate['checkpoint_sha256'],'applications_resumed':True,
                        'activation':False,'restore_verified':False,'data_rollback':False}}
    require(private._canonical(expected)==completion_raw,'independent terminal does not bind source backup and completion')
    # Verify a new real pair for the *new* authenticated checkpoint, rather than
    # retroactively relabeling the original pre-exposure recovery proof.
    checkpoint=candidate['checkpoint_sha256']
    require(checkpoint!=record.checkpoint_sha256 and paired_sha256!=record.recovery_receipt_sha256 and
            len({checkpoint,paired_sha256,stage_sha256,replay_sha256,completion_sha256,candidate_sha256})==6,
            'new independent restore receipts must not reuse original evidence')
    stage=pair._document(stage_raw,stage_sha256,pair.STAGE_KEYS);rv=pair._document(replay_raw,replay_sha256,pair.REPLAY_KEYS)
    for doc,kind in ((stage,'fresh-recovery-stage-evidence'),(rv,'fresh-recovery-replay-evidence')):
        require(type(doc['version']) is int and doc['version']==1 and doc['kind']==kind and doc['scope']==m.SCOPE and
                doc['journal_sha256']==js and doc['checkpoint_sha256']==checkpoint and doc['activation'] is doc['restore_verified'] is False,
                'new real recovery stage/replay scope or checkpoint differs')
    require(stage['source_cluster_uid']==record.cluster_uid and stage['source_commit']==record.deployed_commit and
            stage['backup_id']==candidate['backup_id'] and stage['base_manifest_sha256']==candidate['manifest_sha256'] and
            stage['applications_zero'] is True and stage['edge_fenced'] is True and
            type(stage['restored_domains']) is dict and set(stage['restored_domains'])=={'auth','chat','media','calls'} and
            all(type(x) is dict and set(x)=={'fingerprint','sequence','members'} and type(x['members']) is int and x['members']==3 and
                all(identity.matches(j.SHA,x[v]) for v in ('fingerprint','sequence')) for x in stage['restored_domains'].values()) and
            type(stage['media_objects']) is int and stage['media_objects']>=0 and identity.matches(j.SHA,stage['media_hashes_sha256']),
            'fresh stage did not restore exact new backup and all four domains')
    target=stage['target_cluster_uid'];require(identity.matches(j.UID,target) and target not in (record.cluster_uid,previous['target_cluster_uid']) and
            rv['cluster_uid']==target and identity.matches(j.UID,recipient_uid) and rv['recipient_uid']==recipient_uid,
            'real recovery must use a distinct fresh target and approved dedicated recipient')
    require(all(type(rv[k]) is int and rv[k]==v for k,v in {'old_provider_calls':0,'new_provider_calls':1,'new_mark_count':1,'old_ack':1,'new_ack':1}.items()) and
            rv['old_mark_unchanged'] is rv['provider_http_200'] is True and rv['device_delivery'] is False and
            all(identity.matches(j.SHA,rv[k]) for k in ('baseline_sha256','replayed_sha256','positive_sha256','internal_apps_sha256','old_puback','new_puback')) and
            rv['old_puback']!=rv['new_puback'],'real recovery provider/dedup replay semantics differ')
    paired=pair._document(paired_raw,paired_sha256,pair.PAIRED_KEYS)
    # Reuse the already reviewed pair validator using a read-only identity
    # projection. This projection is not an active runtime marker.
    projected=replace(record,checkpoint_sha256=checkpoint,recovery_receipt_sha256=paired_sha256)
    pair.verify_runtime_pair(raw=paired_raw,expected_sha256=paired_sha256,record=projected,journal=journal,scope=m.SCOPE)
    old_stores=_stores(previous['active_stores']);new_stores=_stores(stage['active_stores'])
    require(paired['target_cluster_uid']==target and paired['stage_sha256']==stage_sha256 and paired['replay_sha256']==replay_sha256 and
            _stores(paired['active_stores'])==new_stores and _disjoint(new_stores,old_stores) and
            _disjoint(new_stores,(*record.active_stores,record.retained_original)),'new fresh recovery reused source or previous recovery physical stores')
    # The restored canary is the exact previously accepted source message,
    # not an earlier convenient fixture; the fresh target sent its own new one.
    hashes=(sp.challenge['new_message_sha256'],sp.challenge['attachment_sha256'],new_message_sha256)
    require(identity.matches(j.SHA,new_message_sha256) and new_message_sha256 not in (sp.challenge['old_message_sha256'],sp.challenge['new_message_sha256']) and
            type(gateway_reads) is tuple and len(gateway_reads)==next(x.replicas for x in journal.identity.deployments if x.name=='gateway') and len(gateway_reads)>=2 and
            all(type(r) is pair.GatewayRead and identity.matches(j.UID,r.pod_uid) for r in gateway_reads) and
            len({r.pod_uid for r in gateway_reads})==len(gateway_reads) and
            paired['gateway_evidence_sha256']==j.digest(private._canonical([asdict(r) for r in gateway_reads])),
            'independent fresh Gateway evidence or challenge differs')
    observed=datetime.fromisoformat(paired['observed_at'])
    require(isinstance(now,datetime) and now.tzinfo is not None and observed.tzinfo is not None and
            -q.MAX_FUTURE_SKEW_SECONDS<=(now-observed).total_seconds()<=3600,
            'independent fresh restore receipt is outside the bounded activation window')
    for r in gateway_reads:
        q._require_fresh(r.observed_at,observed,'real restored Gateway TLS observation',code='invalid_real_migration_intent')
        require(type(r.ready_http) is int and r.ready_http==200 and (r.restored_message_sha256,r.restored_attachment_sha256,r.new_message_sha256)==hashes,
                'fresh recovery Gateway did not read exact accepted source data and fresh canary')
    raw=private._canonical({'version':1,'kind':'real-source-new-fresh-restore-read-only-proof','scope':m.SCOPE,
         'source_cluster_uid':record.cluster_uid,'target_cluster_uid':target,'runtime_identity_sha256':rs,
         'journal_sha256':js,'completion_sha256':completion_sha256,'backup_candidate_sha256':candidate_sha256,
         'checkpoint_sha256':checkpoint,'stage_sha256':stage_sha256,'replay_sha256':replay_sha256,'paired_sha256':paired_sha256,
         'gateway_evidence_sha256':paired['gateway_evidence_sha256'],'recipient_uid':recipient_uid,'observed_at':observed,
         'activation':False,'edge_opened':False,'data_rollback':False})
    return raw


def inspect(*,lock_fd,drain_pin,attempt_sha256,candidate_sha256,completion_raw,completion_sha256,
            stage_raw,stage_sha256,replay_raw,replay_sha256,new_paired_raw,new_paired_sha256,gateway_reads,recipient_uid,
            new_message_sha256,external_raw,**args):
    """Locked read-only source gate. The source remains fenced, never activated."""
    root=Path(args['cluster'].ROOT);record=args['record'];journal=args['journal']
    require(type(drain_pin) is drain_rpc.Pin and type(record) is identity.RuntimeIdentity and record.scope==m.SCOPE and
            record.origin=='migration','exact real staged source required')
    fp=drain_pin.fence_pin
    require(lock_fd==8 and type(lock_fd) is int and not any(os.path.lexists(root/n) for n in (drain.fence.e.STOP,j.ROLLBACK_INTENT_NAME,j.SOURCE_RESTORE_INTENT_NAME)),
            'source must be locked and not in rollback/containment')
    drain.locked._guard(root,lock_fd,journal)
    attempt=private._read(root,drain.ATTEMPT);candidate=private._read(root,drain.NAME)
    proof_values=dict(record=record,journal=journal,drain_pin=drain_pin,attempt_raw=attempt,attempt_sha256=attempt_sha256,
        candidate_raw=candidate,candidate_sha256=candidate_sha256,completion_raw=completion_raw,completion_sha256=completion_sha256,
        original_pair_raw=args['paired_raw'],original_pair_sha256=args['paired_sha256'],stage_raw=stage_raw,stage_sha256=stage_sha256,
        replay_raw=replay_raw,replay_sha256=replay_sha256,paired_raw=new_paired_raw,paired_sha256=new_paired_sha256,gateway_reads=gateway_reads,
        recipient_uid=recipient_uid,new_message_sha256=new_message_sha256)
    proof=verify(**proof_values,now=private._now())
    fence_pins=dict(intent_sha256=fp.intent_sha256,start_sha256=fp.start_sha256,candidate_sha256=fp.candidate_sha256,
                    external_raw=external_raw,external_sha256=fp.external_sha256,challenge=drain.fence.e.Challenge(**fp.source_pin.challenge),
                    attempt_sha256=drain_pin.fence_attempt_sha256,proof_sha256=drain_pin.fence_proof_sha256,**args)
    before=drain.fence.require_fenced(**fence_pins)
    checked=drain.runtime.verify_paired_runtime(root=root,record=record,journal=journal,marker_raw=args['marker_raw'],source=args['source'],ha=args['ha'],
              kubectl=args['cluster'].kubectl,scope=m.SCOPE,paired_raw=args['paired_raw'],paired_sha256=args['paired_sha256'])
    require(checked['activation'] is False and checked['identity_sha256']==j.digest(record.encode()),'real source runtime changed')
    after=drain.fence.require_fenced(**fence_pins)
    require(before.edge_uid==after.edge_uid and before.edge_rv==after.edge_rv and private._read(root,drain.ATTEMPT)==attempt and
            private._read(root,drain.NAME)==candidate and verify(**proof_values,now=private._now())==proof,
            'real source fence or independent restore proof changed')
    drain.locked._guard(root,lock_fd,journal)
    return {'status':'real-source-new-fresh-restore-read-only-proof','proof_sha256':j.digest(proof),'proof':proof,
            'activation':False,'edge_opened':False,'data_rollback':False}
