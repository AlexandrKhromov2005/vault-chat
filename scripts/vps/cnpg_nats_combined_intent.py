"""One-shot private intent for the later combined-runtime commit protocol.

This records only actual paired proof and a locally fenced, read-only runtime
under the normal operation lock. It does NOT open ingress, change an active
profile, authorize an external provider, change a journal phase, or give
normal operations permission to run. The later executor needs fresh live and
independent outside-edge observations, explicit authorization and a reviewed
rollback plan. An interrupted/existing intent always blocks ordinary commands.
"""
from datetime import datetime
import os
from pathlib import Path
import stat
from scripts.vps import (cnpg_activation_entry as entry,cnpg_active_profile as active,
    cnpg_nats_combined_runtime as runtime,cnpg_nats_runtime_identity as identity,
    nats_combined_fresh_restore as fresh,nats_combined_paired_receipt as pair,
    nats_cutover_journal as j,nats_cutover_provider_intent as private,nats_quiesce as q)

KEYS={'version','kind','scope','origin','cluster_uid','deployed_commit','journal_sha256',
      'runtime_identity_sha256','checkpoint_sha256','paired_sha256','pending_sha256',
      'created_at','local_edge_fenced','activation','restore_verified'}


def require(ok,message):
    if not ok:raise q.QuiesceError(message,code='invalid_combined_commit_intent')


def _pending(root,record,journal,marker_raw):
    entry.require_lock(root)
    require(not any(os.path.lexists(root/name) for name in (j.ROLLBACK_INTENT_NAME,j.SOURCE_RESTORE_INTENT_NAME)),
            'rollback or source restoration already pending; reconcile instead')
    require(type(marker_raw) is bytes and j.digest(marker_raw)==record.cnpg_marker_sha256,
            'source marker differs from reviewed runtime')
    pending=runtime._pending_runtime(root,record,journal,active.parse_active_profile(marker_raw))
    if record.origin=='migration':
        require(type(pending) is bytes and pending==journal.encode(),'migration pending journal differs')
        return private._canonical({'origin':'migration','journal_sha256':j.digest(pending)})
    from scripts.vps import cnpg_activation as activation
    require(type(pending) is tuple and len(pending)==2 and type(pending[0]) is bytes and
            type(pending[1]) is activation.TransitionJournal,'fresh recovery pending state invalid')
    # The fresh path observes two distinct durable documents, not one byte stream.
    return private._canonical({'origin':'fresh-recovery','intent_sha256':j.digest(pending[0]),
                               'cnpg_journal':pending[1].as_dict()})


def _result(record,journal,paired_sha256,pending,created):
    return {'version':1,'kind':'combined-runtime-commit-intent','scope':record.scope,'origin':record.origin,
        'cluster_uid':record.cluster_uid,'deployed_commit':record.deployed_commit,
        'journal_sha256':j.digest(journal.encode()),'runtime_identity_sha256':j.digest(record.encode()),
        'checkpoint_sha256':record.checkpoint_sha256,'paired_sha256':paired_sha256,'pending_sha256':j.digest(pending),
        'created_at':created,'local_edge_fenced':True,'activation':False,'restore_verified':False}


def begin(*,cluster,record,journal,marker_raw,source,ha,scope,paired_raw,paired_sha256):
    root=Path(cluster.ROOT);entry.require_lock(root)
    require(type(record) is identity.RuntimeIdentity and type(journal) is j.Journal and scope==record.scope,
            'exact typed paired runtime required')
    require(record.origin=='fresh-recovery','in-place migration requires the separate real source coordinator')
    require(not os.path.lexists(root/j.COMBINED_INTENT_NAME),'combined commit intent exists; reconcile instead')
    info=root.lstat();require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not stat.S_IMODE(info.st_mode)&0o022,
                            'unsafe operation directory')
    pending=_pending(root,record,journal,marker_raw);fresh._edge_and_apps_zero(cluster,staged=False)
    observed=runtime.verify_paired_runtime(root=root,record=record,journal=journal,marker_raw=marker_raw,source=source,
                ha=ha,kubectl=cluster.kubectl,scope=scope,paired_raw=paired_raw,paired_sha256=paired_sha256)
    require(observed=={'status':'paired-runtime-read-only-preflight','paired_sha256':paired_sha256,
        'identity_sha256':j.digest(record.encode()),'scope':scope,'broker_count':3,
        'retained_original':None if record.retained_original is None else record.retained_original.pvc,
        'activation':False,'restore_verified':False},'unexpected paired preflight result')
    fresh._edge_and_apps_zero(cluster,staged=False);require(pending==_pending(root,record,journal,marker_raw),'pending state changed')
    raw=private._canonical(_result(record,journal,paired_sha256,pending,private._now()))
    entry.require_lock(root);private._write(root,j.COMBINED_INTENT_NAME,raw)
    require(private._read(root,j.COMBINED_INTENT_NAME)==raw,'persisted commit intent differs')
    return j.digest(raw)


def require_bound(*,root,expected_sha256,record,journal,marker_raw,scope,paired_raw,paired_sha256):
    """Re-read and bind exact durable intent; this is not fresh live permission."""
    root=Path(root);entry.require_lock(root)
    require(scope==record.scope,'commit intent scope changed')
    pair.verify_runtime_pair(raw=paired_raw,expected_sha256=paired_sha256,record=record,journal=journal,scope=scope)
    pending=_pending(root,record,journal,marker_raw);raw=private._read(root,j.COMBINED_INTENT_NAME)
    doc=pair._document(raw,expected_sha256,KEYS)
    try:created=datetime.fromisoformat(doc['created_at'])
    except (TypeError,ValueError) as exc:raise q.QuiesceError('invalid combined intent time',code='invalid_combined_commit_intent') from exc
    require(created.tzinfo is not None and type(doc['version']) is int and doc['version']==1 and
            doc['local_edge_fenced'] is True and doc['activation'] is False and doc['restore_verified'] is False and
            private._canonical(_result(record,journal,paired_sha256,pending,created))==raw,
            'combined intent differs from authenticated runtime and pending operation')
    return {'status':'combined-commit-intent-bound','intent_sha256':expected_sha256,
            'activation':False,'restore_verified':False}
