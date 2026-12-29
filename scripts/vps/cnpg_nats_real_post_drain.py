"""Locked real migration-source clean drain and new authenticated HA backup.

This is not a standalone CLI, ordinary backup, restore or activation. The
trusted independent observer keeps the planned edge fence fresh, retains the
attempt and receipts, and authenticates the newly captured ciphertext off-host
while all five applications remain stopped. No real provider send is issued
here: the existing actual Auth/provider health checks must be positive.
"""
from dataclasses import asdict
import os
from pathlib import Path
from scripts.vps import (
    cnpg_nats_real_post_fence as fence,cnpg_nats_combined_runtime as runtime,
    cnpg_nats_runtime_identity as identity,cnpg_active_profile as active,
    cnpg_runtime as db,cnpg_activation as activation,cnpg_activation_entry as entry,
    nats_cutover_locked_source as locked,nats_cutover_locked_target as target,
    nats_cutover_operations as op,nats_cutover_storage as storage,nats_quiesce as q,
    nats_quiesce_read as observe,nats_quiesce_backend as backend,nats_quiesce_auth_final as final,
    nats_ha_base_capture as base,nats_backup_checkpoint as cp,
    cnpg_backup_receipt as receipt,nats_combined_backup_envelope as envelope,nats_quiesce_k3s as k,
)

c,m,j,private=fence.c,fence.m,fence.j,fence.private
require=m.require
ATTEMPT,NAME=j.REAL_POST_DRAIN_ATTEMPT_NAME,j.REAL_POST_BACKUP_CANDIDATE_NAME


class PinnedAppTransport(target.TargetTransport):
    """Only exact previously observed application controllers receive scale CAS."""
    def __init__(self,uid,*,guard,states):
        self.guard=guard;self.states={s.name:s for s in states};super().__init__(uid)
    def _scale_patch(self,namespace,name,operations,*,timeout,auth_only):
        self.guard();require(name in self.states and type(operations) is list and len(operations)==4 and
            operations[0].get('value')==self.states[name].uid and
            {operations[2].get('value'),operations[3].get('value')}=={0,self.states[name].replicas},
            'refusing scale outside accepted source deployment identity')
        original=self.states[name];snap=observe.collect_inventory(self,timeout=min(30,timeout))
        found=[x for x in snap.snapshot.states if x.name==name]
        require(len(found)==1 and found[0].uid==original.uid and
                (found[0]==original if operations[3]['value']==0 else found[0].replicas==0 and not found[0].pods),
                'accepted source application inventory changed before exact scale')
        return super()._scale_patch(namespace,name,operations,timeout=timeout,auth_only=auth_only)


def _stores(args,transport):
    record,journal=args['record'],args['journal'];root=Path(args['cluster'].ROOT)
    marker=active.parse_active_profile(args['marker_raw'])
    runtime._pending_runtime(root,record,journal,marker)
    db._guard_database_runtime(marker,kubectl=args['cluster'].kubectl)
    runtime.require_only_reviewed_nats_and_no_siem(args['cluster'].kubectl,args['ha'])
    end=k.deadline(60)
    raw={name:transport.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(end))) for name,kind in locked.KINDS.items()}
    actual=storage.verify('ha',original=op._original(journal),pvs=transport.volumes(timeout=min(30,k.remaining(end))),**raw)
    return identity.verify_live(record,scope=m.SCOPE,cluster_uid=record.cluster_uid,deployed_commit=record.deployed_commit,
                  marker_raw=args['marker_raw'],source=args['source'],ha=args['ha'],observation=actual)


def _ready(args,transport):
    current=observe.collect_inventory(transport,timeout=30)
    return current,runtime.require_apps_ready(args['journal'],current.snapshot.states)


def _preflight(args,stage_root,lock_fd,operation_id):
    root=Path(args['cluster'].ROOT);record=args['record'];journal=args['journal']
    require(type(lock_fd) is int and lock_fd==8 and type(record) is identity.RuntimeIdentity and
            record.scope==m.SCOPE and record.origin=='migration' and
            record.retained_original is not None and type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            stage_root.is_absolute() and stage_root.resolve()==stage_root and stage_root!=root and
            not stage_root.is_relative_to(root) and stage_root!=base.NORMAL_ROOT and not stage_root.is_relative_to(base.NORMAL_ROOT),
            'exact approved real staged source and distinct backup stage required')
    activation._require_operation_id(operation_id);locked._guard(root,lock_fd,journal);base._private_dir(stage_root)
    require(not any(os.path.lexists(root/n) for n in (ATTEMPT,NAME)),'earlier real post-drain requires reconciliation')
    # Detect unsafe legacy config metadata before stopping any application.
    base._config_paths(root);env,_,recipient=base._env(root)
    checked=runtime.verify_paired_runtime(root=root,kubectl=args['cluster'].kubectl,scope=m.SCOPE,
           **{key:args[key] for key in ('record','journal','marker_raw','source','ha','paired_raw','paired_sha256')})
    require(checked['activation'] is False and checked['identity_sha256']==j.digest(record.encode()),'accepted live source identity differs')
    return env,recipient


def execute(*,lock_fd,stage_root,operation_id,intent_sha256,start_sha256,candidate_sha256,external_raw,
            external_sha256,challenge,attempt_sha256,proof_sha256,retain,base_authenticator,checkpoint_authenticator,**args):
    """One actual drain, encrypted capture, independent authentication; then resume.

    Callbacks run on the trusted independently authenticated observer. The
    source receives only the bounded base receipt and typed authenticated
    checkpoint identity; no decryption key or plaintext crosses the boundary.
    The edge remains closed and all ordinary markers remain pending.
    """
    root=Path(args['cluster'].ROOT);record=args['record'];journal=args['journal'];stage_root=Path(stage_root)
    require(all(callable(x) for x in (retain,base_authenticator,checkpoint_authenticator)),
            'independent retention and both authenticators required')
    pins=dict(intent_sha256=intent_sha256,start_sha256=start_sha256,candidate_sha256=candidate_sha256,
              external_raw=external_raw,external_sha256=external_sha256,challenge=challenge,
              attempt_sha256=attempt_sha256,proof_sha256=proof_sha256,**args)
    env,recipient=_preflight(args,stage_root,lock_fd,operation_id)
    fence.require_fenced(**pins)
    plain=target.TargetTransport(record.cluster_uid);snapshot,states=_ready(args,plain)
    require(_stores(args,plain)==record and _ready(args,plain)==(snapshot,states),'accepted runtime changed before drain')
    fence.require_fenced(**pins)
    attempt=private._canonical({'version':1,'kind':'real-source-post-drain-attempt','scope':m.SCOPE,
          'cluster_uid':record.cluster_uid,'runtime_identity_sha256':j.digest(record.encode()),'candidate_sha256':candidate_sha256,
          'fence_attempt_sha256':attempt_sha256,'fence_proof_sha256':proof_sha256,'operation_id':operation_id,
          'applications':[asdict(s) for s in states],'activation':False,'data_rollback':False})
    locked._guard(root,lock_fd,journal);private._write(root,ATTEMPT,attempt)
    drain_sha=c._retain(retain,'real-post-drain-attempt',attempt)
    def guard():
        locked._guard(root,lock_fd,journal);base._private_dir(stage_root)
        require(private._read(root,ATTEMPT)==attempt and base._env(root)[0]==env,'durable drain intent or config changed')
        value=fence.require_fenced(**pins)
        locked._guard(root,lock_fd,journal);return value
    guard();require(_ready(args,plain)==(snapshot,states) and _stores(args,plain)==record,
                    'accepted source changed across independent drain intent retention')
    tr=PinnedAppTransport(record.cluster_uid,guard=guard,states=states);b=backend.Backend(tr)
    # The reviewed real backend's initial Auth metrics require fresh actual
    # provider success, before any producer scale. No synthetic health data.
    producer=q.quiesce(b,topology='ha',timeout=300)
    expected={s.name:(s.uid,s.replicas,s.pods) for s in states}
    actual={s.name:(s.uid,s.replicas,s.original_pods) for s in (*producer.evidence.stopped,producer.evidence.preserved_auth)}
    try:
        require(actual==expected and producer.evidence.provider_preflight is not None,
                'exact accepted producer and real provider preflight required')
        guard()
    except Exception:
        producer.resume(b,timeout=300);raise
    handle=final.stop_final_auth(b,producer,timeout=180)
    try:
        guard();require(_stores(args,tr)==record,'accepted source storage changed after drain')
        bracket=base.capture(root=root,lock_fd=lock_fd,journal=journal,stage_root=stage_root,backend=b,handle=handle,
                             edge_guard=guard,edge_identity=args['edge_identity'],scope=m.SCOPE,probe_id=args['probe_id'])
        require(type(bracket) is base.Bracket and bracket.directory.parent==stage_root,'unexpected real backup bracket')
        manifest,archive_bytes=receipt.ciphertext_manifest(bracket.directory)
        base_pin={'backup_id':bracket.directory.name,'manifest_sha256':manifest,'archive_bytes':archive_bytes,
                  'drain_attempt_sha256':drain_sha}
        # Off-host copy and age authentication must happen while the handle
        # and root operation lock are still held. Only the receipt returns.
        text=base_authenticator(base_pin)
        require(type(text) is str and len(text.encode())<=receipt.MAX_RECEIPT_BYTES,'bounded independently authenticated base receipt required')
        obj=receipt._parse_receipt(bracket.directory,text)
        require(obj['cnpg_active'] is True and obj['manifest_sha256']==manifest and obj['archive_bytes']==archive_bytes,
                'independent base receipt differs from real staged backup')
        guard();latest=cp.capture(b,handle,timeout=120)
        cp.verify_bracket(bracket.before,latest,start=bracket.started,finish=bracket.finished)
        require(_stores(args,tr)==record,'accepted source storage changed during off-host authentication')
        companion=stage_root/('companion-'+bracket.directory.name);companion.mkdir(mode=0o700)
        checkpoint_sha=envelope.seal(root=root,lock_fd=lock_fd,directory=companion,recipient=recipient,journal=journal,
                 scope=m.SCOPE,before=bracket.before,after=latest,start=bracket.started,finish=bracket.finished,
                 base_directory=bracket.directory,base_receipt_text=text,operation_id=operation_id)
        cipher=companion/envelope.NAME;size=receipt.regular(cipher).st_size;cipher_sha=receipt.digest(cipher)
        require(0<size<=envelope.MAX_CIPHER_BYTES and identity.matches(j.SHA,checkpoint_sha),'invalid encrypted checkpoint')
        pin=dict(base_pin,base_receipt_sha256=j.digest(text.encode()),checkpoint_sha256=checkpoint_sha,
                 ciphertext_sha256=cipher_sha,ciphertext_bytes=size,journal_sha256=j.digest(journal.encode()))
        authenticated=checkpoint_authenticator(pin,text)
        require(type(authenticated) is envelope.AuthenticatedCheckpoint and
                authenticated==envelope.AuthenticatedCheckpoint(checkpoint_sha,cipher_sha,size,manifest,j.digest(journal.encode())),
                'independent authenticated companion differs')
        guard();last=cp.capture(b,handle,timeout=120);cp.verify_bracket(bracket.before,last,start=bracket.started,finish=bracket.finished)
        require(_stores(args,tr)==record and receipt.ciphertext_manifest(bracket.directory)==(manifest,archive_bytes) and
                receipt.regular(cipher).st_size==size and receipt.digest(cipher)==cipher_sha,'real backup artifacts or runtime changed')
        raw=private._canonical({'version':1,'kind':'real-source-post-authenticated-backup-candidate','scope':m.SCOPE,
                'cluster_uid':record.cluster_uid,'runtime_identity_sha256':j.digest(record.encode()),'candidate_sha256':candidate_sha256,
                'fence_proof_sha256':proof_sha256,'drain_attempt_sha256':drain_sha,'operation_id':operation_id,**pin,
                'activation':False,'restore_verified':False,'data_rollback':False})
        digest=c._retain(retain,'real-post-authenticated-backup-candidate',raw)
        guard();locked._guard(root,lock_fd,journal);private._write(root,NAME,raw)
        require(private._read(root,NAME)==raw,'durable real post-backup candidate differs')
    finally:handle.resume(b)
    guard();current,_=_ready(args,plain);require(_stores(args,plain)==record and _ready(args,plain)[0]==current and
            private._read(root,NAME)==raw,'accepted runtime changed after Auth-first resume')
    return {'status':'real-source-post-authenticated-backup-candidate','candidate_sha256':digest,
            'backup_id':bracket.directory.name,'checkpoint_sha256':checkpoint_sha,'applications_resumed':True,
            'activation':False,'restore_verified':False,'data_rollback':False}
