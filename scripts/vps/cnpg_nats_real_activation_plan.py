"""Read-only plan for eventual independently qualified real HA activation.

This never writes a marker, clears a journal, or permits ordinary commands.
Real migration/provider and independent fresh recovery proof remain mandatory;
a separate explicitly synthetic operational backup/abort/restore lab proof is
also required for the exact reviewed deployed revision and code.
"""
from dataclasses import asdict,dataclass
import os
from pathlib import Path
from scripts.vps import (cnpg_nats_real_final_exposure_channel as terminal,cnpg_nats_active_profile as active,
    cnpg_nats_operational_plan as operational,cnpg_nats_stage_render as render,cnpg_nats_combined_plan as combined,
    cnpg_active_profile as cnpg,nats_profile,cnpg_activation_entry as entry)

f=terminal.final;j,private,m,q=terminal.j,terminal.private,terminal.m,terminal.final.q
require=terminal.require
PENDING=(j.JOURNAL_NAME,j.SOURCE_ATTESTATION_NAME,j.SOURCE_CHECKPOINT_NAME,j.TARGET_INTENT_NAME,j.AUTH_INTENT_NAME,
    j.CLIENT_RESUME_INTENT_NAME,j.PROVIDER_INTENT_NAME,j.PROVIDER_PROOF_NAME,j.GATEWAY_INTENT_NAME,j.EDGE_FENCE_INTENT_NAME,
    j.EDGE_APPLY_ATTEMPT_NAME,j.GATEWAY_APPLY_ATTEMPT_NAME,j.COMBINED_INTENT_NAME,j.COMBINED_EDGE_START_ATTEMPT_NAME,j.COMBINED_REAL_ACCEPTANCE_NAME,
    j.REAL_POST_FENCE_ATTEMPT_NAME,j.REAL_POST_FENCE_PROOF_NAME,j.REAL_POST_DRAIN_ATTEMPT_NAME,j.REAL_POST_BACKUP_CANDIDATE_NAME,
    f.INTENT,f.START,f.NAME)
LAB_KEYS={'version','kind','scope','deployed_commit','code_sha256','full_ci_sha256','idle_backup_roundtrip_sha256','idle_abort_recovery_sha256','idle_fresh_restore_sha256',
    'actual_idle_backup_verified','actual_abort_recovery_verified','actual_fresh_restore_verified','activation','real_provider_verified'}

@dataclass(frozen=True)
class Prepared:
    profile:active.CombinedProfile
    pending_hashes:dict
    terminal_sha256:str
    operational_lab_sha256:str
    live_sha256:str
    preflight_sha256:str
    activation:bool=False


def _sha(x):return m.identity.matches(j.SHA,x)


def lab_proof(raw,expected_sha256,record,code_sha256):
    obj=f.d.fence.pair._document(raw,expected_sha256,LAB_KEYS)
    require(private._canonical(obj)==raw and type(obj['version']) is int and obj['version']==1 and obj['kind']=='synthetic-idle-operational-acceptance' and
        obj['scope']=='synthetic-fixture' and obj['deployed_commit']==record.deployed_commit and obj['code_sha256']==code_sha256 and
        all(_sha(obj[k]) for k in ('full_ci_sha256','idle_backup_roundtrip_sha256','idle_abort_recovery_sha256','idle_fresh_restore_sha256')) and
        len({obj[k] for k in ('full_ci_sha256','idle_backup_roundtrip_sha256','idle_abort_recovery_sha256','idle_fresh_restore_sha256')})==4 and
        obj['actual_idle_backup_verified'] is obj['actual_abort_recovery_verified'] is obj['actual_fresh_restore_verified'] is True and
        obj['activation'] is obj['real_provider_verified'] is False,'separate actual synthetic operational backup, abort and restore qualification required')
    return obj


def _terminal(raw,expected_sha256,pin):
    doc=f.d.fence.pair._document(raw,expected_sha256,terminal.COMPLETION_KEYS);p=pin.drain_pin;sp=p.fence_pin.source_pin;r=doc['result'];terminal._result(r)
    require(private._canonical(doc)==raw and type(doc['version']) is int and doc['version']==1 and doc['kind']=='independent-real-final-exposure-completion' and
        doc['scope']==m.SCOPE and doc['cluster_uid']==sp.cluster_uid and doc['operation_id']==p.operation_id and doc['journal_sha256']==sp.journal_sha256 and
        doc['final_pin_sha256']==j.digest(pin.encode()) and doc['prior_drain_completion_sha256']==pin.completion_sha256 and doc['source_exit_verified'] is doc['source_hashes_verified'] is True and
        type(doc['receipts']) is dict and set(doc['receipts'])==set(terminal.KINDS) and all(_sha(x) for x in doc['receipts'].values()) and len(set(doc['receipts'].values()))==len(terminal.KINDS) and
        r['candidate_sha256']==doc['receipts'][terminal.KINDS[-1]] and r['restore_proof_sha256']==doc['receipts'][terminal.KINDS[0]]==pin.restore_proof_sha256,'exact real final terminal source exit/hash proof differs')
    return doc


def _pending(root,pin,terminal_doc,expected):
    p=pin.drain_pin;fp=p.fence_pin;sp=fp.source_pin
    require(type(expected) is dict and set(expected)==set(PENDING) and all(_sha(x) for x in expected.values()),'independently retained exact pending document set required')
    bindings={j.JOURNAL_NAME:sp.journal_sha256,j.COMBINED_INTENT_NAME:fp.intent_sha256,j.COMBINED_EDGE_START_ATTEMPT_NAME:fp.start_sha256,j.COMBINED_REAL_ACCEPTANCE_NAME:fp.candidate_sha256,
        j.REAL_POST_FENCE_ATTEMPT_NAME:p.fence_attempt_sha256,j.REAL_POST_FENCE_PROOF_NAME:p.fence_proof_sha256,j.REAL_POST_DRAIN_ATTEMPT_NAME:pin.drain_attempt_sha256,j.REAL_POST_BACKUP_CANDIDATE_NAME:pin.backup_candidate_sha256,
        f.INTENT:terminal_doc['receipts'][terminal.KINDS[1]],f.START:terminal_doc['receipts'][terminal.KINDS[2]],f.NAME:terminal_doc['receipts'][terminal.KINDS[4]]}
    require(all(expected[k]==v for k,v in bindings.items()),'pending pins differ from independently retained final chain')
    names={x.name for x in root.iterdir() if x.name.startswith('.env.nats-') or x.name=='.env.cnpg-transition'}
    require(names==set(PENDING) and not any(os.path.lexists(root/name) for name in (active.NAME,nats_profile.NATS_HA_MARKER_NAME)),
        'unexpected pending, rollback, containment or active marker')
    docs={n:private._read(root,n) for n in PENDING};require(all(j.digest(docs[n])==expected[n] for n in PENDING),'actual pending bytes differ from independent pins')
    return docs


def inspect(*,pin,terminal_raw,terminal_sha256,pending_hashes,operational_lab_raw,operational_lab_sha256,restore,data,jobs,data_sha256,jobs_sha256,outside_confirm_accepted,gateway_reader,**args):
    root=Path(args['cluster'].ROOT);record=args['record'];journal=args['journal'];cluster=args['cluster']
    require(type(pin) is terminal.Pin and type(record) is m.identity.RuntimeIdentity and record.scope==m.SCOPE and record.origin=='migration' and type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
        type(restore) is dict and set(restore)==f.RESTORE_KEYS and restore['drain_pin']==pin.drain_pin and callable(outside_confirm_accepted) and callable(gateway_reader),
        'exact real final source and independent operational proof required')
    entry.require_lock(root);sp=pin.drain_pin.fence_pin.source_pin
    require(j.digest(record.encode())==sp.runtime_sha256 and j.digest(journal.encode())==sp.journal_sha256 and record.cluster_uid==sp.cluster_uid and terminal.source.code_digest(terminal.source.code_files(root))==sp.code_sha256,'real source record/journal or reviewed code changed')
    doc=_terminal(terminal_raw,terminal_sha256,pin);lab_proof(operational_lab_raw,operational_lab_sha256,record,sp.code_sha256)
    original=_pending(root,pin,doc,pending_hashes);proof=f._proven(restore,args);require(j.digest(proof)==pin.restore_proof_sha256,'independent real fresh restore proof differs')
    # Confirm the existing public edge and old accepted source data. No send.
    current=f.e._active(args);live=f._live(args);inventory,pods=f.c._inventory(args);ch=f.e.Challenge(**sp.challenge)
    def observe():
        value=outside_confirm_accepted();require(type(value) is f.e.ExternalAcceptance and value.probe_id==sp.probe_id and value.tls_validated is True and type(value.ready_http) is int and value.ready_http==200 and
            all(getattr(value,k)==v for k,v in asdict(ch).items()),'fresh final real public old-data read differs')
        q._require_fresh(value.observed_at,private._now(),'real final activation public read',code='invalid_real_migration_intent')
        reads=f.c._reads(gateway_reader,pods,ch,value.observed_at);return value,reads
    outside,reads=observe()
    require(render.digest(data)==data_sha256 and render.digest(jobs)==jobs_sha256,'independent reviewed data/jobs render differs')
    candidate=f.d.fence.pair._document(original[j.REAL_POST_BACKUP_CANDIDATE_NAME],pin.backup_candidate_sha256,terminal.drain_rpc.CANDIDATE_KEYS)
    value=active.CombinedProfile(record,candidate['manifest_sha256'],pin.restore_proof_sha256,doc['receipts'][terminal.KINDS[3]],
        tuple(sorted((x.name,x.replicas) for x in journal.identity.deployments)),data_sha256,jobs_sha256)
    plan=operational.build(value=value,marker_raw=args['marker_raw'],data=data,source=args['source'],ha=args['ha'],jobs=jobs)
    checked={}
    for layer,stream in plan['apply'].items():
        checked[layer],normalized=combined.preflight_stream(cluster,layer,stream);require(normalized==stream and checked[layer]['stream_sha256']==plan['layer_sha256'][layer],'real operational existing-only preflight differs')
    require(f.e._active(args)==current and f._live(args)==live and f.c._inventory(args)==(inventory,pods) and _pending(root,pin,doc,pending_hashes)==original and
        f._proven(restore,args)==proof,'real source or pending evidence changed during read-only activation plan')
    outside,reads=observe();require(f.e._active(args)==current and f.c._inventory(args)==(inventory,pods) and _pending(root,pin,doc,pending_hashes)==original,'real final edge changed after independent recheck')
    live_sha=j.digest(private._canonical({'outside':asdict(outside),'gateway_reads':[asdict(r) for r in reads],'runtime':j.digest(record.encode())}))
    return Prepared(value,dict(pending_hashes),terminal_sha256,operational_lab_sha256,live_sha,j.digest(private._canonical(checked)))
