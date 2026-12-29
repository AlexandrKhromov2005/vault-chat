"""One exact Auth-first recovery after an independently retained idle candidate.

External HTTPS remains fenced. A lost response or replacement cannot be retried
by name. No provider readiness, edge reopening, or backup verification is claimed.
"""
from dataclasses import asdict,dataclass
import os
from pathlib import Path
from scripts.vps import (nats_backup_idle_base as base,nats_backup_idle_data_guard as data,
    nats_backup_idle_edge as edge,nats_backup_idle_journal as ledger,nats_backup_idle_media as media,
    nats_quiesce_idle_final_auth as final,nats_backup_checkpoint as cp,nats_quiesce as q,nats_quiesce_k3s as k)

require=ledger.require
j,private=ledger.j,ledger.private

@dataclass(frozen=True)
class Ready:
    applications:tuple[j.DeploymentIdentity,...]
    database_sha256:str
    runtime_identity_sha256:str
    tls_identity_sha256:str
    media_identity:media.media.Identity
    broker_inventory_sha256:str
    proof_sha256:str
    phase_sha256:str
    backup_verified:bool=False


def _candidate(intent,candidate,expected_sha256):
    require(type(candidate) is base.Candidate and candidate.backup_verified is False and type(expected_sha256) is str and j.SHA.fullmatch(expected_sha256),'exact independent candidate required')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True);base.receipt.timestamp(candidate.backup_id);folder=stage/candidate.backup_id
    ledger._directory(folder,private_dir=True);raw=private._read(stage,'backup-candidate.json')
    expected=private._canonical({'version':1,'kind':'real-idle-backup-candidate','intent_sha256':j.digest(intent.encode()),'base_backup_id':candidate.backup_id,
        'base_manifest_sha256':candidate.manifest_sha256,'checkpoint_sha256':candidate.checkpoint_sha256,'checkpoint_ciphertext_sha256':candidate.checkpoint_ciphertext_sha256,'activation':False,'backup_verified':False})
    phase=k.strict_json(private._read(ledger._path(intent),ledger._phase_name(4)))
    require(raw==expected and j.digest(raw)==expected_sha256==phase.get('proof_sha256') and base.receipt.ciphertext_manifest(folder)[0]==candidate.manifest_sha256 and
        media._digest_regular(stage/base.SIDE)[0]==candidate.checkpoint_ciphertext_sha256,'idle retained candidate or actual ciphertext changed')
    return raw


def _apps(handle,deadline):
    h=handle._producer;backend=h._backend;targets=final._targets(h)
    final.p._pin(backend,h.evidence.anchor.cluster_uid);snapshot=backend._inventory(deadline,converge=True)
    states={x.name:x for x in snapshot.snapshot.deployments};require(set(states)==set(targets) and len(states)==len(snapshot.snapshot.deployments),'idle resumed application inventory incomplete')
    result=[];all_uids={h.evidence.anchor.cluster_uid};old_uids={p.uid for t in targets.values() for p in t.original_pods}
    for name in j.DEPLOYMENTS:
        state=q._validate_deployment_state(states[name],name);q._verify_resumed_state(states,targets[name],require_new_pods=True)
        require(state.replicas>0 and state.ready is True,'idle resumed application not ready')
        ids={state.uid,*[p.uid for p in state.pods]};require(len(ids)==state.replicas+1 and not ids&all_uids and not ids&old_uids,'duplicate or original idle resumed identities');all_uids.update(ids)
        result.append(j.DeploymentIdentity(name,state.uid,state.replicas,tuple(sorted((p.name,p.uid) for p in state.pods))))
    final.p._pin(backend,h.evidence.anchor.cluster_uid);return tuple(result)


def resume(*,cluster,intent,handle,candidate,expected_candidate_sha256,baseline,outside_observer,fence_sha256,source,ha,retain):
    require(Path(cluster.ROOT)==ledger.ROOT and type(intent) is ledger.Intent and type(handle) is final.Handle and type(candidate) is base.Candidate and callable(retain),'exact real idle resume scope required')
    value=ledger._guard(intent,pending=True);phase=candidate.phase_sha256
    require(ledger.read_chain(intent)[:2]==(5,phase),'exact idle backup candidate phase required')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    require(not any(os.path.lexists(stage/n) for n in ('applications-resume-attempt.json','applications-resumed.json')),'prior idle resume attempt requires reconciliation')
    before=data.capture(intent=intent,handle=handle,cluster=cluster,source=source,ha=ha,expected_previous_sha256=phase)
    edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    raw=_candidate(intent,candidate,expected_candidate_sha256)
    wanted={'database_sha256':before.database_sha256,'runtime_identity_sha256':before.runtime_identity_sha256,'tls_identity_sha256':before.tls_identity_sha256,
        'media_identity':asdict(before.media_identity),'broker_inventory_sha256':j.digest(private._canonical(asdict(before.checkpoint.inventory)))}
    attempt=private._canonical({'version':1,'kind':'real-idle-applications-resume-attempt','intent_sha256':j.digest(intent.encode()),'candidate_sha256':expected_candidate_sha256,
        'phase_sha256':phase,'fence_sha256':fence_sha256,**wanted,'activation':False})
    private._write(stage,'applications-resume-attempt.json',attempt);require(retain(attempt)==j.digest(attempt),'idle resume attempt independently retained hash differs')
    require(ledger.read_chain(intent)[:2]==(5,phase) and private._read(stage,'applications-resume-attempt.json')==attempt and
        _candidate(intent,candidate,expected_candidate_sha256)==raw and ledger._guard(intent,pending=True)==value,'idle candidate or attempt changed before resume')
    edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    result=handle.resume();require(type(result) is q.ResumeResult and result.topology==q.expected_topology('ha') and result.resumed==('auth',*reversed(q.STOP_ORDER)),
        'exact Auth-first idle resume receipt differs')
    h=handle._producer;backend=h._backend;tr=backend.transport;require(h._state=='resumed','idle handle did not resume')
    deadline=backend._deadline(180);end=k.deadline(180);record=value.runtime
    marker=private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES);profile=ledger.cnpg.parse_active_profile(marker)
    def checked():
        require(ledger._guard(intent,pending=True)==value and ledger.read_chain(intent)[:2]==(5,phase),'idle resume durable identity changed')
        a=_apps(handle,deadline);b=cp._brokers(backend,q.expected_topology('ha'),deadline)
        db,_,obj,_,tls=data._live_storage(cluster,intent,record,marker,profile,source,ha,tr,end)
        require(j.digest(private._canonical(db))==wanted['database_sha256'] and j.digest(record.encode())==wanted['runtime_identity_sha256'] and
            j.digest(private._canonical(tls))==wanted['tls_identity_sha256'] and obj==before.media_identity and b==before.checkpoint.inventory,
            'idle resumed data, broker or TLS identity changed')
        return a
    apps=checked();edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    require(apps==checked() and _candidate(intent,candidate,expected_candidate_sha256)==raw and private._read(stage,'applications-resume-attempt.json')==attempt,
            'idle resumed applications or candidate changed during observation')
    proof=private._canonical({'version':1,'kind':'real-idle-applications-resumed','intent_sha256':j.digest(intent.encode()),'attempt_sha256':j.digest(attempt),
        'candidate_sha256':expected_candidate_sha256,'applications':[asdict(x) for x in apps],**wanted,'activation':False,'backup_verified':False})
    private._write(stage,'applications-resumed.json',proof);require(retain(proof)==j.digest(proof) and private._read(stage,'applications-resumed.json')==proof,'idle resumed proof retention differs')
    edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    require(apps==checked() and _candidate(intent,candidate,expected_candidate_sha256)==raw and private._read(stage,'applications-resumed.json')==proof,'idle resumed proof or applications changed during retention')
    newphase=ledger.advance(intent,phase='applications_resumed',expected_previous_sha256=phase,proof_sha256=j.digest(proof),observed_at=private._now())
    return Ready(apps,before.database_sha256,before.runtime_identity_sha256,before.tls_identity_sha256,before.media_identity,wanted['broker_inventory_sha256'],j.digest(proof),newphase)
