"""One exact idle HTTPS reopen after verified original app recovery.

Read old canary data through each pinned direct Gateway before exposure and
again outside afterward. No send, provider proof or restore claim. Ambiguous
attempts are never retried; containment changes only the exact HAProxy CAS.
"""
from dataclasses import asdict,dataclass
import os
from pathlib import Path
from scripts.vps import (nats_backup_idle_edge as edge,nats_backup_idle_resume as resume,
    nats_backup_idle_data_guard as data,nats_backup_idle_observer as observer,nats_backup_idle_base as base,
    nats_backup_idle_media as media,nats_backup_idle_journal as ledger,nats_backup_checkpoint as cp,
    nats_quiesce as q,nats_quiesce_k3s as k)

require=ledger.require
j,private=ledger.j,ledger.private

@dataclass(frozen=True)
class Exposed:
    proof_sha256:str
    phase_sha256:str
    backup_verified:bool=False


def _read(value,*,baseline,challenge,pod_uid):
    require(type(value) is observer.Read and value.probe_id==baseline.probe_id and value.pod_uid==pod_uid and
        type(value.ready_http) is int and value.ready_http==200 and value.tls_validated is True and value.new_message_sent is False and
        value.old_message_sha256==challenge.old_message_sha256 and value.attachment_sha256==challenge.attachment_sha256,
        'idle independent TLS and old data proof differs')
    q._require_fresh(value.observed_at,private._now(),'idle independent TLS read',code='invalid_idle_backup_journal')


def _ready(*,cluster,intent,handle,ready,candidate,candidate_sha256,source,ha):
    value=ledger._guard(intent,pending=True);require(type(ready) is resume.Ready and ready.backup_verified is False and
        type(candidate) is base.Candidate and ledger.read_chain(intent)[:2]==(6,ready.phase_sha256),'exact resumed phase required')
    stage=media._stage(intent);raw=private._read(stage,'applications-resumed.json');doc=k.strict_json(raw)
    phase=k.strict_json(private._read(ledger._path(intent),ledger._phase_name(5)))
    require(j.digest(raw)==ready.proof_sha256==phase.get('proof_sha256') and private._canonical(doc)==raw and doc.get('kind')=='real-idle-applications-resumed' and
        doc.get('intent_sha256')==j.digest(intent.encode()) and doc.get('candidate_sha256')==candidate_sha256 and doc.get('applications')==k.strict_json(private._canonical([asdict(x) for x in ready.applications])) and
        all(doc.get(n)==getattr(ready,n) for n in ('database_sha256','runtime_identity_sha256','tls_identity_sha256','broker_inventory_sha256')) and
        doc.get('media_identity')==k.strict_json(private._canonical(asdict(ready.media_identity))) and doc.get('activation') is doc.get('backup_verified') is False,
        'idle resumed proof differs from retained ready handle')
    attempt=private._read(stage,'applications-resume-attempt.json');require(j.digest(attempt)==doc.get('attempt_sha256'),'idle resume attempt changed')
    resume._candidate(intent,candidate,candidate_sha256)
    h=handle._producer;backend=h._backend;tr=backend.transport;require(h._state=='resumed' and tr.cluster_uid==intent.cluster_uid,'idle recovery handle is not resumed')
    deadline=backend._deadline(180);end=k.deadline(180);record=value.runtime
    marker=private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES);profile=ledger.cnpg.parse_active_profile(marker)
    def digest(x):return j.digest(private._canonical(x))
    apps=resume._apps(handle,deadline);b=cp._brokers(backend,q.expected_topology('ha'),deadline)
    db,_,obj,_,tls=data._live_storage(cluster,intent,record,marker,profile,source,ha,tr,end)
    require(apps==ready.applications and resume._apps(handle,deadline)==apps and cp._brokers(backend,q.expected_topology('ha'),deadline)==b and
        digest(asdict(b))==ready.broker_inventory_sha256 and digest(db)==ready.database_sha256 and digest(tls)==ready.tls_identity_sha256 and
        obj==ready.media_identity and j.digest(record.encode())==ready.runtime_identity_sha256 and ledger._guard(intent,pending=True)==value and
        ledger.read_chain(intent)[:2]==(6,ready.phase_sha256) and private._read(stage,'applications-resumed.json')==raw,'idle ready identities changed before edge exposure')
    return apps


def _fast_ready(intent,handle,ready,stage,apps):
    ledger._guard(intent,pending=True);backend=handle._producer._backend
    require(ledger.read_chain(intent)[:2]==(6,ready.phase_sha256) and j.digest(private._read(stage,'applications-resumed.json'))==ready.proof_sha256 and
        handle._producer._state=='resumed' and resume._apps(handle,backend._deadline(30))==apps,'idle original ready identities changed')
    return apps


def reopen(*,cluster,intent,handle,ready,candidate,candidate_sha256,baseline,fence_sha256,challenge,outside_observer,direct_reader,outside_read,source,ha,retain):
    require(Path(cluster.ROOT)==ledger.ROOT and type(intent) is ledger.Intent and type(handle) is resume.final.Handle and type(challenge) is edge.real.Challenge and
        all(type(x) is str and j.SHA.fullmatch(x) for x in asdict(challenge).values()) and all(callable(x) for x in (outside_observer,direct_reader,outside_read,retain)),
        'exact real idle reopening inputs required')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    require(not any(os.path.lexists(stage/n) for n in ('edge-reopen-attempt.json','edge-resumed.json','edge-containment-attempt.json','edge-contained.json')),'idle edge reopening already attempted; reconcile without retry')
    args=dict(cluster=cluster,intent=intent,handle=handle,ready=ready,candidate=candidate,candidate_sha256=candidate_sha256,source=source,ha=ha)
    apps=_ready(**args);gateway=next(x for x in apps if x.name=='gateway');require(2<=gateway.replicas<=j.MAX_REPLICAS,'idle exact Gateway replica count differs')
    edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    reads=[]
    for name,uid in gateway.pods:
        read=direct_reader(q.PodIdentity(name,uid));_read(read,baseline=baseline,challenge=challenge,pod_uid=uid);reads.append(read)
    _fast_ready(intent,handle,ready,stage,apps)
    f=edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    selected=edge._snapshot(cluster,intent,baseline,0);require(selected[:2]==(f.edge_uid,f.edge_rv),'idle edge changed after independent fence')
    request=edge.real._request(*selected,1)
    raw=private._canonical({'version':1,'kind':'real-idle-edge-reopen-attempt','intent_sha256':j.digest(intent.encode()),'resume_sha256':ready.proof_sha256,
        'fence_sha256':fence_sha256,'challenge_sha256':j.digest(private._canonical(asdict(challenge))),'direct_reads':[asdict(x) for x in reads],'request':asdict(request),'activation':False})
    private._write(stage,'edge-reopen-attempt.json',raw);require(retain(raw)==j.digest(raw),'idle reopen attempt retention differs')
    require(_fast_ready(intent,handle,ready,stage,apps)==apps and private._read(stage,'edge-reopen-attempt.json')==raw,'idle resume or attempt changed before exposure')
    f=edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    require(edge._snapshot(cluster,intent,baseline,0)==selected and selected[:2]==(f.edge_uid,f.edge_rv),'idle edge exact CAS changed before exposure')
    for read in reads:_read(read,baseline=baseline,challenge=challenge,pod_uid=read.pod_uid)
    def contain():
        # The exact original desired deployment can be fenced even before
        # convergence; this never relaxes the strict successful exposure gate.
        current=edge._containment_snapshot(cluster,intent,baseline)
        require(current[:2]!=(selected[0],selected[1]),'idle containment still at original fenced resourceVersion')
        stop=edge.real._request(*current,0);attempt=private._canonical({'version':1,'kind':'real-idle-edge-containment-attempt','reopen_sha256':j.digest(raw),'request':asdict(stop),'activation':False})
        ledger._guard(intent,pending=True);require(ledger.read_chain(intent)[:2]==(6,ready.phase_sha256) and private._read(stage,'edge-reopen-attempt.json')==raw,'idle reopen already completed or durable attempt changed');private._write(stage,'edge-containment-attempt.json',attempt)
        require(retain(attempt)==j.digest(attempt) and private._read(stage,'edge-containment-attempt.json')==attempt and
            edge._containment_snapshot(cluster,intent,baseline)==current,'idle containment attempt or edge differs')
        ledger._guard(intent,pending=True);require(ledger.read_chain(intent)[:2]==(6,ready.phase_sha256) and private._read(stage,'edge-reopen-attempt.json')==raw,'idle reopen already completed or durable attempt changed')
        try:edge.real._patch(cluster,stop,0)
        except Exception:pass  # ambiguous response: observe only, never repeat CAS
        cluster.kubectl('rollout','status','deployment/haproxy','--timeout=90s',namespace=edge.edge.EDGE,capture=True,timeout=100)
        before=edge._snapshot(cluster,intent,baseline,0);outside=outside_observer()
        require(type(outside) is edge.real.m.OutsideFence and outside.probe_id==baseline.probe_id and outside.reachable is False and edge._snapshot(cluster,intent,baseline,0)==before,'idle containment not independently confirmed')
        q._require_fresh(outside.observed_at,private._now(),'idle containment fence',code='invalid_idle_backup_journal')
        proof=private._canonical({'version':1,'kind':'real-idle-edge-contained','attempt_sha256':j.digest(attempt),'outside':asdict(outside),'activation':False})
        ledger._guard(intent,pending=True);require(ledger.read_chain(intent)[:2]==(6,ready.phase_sha256) and private._read(stage,'edge-reopen-attempt.json')==raw and
            private._read(stage,'edge-containment-attempt.json')==attempt,'idle containment durable attempt changed')
        private._write(stage,'edge-contained.json',proof);require(retain(proof)==j.digest(proof) and private._read(stage,'edge-contained.json')==proof and
            edge._snapshot(cluster,intent,baseline,0)==before,'idle containment retention differs')
        ledger._guard(intent,pending=True);require(ledger.read_chain(intent)[:2]==(6,ready.phase_sha256) and private._read(stage,'edge-reopen-attempt.json')==raw,
            'idle containment durable intent changed during retention');q._require_fresh(outside.observed_at,private._now(),'idle retained containment fence',code='invalid_idle_backup_journal')
    try:
        edge.real._patch(cluster,request,1);cluster.kubectl('rollout','status','deployment/haproxy','--timeout=90s',namespace=edge.edge.EDGE,capture=True,timeout=100)
        current=edge._snapshot(cluster,intent,baseline,1);outside=outside_read(tuple(uid for _,uid in gateway.pods));_read(outside,baseline=baseline,challenge=challenge,pod_uid=None)
        require(_ready(**args)==apps and edge._snapshot(cluster,intent,baseline,1)==current and private._read(stage,'edge-reopen-attempt.json')==raw,'idle edge or application changed after public TLS read')
        outside=outside_read(tuple(uid for _,uid in gateway.pods));_read(outside,baseline=baseline,challenge=challenge,pod_uid=None)
        require(edge._snapshot(cluster,intent,baseline,1)==current,'idle edge changed during final external read')
        proof=private._canonical({'version':1,'kind':'real-idle-edge-resumed','intent_sha256':j.digest(intent.encode()),'attempt_sha256':j.digest(raw),
            'resume_sha256':ready.proof_sha256,'edge_uid':current[0],'edge_rv':current[1],'outside':asdict(outside),'activation':False,'backup_verified':False})
        private._write(stage,'edge-resumed.json',proof);require(retain(proof)==j.digest(proof) and private._read(stage,'edge-resumed.json')==proof and
            edge._snapshot(cluster,intent,baseline,1)==current and _fast_ready(intent,handle,ready,stage,apps)==apps,'idle external proof retention differs')
        _read(outside,baseline=baseline,challenge=challenge,pod_uid=None)
        phase=ledger.advance(intent,phase='edge_resumed',expected_previous_sha256=ready.phase_sha256,proof_sha256=j.digest(proof),observed_at=private._now())
        return Exposed(j.digest(proof),phase)
    except (Exception,KeyboardInterrupt,SystemExit):
        try:contain()
        except (Exception,KeyboardInterrupt,SystemExit):
            raise q.QuiesceError('idle edge containment unconfirmed; edge may remain exposed; reconcile durable intent without retry',code=edge.CONTAINMENT_UNCONFIRMED) from None
        raise q.QuiesceError('idle reopen failed; containment independently confirmed; reconcile durable intent without retry',code='invalid_idle_backup_journal') from None
