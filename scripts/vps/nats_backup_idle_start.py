"""Locked real idle backup preflight, exact edge fence and five-app shutdown.

Only an already committed real operational profile can enter this path. All
preflight reads precede the pending marker; no provider request or activation
is made. An interrupted or failed operation remains durably pending.
"""
from dataclasses import asdict,dataclass
import json,os,secrets
from pathlib import Path
from scripts.vps import (nats_backup_idle_journal as ledger,nats_backup_idle_edge as edge,nats_backup_idle_media as media,
    cnpg_nats_active_entry as active_entry,cnpg_nats_combined_plan as plan,cnpg_nats_fresh_edge as reviewed_edge,
    cnpg_runtime as db,nats_quiesce_backend as backend,nats_quiesce_idle_collect as collect,nats_quiesce_idle_producers as producers,
    nats_quiesce_idle_final_auth as final,nats_cutover_locked_target as target,nats_backup_idle_checkpoint as cp,nats_quiesce as q)

require=ledger.require
j,private=ledger.j,ledger.private

@dataclass(frozen=True)
class Stopped:
    intent:ledger.Intent
    baseline:edge.Baseline
    fence_sha256:str
    proof_sha256:str
    phase_sha256:str
    handle:final.Handle
    source:list
    ha:list
    backup_authorized:bool=False


def _reviewed_edge(cluster,values):
    wanted=db._render_layer('edge',render=cluster.render,values=values,manifests={'edge':cluster.MANIFESTS/'edge'},kubectl=cluster.kubectl)
    ordered=sorted(wanted,key=lambda obj:(obj['kind'],obj['metadata']['name']))
    # Pure known four edge objects, correct hostNetwork, selectors, pinned images.
    reviewed_edge.reviewed_zero(wanted,j.digest(private._canonical(ordered)))
    stream=json.dumps({'apiVersion':'v1','kind':'List','items':wanted},sort_keys=True,separators=(',',':'))
    expected=plan._objects(stream);before=plan._objects(cluster.kubectl('get','-f','-','-o','json',namespace=None,stdin=stream,capture=True))
    require(set(before)==set(expected) and len(before)==4,'exact reviewed four existing edge resources required')
    dry=plan._objects(cluster.kubectl('apply','--server-side','--dry-run=server','--field-manager=vault-chat','-f','-','-o','json',namespace=None,stdin=stream,capture=True))
    require(set(dry)==set(before) and all(j.UID.fullmatch(v['metadata']['uid']) and v['metadata'].get('deletionTimestamp') is None and
        plan._steady(dry[n])==plan._steady(v) for n,v in before.items()),'idle edge dry run changed persisted desired fields')
    repeat=plan._objects(cluster.kubectl('get','-f','-','-o','json',namespace=None,stdin=stream,capture=True))
    require(before.keys()==repeat.keys() and all(plan._steady(before[n])==plan._steady(repeat[n]) for n in before),'idle reviewed edge changed during server dry run')
    return repeat[('apps/v1','Deployment',edge.edge.EDGE,'haproxy')]


def _original(b,timeout):
    snapshot=b._inventory(b._deadline(timeout));states={x.name:q._validate_deployment_state(x,x.name) for x in snapshot.snapshot.deployments}
    require(len(states)==len(snapshot.snapshot.deployments)==len(j.DEPLOYMENTS) and set(states)==set(j.DEPLOYMENTS),'unique exact idle original applications required')
    targets=tuple(q._target_from_state(states[n]) for n in q.FIXED_DEPLOYMENTS)
    rows=tuple(j.DeploymentIdentity(t.name,t.uid,t.replicas,tuple(sorted((p.name,p.uid) for p in t.original_pods))) for t in targets)
    require(tuple(x.name for x in rows)==j.DEPLOYMENTS,'idle original target ordering differs');return targets,rows


def start(*,cluster,positive_observer,outside_observer,retain,timeout=q.MAX_TRANSITION_TIMEOUT_SECONDS):
    require(Path(cluster.ROOT)==ledger.ROOT and all(callable(x) for x in (positive_observer,outside_observer,retain)) and
        type(timeout) in (int,float) and 120<timeout<=q.MAX_TRANSITION_TIMEOUT_SECONDS,'fixed real idle root operation required')
    ledger.entry.require_lock(ledger.ROOT);value=ledger.active.read(ledger.ROOT,scope='approved-real-provider')
    require(type(value) is ledger.active.CombinedProfile and value.runtime.scope=='approved-real-provider','committed real combined profile required')
    checked=active_entry.verify_existing(cluster);require(checked['marker_sha256']==j.digest(value.encode()) and checked['activation_performed'] is False,'idle existing profile preflight differs')
    values=cluster.environment(ledger.ROOT/'.env.vps');source=db._render_layer('source',render=cluster.render,values=values,manifests={'source':cluster.MANIFESTS/'push'},kubectl=cluster.kubectl)
    ha=db._render_layer('ha',render=cluster.render,values=values,manifests={'ha':cluster.MANIFESTS/'push-ha'},kubectl=cluster.kubectl)
    tr=target.TargetTransport(value.runtime.cluster_uid);b=backend.Backend(tr)
    original,rows=_original(b,60);require(tuple(sorted((d.name,d.replicas) for d in rows))==value.replicas,'idle original app counts differ from committed profile')
    # Refuse busy or unverified idle state before taking public HTTPS offline.
    anchor=collect.collect(tr,cluster_uid=value.runtime.cluster_uid,timeout=60)
    require(anchor.backup_authorized is anchor.provider_ready_verified is anchor.activation is False and _original(b,60)==(original,rows),'idle preflight original applications changed')
    observed=_reviewed_edge(cluster,values);uid,rv=edge.edge._reference(observed,'apps/v1','Deployment',edge.edge.EDGE,'haproxy')
    spec=private._canonical(observed['spec']);services=edge.edge.service_digest(edge.fresh._get(cluster,'services','-A',namespace=None))
    positive=positive_observer();require(type(positive) is edge.real.m.OutsideFence and positive.reachable is True,'independent positive TLS and old data required')
    q._require_fresh(positive.observed_at,private._now(),'idle positive TLS',code='invalid_idle_backup_journal')
    marker=private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES)
    ha_raw=private._read(ledger.ROOT,ledger.nats_profile.NATS_HA_MARKER_NAME,ledger.nats_profile.MAX_MARKER_BYTES)
    intent=ledger.Intent(secrets.token_hex(32),value.runtime.cluster_uid,value.runtime.deployed_commit,j.digest(value.encode()),j.digest(marker),j.digest(ha_raw),uid,rv,j.digest(spec),rows,private._now())
    baseline=edge.Baseline(j.digest(intent.encode()),spec,services,positive.probe_id,positive.observed_at)
    require(edge._snapshot(cluster,intent,baseline,1)==(uid,rv,observed['spec']) and _original(b,60)==(original,rows) and
        ledger.active.read(ledger.ROOT,scope='approved-real-provider')==value,'idle original edge/apps or committed marker changed')
    require(retain(intent.encode())==j.digest(intent.encode()),'independent idle intent retention differs')
    phase0=ledger.begin(intent);stage=media._stage(intent);require(not os.path.lexists(stage),'idle artifact stage already exists');stage.mkdir(mode=0o700);ledger._directory(stage,private_dir=True)
    fd=os.open(ledger.STATE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    phase1=edge.fence(cluster=cluster,intent=intent,baseline=baseline,positive=positive,outside_observer=outside_observer,retain=retain,expected_previous_sha256=phase0)
    fence_raw=private._read(stage,'edge-fenced.json');fence_sha=j.digest(fence_raw)
    f=edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha)
    from scripts.vps import nats_quiesce_k3s as k
    end=k.deadline(60);media_identity=media.media.observe(tr,end);require(media.media._status(tr,media_identity,end)=='RUNNING','original idle MinIO task not running')
    attempt=private._canonical({'version':1,'kind':'real-idle-applications-stop-attempt','intent_sha256':j.digest(intent.encode()),'fence_sha256':fence_sha,
        'originals':[asdict(x) for x in rows],'media_identity':asdict(media_identity),'activation':False})
    private._write(stage,'applications-stop-attempt.json',attempt);require(retain(attempt)==j.digest(attempt),'idle producer attempt retention differs')
    def guard():
        require(ledger._guard(intent,pending=True)==value and ledger.read_chain(intent)[:2]==(1,phase1) and private._read(stage,'applications-stop-attempt.json')==attempt and
            private._read(stage,'edge-fenced.json')==fence_raw and edge._snapshot(cluster,intent,baseline,0)[:2]==(f.edge_uid,f.edge_rv),'idle durable stop attempt or edge changed')
    h=None;final_handle=None
    try:
        guard();require(_original(b,60)==(original,rows),'idle original workloads changed before stop')
        h=producers.quiesce(b,cluster_uid=intent.cluster_uid,timeout=timeout,expected_targets=original,before_mutation=guard)
        guard();final_handle=final.stop_final_auth(h,timeout=timeout,before_mutation=guard);guard()
        stop=cp.capture(final_handle,timeout=120)
        proof=private._canonical({'version':1,'kind':'real-idle-applications-stopped','intent_sha256':j.digest(intent.encode()),'attempt_sha256':j.digest(attempt),'fence_sha256':fence_sha,
            'producer_evidence':asdict(h.evidence),'final_auth_evidence':asdict(final_handle.evidence),'checkpoint':asdict(stop.phase),'activation':False,'backup_verified':False})
        private._write(stage,'applications-stopped.json',proof);require(retain(proof)==j.digest(proof) and private._read(stage,'applications-stopped.json')==proof,'idle stopped proof retention differs')
        guard();edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha)
        final_check=cp.capture(final_handle,timeout=120);end=k.deadline(60);require(media.media.observe(tr,end)==media_identity and media.media._status(tr,media_identity,end)=='RUNNING','original idle MinIO changed during app shutdown');require(final_check.inventory==stop.inventory and final_check.phase.identity==stop.phase.identity and final_check.phase.watermark==stop.phase.watermark,'idle stopped watermark changed before receipt')
        phase2=ledger.advance(intent,phase='applications_stopped',expected_previous_sha256=phase1,proof_sha256=j.digest(proof),observed_at=private._now())
        return Stopped(intent,baseline,fence_sha,j.digest(proof),phase2,final_handle,source,ha)
    except Exception:
        # Only the existing typed handles may recover original workloads. No
        # retry, reopening, rollback or deletion of the pending ledger here.
        try:
            if final_handle is not None and final_handle._producer._state=='auth_quiesced':final_handle.resume()
            elif h is not None and h._state=='quiesced':h.resume()
        except Exception:pass
        raise q.QuiesceError('idle application stop failed; reconcile durable intent without retry',code='invalid_idle_backup_journal') from None
