"""Explicit real idle abort recovery of exact original workloads, edge fenced.

This path never treats an incomplete backup as authenticated. It reconstructs
only the original controller targets from the durable intent; each mutation is
separately retained and full existing-only reviewed app spec is checked before
one exact UID/resourceVersion CAS. Unknown state remains pending.
"""
from dataclasses import asdict,dataclass
import json,os
from pathlib import Path
from scripts.vps import (nats_backup_idle_journal as ledger,nats_backup_idle_edge as edge,nats_backup_idle_media as media,
    nats_backup_idle_data_guard as data,nats_cutover_locked_target as target,nats_quiesce_backend as backend,nats_quiesce_stop as stop,
    cnpg_nats_operational_plan as operational,cnpg_nats_combined_plan as combined,nats_quiesce as q,nats_quiesce_k3s as k)

require=ledger.require
j,private=ledger.j,ledger.private

@dataclass(frozen=True)
class Recovered:
    applications:tuple[j.DeploymentIdentity,...]
    proof_sha256:str
    original_phase_sha256:str
    storage_sha256:str
    fence_sha256:str
    backup_authenticated:bool=False
    edge_reopened:bool=False


def _targets(intent):return {d.name:q.DeploymentTarget(q.NAMESPACE,d.name,d.uid,d.replicas,tuple(q.PodIdentity(n,u) for n,u in d.pods)) for d in intent.deployments}


def _snapshot(b,deadline,targets):
    snap=b._inventory(deadline,converge=True);states={x.name:q._validate_deployment_state(x,x.name) for x in snap.snapshot.deployments}
    require(set(states)==set(targets) and len(states)==len(snap.snapshot.deployments),'abort original workload inventory incomplete')
    seen=set();old={p.uid:t.name for t in targets.values() for p in t.original_pods}
    for name,s in states.items():
        t=targets[name];require(s.uid==t.uid and s.replicas in (0,t.replicas) and (s.replicas==0 and not s.pods or s.ready is True),'abort original controller partially stopped or replaced')
        ids={s.uid,*[p.uid for p in s.pods]};require(len(ids)==s.replicas+1 and not ids&seen and all(p.uid not in old or old[p.uid]==name for p in s.pods),'abort duplicate/cross-controller Pod identity');seen.update(ids)
    return snap,states


def _applications(states):
    return tuple(j.DeploymentIdentity(n,states[n].uid,states[n].replicas,tuple(sorted((p.name,p.uid) for p in states[n].pods))) for n in j.DEPLOYMENTS)


def _storage_pin(value,live):
    database,observed,obj,_,tls=live
    # The TLS material is private key data. Never retain it; the exact matched
    # live Secret UID/version receipts bind the verified local material.
    return j.digest(private._canonical({'runtime_sha256':j.digest(value.runtime.encode()),'database':database,
        'ha':asdict(observed),'media':asdict(obj),'tls':tls}))


def _recovered_proof(intent,attempt_sha256,phase,fence_sha256,applications,storage_sha256):
    return private._canonical({'version':2,'kind':'real-idle-abort-applications-recovered','intent_sha256':j.digest(intent.encode()),
        'attempt_sha256':attempt_sha256,'phase_sha256':phase,'fence_sha256':fence_sha256,'storage_sha256':storage_sha256,
        'applications':[asdict(x) for x in applications],'activation':False,'backup_authenticated':False,'edge_reopened':False})


def _reviewed_apps(cluster,plan,states):
    obj=json.loads(plan['apply']['app']);require(type(obj) is dict and type(obj.get('items')) is list,'abort reviewed app stream differs');seen=set()
    for item in obj['items']:
        name=item['metadata']['name']
        if item['kind']=='Deployment' and name in states:
            require(name not in seen,'duplicate abort reviewed Deployment');seen.add(name);item['spec']['replicas']=states[name].replicas
    require(seen==set(states),'abort reviewed Deployment set differs');stream=json.dumps(obj,sort_keys=True,separators=(',',':'))
    proof,normalized=combined.preflight_stream(cluster,'app',stream);require(normalized==stream and proof['stream_sha256']==j.digest(stream.encode()),'abort existing-only spec preflight differs')
    return proof['stream_sha256']


def _recover_media(*,intent,stage,tr,count,guard,retain,end):
    actual=media.media.observe(tr,end);status=media.media._status(tr,actual,end)
    original=stage/'applications-stop-attempt.json'
    if os.path.lexists(original):
        raw=private._read(stage,original.name);doc=k.strict_json(raw)
        require(private._canonical(doc)==raw and doc.get('kind')=='real-idle-applications-stop-attempt' and doc.get('intent_sha256')==j.digest(intent.encode()) and
            doc.get('media_identity')==k.strict_json(private._canonical(asdict(actual))),'abort original MinIO identity changed')
    else:require(count==1 and status=='RUNNING','abort media original identity unavailable')
    require(status in ('RUNNING','PAUSED'),'abort MinIO runtime uncertain')
    if count<3:
        require(status=='RUNNING','paused MinIO outside exact durable media pause phase');return actual
    require(count>=3,'abort media phase differs')
    raw=private._read(stage,'media-pause-intent.json');doc=k.strict_json(raw);phase=k.strict_json(private._read(ledger._path(intent),ledger._phase_name(2)))
    require(type(doc) is dict and private._canonical(doc)==raw and doc.get('kind')=='idle-media-pause-intent' and doc.get('operation_id')==intent.operation_id and
        doc.get('identity')==k.strict_json(private._canonical(asdict(actual))) and doc.get('activation') is False and phase.get('proof_sha256')==j.digest(raw),'paused MinIO not exact durable task/PVC identity')
    if status=='RUNNING':return actual
    require(count==3,'paused MinIO outside exact durable media pause phase')
    attempt=private._canonical({'version':1,'kind':'real-idle-abort-media-resume-attempt','intent_sha256':j.digest(intent.encode()),'pause_sha256':j.digest(raw),'identity':asdict(actual),'activation':False})
    private._write(stage,'abort-media-resume-attempt.json',attempt);require(retain(attempt)==j.digest(attempt) and private._read(stage,'abort-media-resume-attempt.json')==attempt,'abort media resume retention differs')
    guard();require(media.media.observe(tr,end)==actual and media.media._status(tr,actual,end)=='PAUSED','abort original MinIO task changed before resume')
    media.media._task(tr,actual,'resume',end);require(media.media.observe(tr,end)==actual and media.media._status(tr,actual,end)=='RUNNING','abort exact MinIO resume not confirmed');return actual


def recover(*,cluster,intent,baseline,outside_observer,fence_sha256,source,ha,data_render,jobs,expected_phase_sha256,retain,timeout=300):
    require(Path(cluster.ROOT)==ledger.ROOT and type(intent) is ledger.Intent and callable(retain) and callable(outside_observer),'exact explicit idle abort recovery inputs required')
    value=ledger._guard(intent,pending=True);count,phase,_,_=ledger.read_chain(intent)
    require(1<=count<=5 and phase==expected_phase_sha256,'abort phase requires an unexposed idle backup prefix')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    require(not any(p.name.startswith('abort-') for p in stage.iterdir()),'idle abort recovery already attempted; reconcile without retry')
    tr=target.TargetTransport(intent.cluster_uid);b=backend.Backend(tr);deadline=b._deadline(timeout);end=k.deadline(timeout);targets=_targets(intent)
    marker=private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES);profile=ledger.cnpg.parse_active_profile(marker)
    candidate=operational.build(value=value,marker_raw=marker,data=data_render,source=source,ha=ha,jobs=jobs)
    fence=edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    def guard():
        require(ledger._guard(intent,pending=True)==value and ledger.read_chain(intent)[:2]==(count,phase) and
            private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES)==marker and edge._snapshot(cluster,intent,baseline,0)[:2]==(fence.edge_uid,fence.edge_rv),'abort durable identity or edge fence changed')
    snap,states=_snapshot(b,deadline,targets);require(os.path.lexists(stage/'applications-stop-attempt.json') or all(states[n].replicas==targets[n].replicas for n in states),'abort original app stop evidence unavailable');render_sha=_reviewed_apps(cluster,candidate,states)
    require(_snapshot(b,deadline,targets)[0]==snap,'abort workload inventory changed during preflight')
    raw=private._canonical({'version':1,'kind':'real-idle-abort-recovery-attempt','intent_sha256':j.digest(intent.encode()),'phase_sha256':phase,'fence_sha256':fence_sha256,
        'reviewed_apps_sha256':render_sha,'observed':[asdict(states[n]) for n in j.DEPLOYMENTS],'activation':False,'backup_authenticated':False})
    private._write(stage,'abort-recovery-attempt.json',raw);require(retain(raw)==j.digest(raw) and private._read(stage,'abort-recovery-attempt.json')==raw,'independent abort attempt retention differs')
    guard();expected_media=_recover_media(intent=intent,stage=stage,tr=tr,count=count,guard=guard,retain=retain,end=end)
    initial=data._live_storage(cluster,intent,value.runtime,marker,profile,source,ha,tr,end);require(initial[2]==expected_media,'abort recovered MinIO identity changed')
    for name in ('auth',*reversed(q.STOP_ORDER)):
        guard();require(data._live_storage(cluster,intent,value.runtime,marker,profile,source,ha,tr,end)==initial,'abort storage or TLS identity changed')
        snap,states=_snapshot(b,deadline,targets);st,version=b._deployment(snap,name);render_sha=_reviewed_apps(cluster,candidate,states)
        require(_snapshot(b,deadline,targets)[0]==snap,'abort app spec or inventory changed during preflight')
        if st.replicas==targets[name].replicas:continue
        ops=(stop.build_final_auth_scale_patch if name=='auth' else stop.build_scale_patch)(targets[name],version,action='resume')
        attempt=private._canonical({'version':1,'kind':'real-idle-abort-app-resume-attempt','intent_sha256':j.digest(intent.encode()),'recovery_sha256':j.digest(raw),
            'name':name,'reviewed_apps_sha256':render_sha,'patch':ops,'activation':False})
        path='abort-resume-'+name+'.json';private._write(stage,path,attempt);require(retain(attempt)==j.digest(attempt) and private._read(stage,path)==attempt,'independent abort scale attempt differs')
        guard()
        if count==3:
            # The independent observer just acknowledged actual RUNNING at
            # retention. Re-read locally under the original lock, never rely
            # on a possibly stale observer receipt to resume an application.
            require(media.media.observe(tr,end)==expected_media and media.media._status(tr,expected_media,end)=='RUNNING' and
                media.media.observe(tr,end)==expected_media,'abort exact MinIO task/PVC changed after independent app attempt retention')
        require(_snapshot(b,deadline,targets)[0]==snap,'abort exact original app changed before CAS')
        if count==3:require(media.media._status(tr,expected_media,end)=='RUNNING','abort original MinIO task not running before app CAS')
        if name=='auth':tr.scale_final_auth_patch(q.NAMESPACE,ops,timeout=b._remaining(deadline))
        else:tr.scale_patch(q.NAMESPACE,name,ops,timeout=b._remaining(deadline))
        seconds=max(1,int(min(90,b._remaining(deadline))));cluster.kubectl('rollout','status','deployment/'+name,f'--timeout={seconds}s',namespace=q.NAMESPACE,capture=True,timeout=seconds+5)
        _,states=_snapshot(b,deadline,targets);q._verify_resumed_state(states,targets[name],require_new_pods=True)
    guard();snap,states=_snapshot(b,deadline,targets);require(all(x.replicas==targets[n].replicas and x.ready is True for n,x in states.items()) and
        data._live_storage(cluster,intent,value.runtime,marker,profile,source,ha,tr,end)==initial,'abort original apps or exact storage did not recover')
    edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    require(_snapshot(b,deadline,targets)[0]==snap,'abort ready inventory changed during independent fence check')
    applications=_applications(states);storage_sha256=_storage_pin(value,initial)
    proof=_recovered_proof(intent,j.digest(raw),phase,fence_sha256,applications,storage_sha256)
    private._write(stage,'abort-applications-recovered.json',proof);require(retain(proof)==j.digest(proof) and private._read(stage,'abort-applications-recovered.json')==proof,'abort recovery proof retention differs')
    guard();require(_snapshot(b,deadline,targets)[0]==snap and data._live_storage(cluster,intent,value.runtime,marker,profile,source,ha,tr,end)==initial,
        'abort recovered identities changed during proof retention')
    return Recovered(applications,j.digest(proof),phase,storage_sha256,fence_sha256)


def _read_recovered(*,cluster,intent,fence_sha256,source,ha,data_render,jobs,expected_recovery_sha256,timeout=180):
    """Internal read-only identity check, usable after an exact edge CAS."""
    require(Path(cluster.ROOT)==ledger.ROOT and type(intent) is ledger.Intent and
        type(expected_recovery_sha256) is str and j.SHA.fullmatch(expected_recovery_sha256) and type(timeout) in (int,float) and 0<timeout<=180,
        'exact independent abort recovery receipt required')
    value=ledger._guard(intent,pending=True);count,phase,_,_=ledger.read_chain(intent)
    require(1<=count<=5,'abort recovery phase differs')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    raw=private._read(stage,'abort-applications-recovered.json');attempt=private._read(stage,'abort-recovery-attempt.json')
    require(j.digest(raw)==expected_recovery_sha256,'independent abort recovery receipt differs')
    original=k.strict_json(attempt)
    require(type(original) is dict and private._canonical(original)==attempt and original.get('kind')=='real-idle-abort-recovery-attempt' and
        original.get('intent_sha256')==j.digest(intent.encode()) and original.get('phase_sha256')==phase and original.get('fence_sha256')==fence_sha256 and
        original.get('activation') is original.get('backup_authenticated') is False,'abort recovery attempt differs')
    tr=target.TargetTransport(intent.cluster_uid);b=backend.Backend(tr);deadline=b._deadline(timeout);end=k.deadline(timeout);targets=_targets(intent)
    marker=private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES);profile=ledger.cnpg.parse_active_profile(marker)
    candidate=operational.build(value=value,marker_raw=marker,data=data_render,source=source,ha=ha,jobs=jobs)
    def checked():
        require(ledger._guard(intent,pending=True)==value and ledger.read_chain(intent)[:2]==(count,phase) and
            private._read(ledger.ROOT,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES)==marker and
            private._read(stage,'abort-applications-recovered.json')==raw and private._read(stage,'abort-recovery-attempt.json')==attempt,
            'durable abort recovery identities changed')
        snap,states=_snapshot(b,deadline,targets)
        require(all(s.replicas==targets[n].replicas and s.ready is True for n,s in states.items()),'abort applications not ready')
        _reviewed_apps(cluster,candidate,states)
        live=data._live_storage(cluster,intent,value.runtime,marker,profile,source,ha,tr,end)
        apps=_applications(states);storage_sha256=_storage_pin(value,live)
        require(_snapshot(b,deadline,targets)[0]==snap and raw==_recovered_proof(intent,j.digest(attempt),phase,fence_sha256,apps,storage_sha256),
            'recovered apps or storage differ from independent abort proof')
        return apps,storage_sha256
    first=checked()
    require(ledger._guard(intent,pending=True)==value and ledger.read_chain(intent)[:2]==(count,phase) and
        private._read(stage,'abort-applications-recovered.json')==raw and private._read(stage,'abort-recovery-attempt.json')==attempt,
        'abort recovered durable identities changed during read-only checks')
    return Recovered(first[0],expected_recovery_sha256,phase,first[1],fence_sha256)


def observe_recovered(*,cluster,intent,baseline,outside_observer,fence_sha256,source,ha,data_render,jobs,expected_recovery_sha256,timeout=180):
    """Read the independently pinned recovery proof only under a fresh original fence."""
    require(callable(outside_observer),'independent abort fence observer required')
    args=dict(cluster=cluster,intent=intent,fence_sha256=fence_sha256,source=source,ha=ha,data_render=data_render,jobs=jobs,expected_recovery_sha256=expected_recovery_sha256,timeout=timeout)
    first=_read_recovered(**args);fence=edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    require(_read_recovered(**args)==first and edge._snapshot(cluster,intent,baseline,0)[:2]==(fence.edge_uid,fence.edge_rv),'abort recovery changed during independent fence observation')
    return first
