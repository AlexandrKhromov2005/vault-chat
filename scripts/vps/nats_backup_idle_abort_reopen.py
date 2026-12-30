"""Explicit abort edge recovery, never a successful backup or ledger advance.

Only an independently pinned original application recovery, fresh direct TLS
reads and original negative fence authorize the one exact HAProxy CAS. The
ordinary idle phase ledger, backup authentication and pending guard stay
unchanged until a separate reviewed terminal/archive protocol.
"""
from dataclasses import asdict,dataclass
import os
from pathlib import Path
from scripts.vps import (nats_backup_idle_abort_recover as recovery,nats_backup_idle_reopen as normal,
    nats_backup_idle_edge as edge,nats_backup_idle_media as media,nats_backup_idle_journal as ledger,nats_quiesce as q)

require=ledger.require
j,private=ledger.j,ledger.private
ATTEMPT='abort-edge-reopen-attempt.json'
EXPOSED='abort-edge-reopened.json'
CONTAIN_ATTEMPT='abort-edge-containment-attempt.json'
CONTAINED='abort-edge-contained.json'


@dataclass(frozen=True)
class Reopened:
    proof_sha256:str
    recovery_sha256:str
    original_phase_sha256:str
    backup_authenticated:bool=False
    edge_reopened:bool=True


def reopen(*,cluster,intent,baseline,expected_recovery_sha256,fence_sha256,challenge,outside_observer,direct_reader,outside_read,source,ha,data_render,jobs,retain):
    require(Path(cluster.ROOT)==ledger.ROOT and type(intent) is ledger.Intent and type(challenge) is edge.real.Challenge and
        all(type(x) is str and j.SHA.fullmatch(x) for x in asdict(challenge).values()) and challenge.old_message_sha256!=challenge.new_message_sha256 and
        all(callable(x) for x in (outside_observer,direct_reader,outside_read,retain)),'exact explicit idle abort exposure inputs required')
    stage=media._stage(intent);ledger._directory(stage,private_dir=True)
    require(not any(os.path.lexists(stage/n) for n in (ATTEMPT,EXPOSED,CONTAIN_ATTEMPT,CONTAINED,
        'edge-reopen-attempt.json','edge-resumed.json','edge-containment-attempt.json','edge-contained.json')),'idle edge attempt already exists; reconcile without retry')
    value=ledger._guard(intent,pending=True);count,phase,_,_=ledger.read_chain(intent)
    require(1<=count<=5,'idle abort original backup phase differs')
    args=dict(cluster=cluster,intent=intent,fence_sha256=fence_sha256,source=source,ha=ha,data_render=data_render,jobs=jobs,expected_recovery_sha256=expected_recovery_sha256)
    ready=recovery.observe_recovered(**args,baseline=baseline,outside_observer=outside_observer)
    require(type(ready) is recovery.Recovered and ready.original_phase_sha256==phase and ready.proof_sha256==expected_recovery_sha256 and ready.fence_sha256==fence_sha256 and
        ready.backup_authenticated is ready.edge_reopened is False,'exact independently recovered original app proof required')
    gateway=next(x for x in ready.applications if x.name=='gateway');require(2<=gateway.replicas<=j.MAX_REPLICAS,'idle abort exact Gateway replica count differs')
    direct=[]
    for name,uid in gateway.pods:
        read=direct_reader(q.PodIdentity(name,uid));normal._read(read,baseline=baseline,challenge=challenge,pod_uid=uid);direct.append(read)
    require(recovery.observe_recovered(**args,baseline=baseline,outside_observer=outside_observer)==ready,'idle recovered identities changed during direct reads')
    f=edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    selected=edge._snapshot(cluster,intent,baseline,0);require(selected[:2]==(f.edge_uid,f.edge_rv),'idle abort original edge changed before CAS')
    request=edge.real._request(*selected,1)
    raw=private._canonical({'version':1,'kind':'real-idle-abort-edge-reopen-attempt','intent_sha256':j.digest(intent.encode()),'recovery_sha256':ready.proof_sha256,
        'phase_sha256':phase,'fence_sha256':fence_sha256,'challenge_sha256':j.digest(private._canonical(asdict(challenge))),
        'direct_reads':[asdict(x) for x in direct],'request':asdict(request),'activation':False,'backup_authenticated':False})
    private._write(stage,ATTEMPT,raw);require(retain(raw)==j.digest(raw),'idle abort edge reopen attempt retention differs')
    def guard():
        require(ledger._guard(intent,pending=True)==value and ledger.read_chain(intent)[:2]==(count,phase) and
            private._read(stage,ATTEMPT)==raw and j.digest(private._read(stage,'abort-applications-recovered.json'))==ready.proof_sha256,
            'idle abort durable recovery or edge attempt changed')
    guard();require(recovery._read_recovered(**args)==ready,'idle abort recovered identity changed before CAS')
    f=edge.observe_fenced(cluster=cluster,intent=intent,baseline=baseline,outside_observer=outside_observer,proof_sha256=fence_sha256)
    require(edge._snapshot(cluster,intent,baseline,0)==selected and selected[:2]==(f.edge_uid,f.edge_rv),'idle abort exact edge changed before CAS')
    for read in direct:normal._read(read,baseline=baseline,challenge=challenge,pod_uid=read.pod_uid)
    def contain():
        # Never retry exposure. Pin the exact desired original one-replica
        # Deployment even when the rollout/readiness check is failing.
        guard();current=edge._containment_snapshot(cluster,intent,baseline)
        require(current[:2]!=(selected[0],selected[1]),'abort containment still at original fenced resourceVersion')
        stop=edge.real._request(*current,0);attempt=private._canonical({'version':1,'kind':'real-idle-abort-edge-containment-attempt','intent_sha256':j.digest(intent.encode()),
            'reopen_sha256':j.digest(raw),'request':asdict(stop),'activation':False,'backup_authenticated':False})
        private._write(stage,CONTAIN_ATTEMPT,attempt);require(retain(attempt)==j.digest(attempt) and private._read(stage,CONTAIN_ATTEMPT)==attempt and
            edge._containment_snapshot(cluster,intent,baseline)==current,'abort exact containment attempt differs')
        guard()
        try:edge.real._patch(cluster,stop,0)
        except Exception:pass  # ambiguous response: observe only, never repeat CAS
        cluster.kubectl('rollout','status','deployment/haproxy','--timeout=90s',namespace=edge.edge.EDGE,capture=True,timeout=100)
        stopped=edge._snapshot(cluster,intent,baseline,0);outside=outside_observer()
        require(type(outside) is edge.real.m.OutsideFence and outside.probe_id==baseline.probe_id and outside.reachable is False and edge._snapshot(cluster,intent,baseline,0)==stopped,'abort containment not independently confirmed')
        q._require_fresh(outside.observed_at,private._now(),'idle abort containment fence',code='invalid_idle_backup_journal')
        proof=private._canonical({'version':1,'kind':'real-idle-abort-edge-contained','intent_sha256':j.digest(intent.encode()),'attempt_sha256':j.digest(attempt),
            'outside':asdict(outside),'activation':False,'backup_authenticated':False})
        guard();require(private._read(stage,CONTAIN_ATTEMPT)==attempt,'abort containment attempt changed')
        private._write(stage,CONTAINED,proof);require(retain(proof)==j.digest(proof) and private._read(stage,CONTAINED)==proof and
            edge._snapshot(cluster,intent,baseline,0)==stopped,'abort containment proof retention differs')
        guard();q._require_fresh(outside.observed_at,private._now(),'idle abort retained containment fence',code='invalid_idle_backup_journal')
    try:
        guard();edge.real._patch(cluster,request,1);cluster.kubectl('rollout','status','deployment/haproxy','--timeout=90s',namespace=edge.edge.EDGE,capture=True,timeout=100)
        current=edge._snapshot(cluster,intent,baseline,1);ids=tuple(uid for _,uid in gateway.pods)
        outside=outside_read(ids);normal._read(outside,baseline=baseline,challenge=challenge,pod_uid=None)
        guard();require(recovery._read_recovered(**args)==ready and edge._snapshot(cluster,intent,baseline,1)==current,'abort reopened edge or recovered data changed')
        outside=outside_read(ids);normal._read(outside,baseline=baseline,challenge=challenge,pod_uid=None)
        proof=private._canonical({'version':1,'kind':'real-idle-abort-edge-reopened','intent_sha256':j.digest(intent.encode()),'attempt_sha256':j.digest(raw),
            'recovery_sha256':ready.proof_sha256,'phase_sha256':phase,'edge_uid':current[0],'edge_rv':current[1],'outside':asdict(outside),
            'activation':False,'backup_authenticated':False,'edge_reopened':True})
        private._write(stage,EXPOSED,proof);require(retain(proof)==j.digest(proof) and private._read(stage,EXPOSED)==proof,'abort edge reopening proof retention differs')
        guard();require(recovery._read_recovered(**args)==ready and edge._snapshot(cluster,intent,baseline,1)==current,'abort reopened edge or recovered proof changed during retention')
        normal._read(outside,baseline=baseline,challenge=challenge,pod_uid=None)
        # Do not advance the ordinary backup ledger or clear the pending marker.
        return Reopened(j.digest(proof),ready.proof_sha256,phase)
    except (Exception,KeyboardInterrupt,SystemExit):
        try:contain()
        except (Exception,KeyboardInterrupt,SystemExit):
            # The retained reopen attempt and pending marker block replay.
            # Permanent transport/storage failure or process death still needs
            # independent live reconciliation; do not imply HTTPS is fenced.
            raise q.QuiesceError('idle abort edge containment unconfirmed; edge may remain exposed; reconcile durable intent without retry',code=edge.CONTAINMENT_UNCONFIRMED) from None
        raise q.QuiesceError('idle abort edge reopening failed; containment independently confirmed; reconcile durable intent without retry',code='invalid_idle_backup_journal') from None
