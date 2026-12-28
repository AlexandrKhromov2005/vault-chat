"""One-shot isolated proof of a NEW HA clean drain after external writes.

The fixture's contained runtime is not the old migration source. Preserve
its exact deployment/PVC identity and do not call original-source rollback.
The attempt remains private and durable even if a process crashes. This proof
resumes the same accepted runtime Auth-first, never opens the edge or writes
an active marker, and is not yet a backup or restore receipt.
"""
from dataclasses import asdict
from datetime import datetime,timezone
import os,secrets,socket,subprocess
from pathlib import Path
from scripts.vps import (
    cnpg_nats_post_containment as post,cnpg_activation_entry as entry,
    cnpg_nats_combined_runtime as runtime,nats_cutover_locked_target as target,
    nats_cutover_journal as j,nats_quiesce as q,nats_quiesce_read as observe,
    nats_quiesce_backend as backend,nats_quiesce_auth_final as final,
    nats_backup_checkpoint as checkpoint,
)


def require(ok,message):post.edge.require(ok,message)


def probe(raw,digest,record,stop_sha256,*,probe_id,now):
    value=post._document(raw,digest,{'version','kind','scope','cluster_uid','stop_sha256','observed_at',
        'endpoint','tls_reachable','probe_id','activation'},'post-containment-external-negative',record.scope)
    require(record.scope=='synthetic-fixture' and value['cluster_uid']==record.cluster_uid and
        value['stop_sha256']==stop_sha256 and value['tls_reachable'] is False and
        value['endpoint']=='synthetic-loopback:24443' and post.identity.matches(j.SHA,probe_id) and value['probe_id']==probe_id,
        'external negative observation refers to a different contained runtime')
    try:stamp=datetime.fromisoformat(value['observed_at'])
    except (ValueError,TypeError) as exc:raise q.QuiesceError('invalid outside probe time',code='invalid_combined_fresh_edge') from exc
    q._require_fresh(stamp,now,'post-containment outside negative probe',code='invalid_combined_fresh_edge')
    return value


def _states(snap,journal):
    states=runtime.require_recovered_apps_ready(journal,snap.snapshot.states)
    return tuple(sorted(states,key=lambda x:x.name))


class GuardedTransport(target.TargetTransport):
    def __init__(self,uid,*,guard,states):
        self.guard=guard;self.states={s.name:s for s in states};super().__init__(uid)
    def _scale_patch(self,namespace,name,operations,*,timeout,auth_only):
        self.guard();require(name in self.states and type(operations) is list and len(operations)==4 and
            operations[0].get('value')==self.states[name].uid and
            {operations[2].get('value'),operations[3].get('value')}=={0,self.states[name].replicas},
            'refusing scale outside recovered deployment identity')
        original=self.states[name];snap=observe.collect_inventory(self,timeout=min(30,timeout))
        found=[x for x in snap.snapshot.states if x.name==name]
        require(len(found)==1 and found[0].uid==original.uid and
                (found[0]==original if operations[3]['value']==0 else found[0].replicas==0 and not found[0].pods),
                'recovered deployment Pods changed before exact scale')
        return super()._scale_patch(namespace,name,operations,timeout=timeout,auth_only=auth_only)


def execute_synthetic(*,cluster,external_observer,provider_observer,backup_stage=None,**args):
    """Prove and resume a clean drain, on the explicit disposable fixture only."""
    record=args['record'];root=Path(cluster.ROOT);entry.require_lock(root)
    require(record.scope==args['scope']=='synthetic-fixture' and record.origin=='fresh-recovery' and
        os.geteuid()==0 and socket.gethostname()=='vault-k3s-restore-test' and
        Path('/run/vault-siem-disposable').is_file() and
        subprocess.check_output(['systemd-detect-virt'],text=True,timeout=10).strip()=='kvm',
        'post-containment drain strictly isolated-fixture-only')
    name=j.POST_CONTAINMENT_QUIESCE_NAME;private=post.edge.private
    require(not os.path.lexists(root/name) and callable(external_observer) and callable(provider_observer),
            'prior quiesce attempt requires reconciliation and independent observers')
    verified=post.verify(cluster=cluster,**args)
    require(verified['activation'] is False and verified['backup_verified'] is False,'unexpected active runtime')
    names=(post.edge.INTENT,j.COMBINED_EDGE_START_ATTEMPT_NAME,j.COMBINED_EDGE_STOP_ATTEMPT_NAME)
    def read():return tuple(private._read(root,n) for n in names)
    raw=read();zero,specs,service_sha=post.bind(record=record,edge_render=args['edge_render'],edge_sha256=args['edge_sha256'],
        stage_raw=raw[0],stage_sha256=args['stage_sha256'],start_raw=raw[1],start_sha256=args['start_sha256'],
        stop_raw=raw[2],stop_sha256=args['stop_sha256'],expected_ids=args['expected_ids'],scope=args['scope'])
    def local_fence():
        entry.require_lock(root)
        seen=post.start._observe(cluster=cluster,zero=zero,expected_ids=args['expected_ids'],service_sha=service_sha)
        require(all(seen[n][2]==spec for n,spec in specs.items()) and read()==raw,'contained edge or durable chain changed')
        return seen
    first=local_fence();plain=target.TargetTransport(record.cluster_uid);snapshot=observe.collect_inventory(plain,timeout=30)
    states=_states(snapshot,args['journal'])
    require(verified==post.verify(cluster=cluster,**args) and local_fence()==first and
            observe.collect_inventory(plain,timeout=30)==snapshot,'recovered runtime changed before quiescence')
    # A restarted provider has no fresh HTTP 200 evidence. Only the isolated
    # fixture may exercise its synthetic recipient and mock provider here;
    # never backdate or treat idle/unknown provider health as positive.
    provider_observer()
    require(local_fence()==first and observe.collect_inventory(plain,timeout=30)==snapshot,
            'runtime changed during synthetic provider observation')
    # A caller cannot recycle an earlier negative observation. Request the
    # outside probe after slow readiness checks and bind it to a new challenge.
    challenge=secrets.token_hex(32)
    external_raw,external_sha256=external_observer(challenge)
    probe(external_raw,external_sha256,record,args['stop_sha256'],probe_id=challenge,now=datetime.now(timezone.utc))
    require(local_fence()==first and observe.collect_inventory(plain,timeout=30)==snapshot,
            'contained runtime changed during fresh external probe')
    probe(external_raw,external_sha256,record,args['stop_sha256'],probe_id=challenge,now=datetime.now(timezone.utc))
    attempt=private._canonical({'version':1,'kind':'post-containment-clean-drain-attempt','scope':record.scope,
        'runtime_identity_sha256':j.digest(record.encode()),'stop_sha256':args['stop_sha256'],
        'external_probe_sha256':external_sha256,'applications':[asdict(s) for s in states],
        'operation':'clean-drain-proof' if backup_stage is None else 'staged-base-backup',
        'activation':False,'data_rollback':False})
    private._write(root,name,attempt)
    def guard():
        require(private._read(root,name)==attempt,'quiescence attempt changed');local_fence()
    guard();tr=GuardedTransport(record.cluster_uid,guard=guard,states=states);b=backend.Backend(tr)
    producer=q.quiesce(b,topology='ha',timeout=300)
    # Check that quiesce pinned the actual accepted recovered Pods, not the
    # original source journal's deployment identities.
    expected={s.name:(s.uid,s.replicas,s.pods) for s in states}
    actual={s.name:(s.uid,s.replicas,s.original_pods) for s in (*producer.evidence.stopped,producer.evidence.preserved_auth)}
    if actual!=expected:
        producer.resume(b,timeout=300);require(False,'drain selected different recovered application identities')
    try:guard()
    except Exception:
        producer.resume(b,timeout=300);raise
    handle=final.stop_final_auth(b,producer,timeout=180)
    try:
        guard();capture=checkpoint.capture(b,handle,timeout=120);guard()
        require(capture.inventory.topology==q.expected_topology('ha') and len(capture.inventory.brokers)==3,
                'actual three-broker clean drain required')
        result={'status':'post-containment-clean-drain-proof','scope':record.scope,
                'attempt_sha256':j.digest(attempt),'watermark':asdict(capture.phase.watermark),
                'activation':False,'data_rollback':False,'backup_verified':False}
        if backup_stage is not None:
            from scripts.vps import cnpg_nats_post_backup as backup
            result['staged_backup']=backup.capture(root=root,cluster=cluster,record=record,journal=args['journal'],
                marker_raw=args['marker_raw'],source=args['source'],ha=args['ha'],stage_root=backup_stage,
                backend=b,handle=handle,guard=guard,attempt_sha256=j.digest(attempt))
    finally:handle.resume(b)
    guard();after=post.verify(cluster=cluster,**args)
    require(after==verified,'restored accepted runtime identity changed')
    return result
