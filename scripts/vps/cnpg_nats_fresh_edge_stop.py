"""Contain a started disposable fresh-recovery edge without rolling back data.

After clients may have written, restoring the old broker or old database
snapshot is not safe. This fixture-only stop changes two replica counts and
never deletes resources or selects an active operational profile.
"""
import copy,json,os,socket,subprocess,time
from dataclasses import asdict
from pathlib import Path
from scripts.vps import (
    cnpg_activation_entry as entry,cnpg_nats_fresh_edge as edge,
    cnpg_nats_combined_runtime as runtime,nats_cutover_edge_fence as fence,
    nats_cutover_gateway_transport as transport,nats_cutover_operations as op,
    nats_cutover_journal as j,nats_combined_fresh_restore as fresh,
)


def prepare(*,cluster,scope,stage_sha256,start_sha256,record,journal,marker_raw,source,ha,paired_raw,paired_sha256):
    root=Path(cluster.ROOT);entry.require_lock(root);require=edge.require
    require(scope==record.scope=='synthetic-fixture' and record.origin=='fresh-recovery',
            'fixture-only edge containment')
    require(not os.path.lexists(root/j.COMBINED_EDGE_STOP_ATTEMPT_NAME),'prior containment attempt requires reconciliation')
    stage=edge.private._read(root,edge.INTENT);attempt=edge.private._read(root,j.COMBINED_EDGE_START_ATTEMPT_NAME)
    require(j.digest(stage)==stage_sha256 and j.digest(attempt)==start_sha256,'start/stage evidence changed')
    st=json.loads(stage);a=json.loads(attempt)
    require(edge.private._canonical(st)==stage and edge.private._canonical(a)==attempt and
            st['scope']==a['scope']==scope and st['cluster_uid']==record.cluster_uid and
            a['stage_sha256']==stage_sha256 and st['activation'] is a['activation'] is False,
            'durable operation identity changed')
    require(type(a['requests']) is list and len(a['requests'])==2,'exact start pair required')
    expected={}
    for value,name in zip(a['requests'],('coturn','haproxy'),strict=True):
        request=op.Request(**value);uid=request.body[0]['value'];old=request.body[2]['value']
        transport._shape(request,'/apis/apps/v1/namespaces/'+edge.EDGE+'/deployments/'+name,uid,old,1)
        require(type(old.get('replicas')) is int and old['replicas']==0,'start did not originate fenced')
        spec=copy.deepcopy(old);spec['replicas']=1
        expected[name]=(uid,spec)
    live=dict(root=root,record=record,journal=journal,marker_raw=marker_raw,source=source,ha=ha,
              kubectl=cluster.kubectl,scope=scope,paired_raw=paired_raw,paired_sha256=paired_sha256)
    def observe():
        require(fence.service_digest(fresh._get(cluster,'services','-A',namespace=None))==st['services_sha256'],
                'service inventory changed')
        result=[]
        for name in ('haproxy','coturn'): # fence HTTPS before TURN
            obj=edge._get(cluster,'Deployment',name);uid,rv=fence._reference(obj,'apps/v1','Deployment',edge.EDGE,name)
            spec=obj.get('spec');require((uid,spec)==expected[name],'active edge identity/spec differs')
            result.append(op.Request('PATCH','/apis/apps/v1/namespaces/'+edge.EDGE+'/deployments/'+name,[
                {'op':'test','path':'/metadata/uid','value':uid},
                {'op':'test','path':'/metadata/resourceVersion','value':rv},
                {'op':'test','path':'/spec','value':copy.deepcopy(spec)},
                {'op':'replace','path':'/spec/replicas','value':0}]))
        return tuple(result)
    before=observe();verified=runtime.verify_paired_runtime(**live);after=observe()
    require(before==after and verified['scope']==scope and verified['activation'] is False and
            edge.private._read(root,edge.INTENT)==stage and
            edge.private._read(root,j.COMBINED_EDGE_START_ATTEMPT_NAME)==attempt,'edge changed across containment preflight')
    return after


def _wait_stopped(cluster,name,uid,spec,generation,*,timeout=90):
    """Controller rollout status can precede final pod termination. Only
    re-observe; never re-apply the CAS. Fail immediately on desired drift."""
    require=edge.require;deadline=time.monotonic()+timeout
    require(type(generation) is int and generation>0,'invalid patch generation')
    while True:
        observed=edge._get(cluster,'Deployment',name)
        require(type(observed) is dict and observed['metadata'].get('uid')==uid and
                observed.get('spec')==spec and observed['metadata'].get('generation')==generation,
                'edge identity or desired spec changed during stop')
        status=observed.get('status',{})
        counts=[status.get(k,0) for k in ('replicas','readyReplicas','availableReplicas','updatedReplicas','terminatingReplicas')]
        require(type(status) is dict and all(type(v) is int and v>=0 for v in counts),
                'invalid edge stop status')
        if status.get('observedGeneration')==generation and all(v==0 for v in counts):
            return
        require(time.monotonic()<deadline,'edge stop convergence timeout; reconcile without patch retry')
        time.sleep(2)


def _wait_fence(cluster,*,timeout=90):
    deadline=time.monotonic()+timeout
    while True:
        if cluster.host_ports_free() and cluster.private_edge_ports_free() and not fence._items(
                fresh._get(cluster,'pods',namespace=edge.EDGE),('List','PodList')):
            return
        edge.require(time.monotonic()<deadline,'edge listeners or pods did not drain; reconcile without patch retry')
        time.sleep(2)


def execute_synthetic(*,cluster,**args):
    root=Path(cluster.ROOT);require=edge.require
    require(os.geteuid()==0 and socket.gethostname()=='vault-k3s-restore-test' and
            Path('/run/vault-siem-disposable').is_file() and
            subprocess.check_output(['systemd-detect-virt'],text=True,timeout=10).strip()=='kvm',
            'edge containment is isolated-fixture-only')
    marker=j.COMBINED_EDGE_STOP_ATTEMPT_NAME
    requests=prepare(cluster=cluster,**args)
    raw=edge.private._canonical({'version':1,'kind':'combined-fresh-edge-stop-attempt',
        'scope':args['scope'],'stage_sha256':args['stage_sha256'],'start_sha256':args['start_sha256'],
        'requests':[asdict(x) for x in requests],'activation':False,'data_rollback':False})
    edge.private._write(root,marker,raw)
    for req,name in zip(requests,('haproxy','coturn'),strict=True):
        entry.require_lock(root);require(edge.private._read(root,marker)==raw,'containment attempt changed')
        result=cluster.kubectl('patch','deployment',name,'--type=json','--patch-file=/dev/stdin','-o','json',
                    namespace=edge.EDGE,stdin=json.dumps(req.body),capture=True,timeout=30)
        objs=edge.plan._objects(result);require(len(objs)==1,'ambiguous containment patch')
        obj=next(iter(objs.values()));spec=copy.deepcopy(req.body[2]['value']);spec['replicas']=0
        require(obj.get('metadata',{}).get('uid')==req.body[0]['value'] and obj.get('spec')==spec,
                'containment patch response changed')
        cluster.kubectl('rollout','status','deployment/'+name,'--timeout=90s',namespace=edge.EDGE,capture=True,timeout=100)
        _wait_stopped(cluster,name,req.body[0]['value'],spec,obj['metadata'].get('generation'))
    _wait_fence(cluster)
    live=dict(root=root,kubectl=cluster.kubectl,**{k:args[k] for k in
        ('record','journal','marker_raw','source','ha','scope','paired_raw','paired_sha256')})
    require(runtime.verify_paired_runtime(**live)['activation'] is False and
            cluster.host_ports_free() and cluster.private_edge_ports_free() and
            edge.private._read(root,marker)==raw,'runtime or fence changed after containment')
    return {'status':'synthetic-edge-contained','scope':args['scope'],'attempt_sha256':j.digest(raw),
            'activation':False,'data_rollback':False}
