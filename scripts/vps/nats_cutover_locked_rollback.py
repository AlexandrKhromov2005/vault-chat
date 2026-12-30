"""Pre-client reverse execution: stop empty HA and retain every store.

This component never starts standalone or a client, and is not the full
rollback. Restoring the original broker later requires the authenticated
durable source checkpoint, original data and independent restore validation.
"""
from __future__ import annotations

import copy
from dataclasses import asdict
from datetime import datetime,timezone
import os
from pathlib import Path
import time

from scripts.vps import (
    cnpg_active_profile as active,cnpg_activation_entry as entry,
    cnpg_nats_stage_render as render,cnpg_operational_profile as cnpg,
    nats_cutover_journal as j,nats_cutover_locked_auth as auth,
    nats_cutover_locked_source as locked,nats_cutover_locked_target as target,
    nats_cutover_operations as op,nats_cutover_storage as storage,
    nats_cutover_target_ready as ready,nats_quiesce as q,
    nats_quiesce_broker as broker,nats_quiesce_k3s as k,
)

INTENT=j.ROLLBACK_INTENT_NAME
SCOPE=render.ADD|{render.NATS}


def require(ok,msg):
    if not ok:raise q.QuiesceError(msg,code='invalid_rollback_action')


def _auth_receipt(root,journal,previous,target_intent,original):
    raw=entry.secure_read(root/j.AUTH_INTENT_NAME,auth.MAX_INTENT_BYTES,private=True)
    require(raw.endswith(b'\n'),'incomplete Auth intent')
    lines=raw.splitlines();require(len(lines)==2,'Auth staging did not complete')
    header,done=map(k.strict_json,lines)
    require(all(type(x) is dict and locked.canonical(x)==line for x,line in zip((header,done),lines)),
            'noncanonical Auth intent')
    require(header.get('journal')==j.digest(previous.encode()) and header.get('target_intent')==target_intent
            and header.get('original')==original.sha256(),'Auth intent not bound to prior target')
    fresh=auth._receipt(header['revalidation'])
    ready._binding(previous,fresh,original=False)
    require(header['fresh']==fresh.sha256() and done.get('fresh')==fresh.sha256() and
            done.get('target_intent')==target_intent and done.get('request')==header.get('attempt'),
            'Auth intent proof differs')
    evidence={key:done[key] for key in ('auth_uid','auth_spec','fresh','target_intent','request')}
    digest=j.digest(locked.canonical(evidence))
    require(done.get('done')==digest and journal.evidence[-1]==('ha_clients_staged',digest),
            'Auth staging receipt not bound to durable journal')
    return j.digest(raw),evidence


class ReverseTransport(auth.AuthTransport):
    def reset_auth(self,request,*,timeout):
        require(type(request) is op.Request and request.method=='PATCH' and request.path==auth.AUTH_PATH
                and type(request.body) is list and len(request.body)==6,'invalid Auth reverse request')
        expected=[('test','/metadata/uid'),('test','/metadata/resourceVersion'),
                  ('test','/spec/replicas'),('test','/spec/template/spec/containers/0/name'),
                  ('test','/spec/template/spec/containers/0/env')]
        body=request.body
        require(all(type(x) is dict and set(x)=={'op','path','value'} and
                    (x['op'],x['path'])==pair for x,pair in zip(body[:5],expected)),
                'invalid Auth preconditions')
        vals=[x['value'] for x in body[:5]]
        require(isinstance(vals[0],str) and j.UID.fullmatch(vals[0]) and
                isinstance(vals[1],str) and op.RV.fullmatch(vals[1]) and
                type(vals[2]) is int and vals[2]==0 and vals[3]=='auth' and
                type(vals[4]) is list and vals[4] and
                vals[4][-1]=={'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'} and
                body[5]=={'op':'remove','path':'/spec/template/spec/containers/0/env/'+str(len(vals[4])-1)},
                'not the exact appended Auth replica value')
        end=k.deadline(timeout);self._cluster(end)
        raw=k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'patch','deployment','auth',
              '--type=json','--patch-file=/dev/stdin','-o','json'],timeout=k.remaining(end),data=locked.canonical(body))
        self._cluster(end);return k.strict_json(raw)

    def scale_zero(self,request,*,timeout):
        names=set(storage.HA.statefulsets)
        prefix='/apis/apps/v1/namespaces/vault-chat/statefulsets/'
        require(type(request) is op.Request and request.method=='PATCH' and request.path.startswith(prefix)
                and request.path.removeprefix(prefix) in names and type(request.body) is list and
                len(request.body)==4,'unknown target scale request')
        body=request.body;expected=[('test','/metadata/uid'),('test','/metadata/resourceVersion'),
                                    ('test','/spec/replicas'),('replace','/spec/replicas')]
        require(all(type(x) is dict and set(x)=={'op','path','value'} and
                    (x['op'],x['path'])==pair for x,pair in zip(body,expected)),'invalid target scale preconditions')
        v=[x['value'] for x in body]
        require(isinstance(v[0],str) and j.UID.fullmatch(v[0]) and isinstance(v[1],str)
                and op.RV.fullmatch(v[1]) and type(v[2]) is int and v[2]==1 and
                type(v[3]) is int and v[3]==0,'invalid target scale values')
        end=k.deadline(timeout);self._cluster(end)
        raw=k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'patch','statefulset',
                    request.path.removeprefix(prefix),'--type=json','--patch-file=/dev/stdin','-o','json'],
                    timeout=k.remaining(end),data=locked.canonical(body))
        self._cluster(end);return k.strict_json(raw)

    def delete_target(self,key,request,*,timeout):
        kind,name,ns=key
        require(ns==q.NAMESPACE and (key in SCOPE or kind=='ConfigMap' and name.startswith('nats-ha-config-'))
                and type(request) is op.Request and request.method=='DELETE'
                and request.path==op._HA_CREATE_PATHS[kind]+'/'+name,'unknown target deletion')
        body=request.body;pre=body.get('preconditions',{}) if type(body) is dict else {}
        require(type(pre) is dict and set(pre)=={'uid','resourceVersion'} and
                isinstance(pre['uid'],str) and j.UID.fullmatch(pre['uid']) and
                isinstance(pre['resourceVersion'],str) and op.RV.fullmatch(pre['resourceVersion']) and
                body=={'apiVersion':'v1','kind':'DeleteOptions','preconditions':pre,'propagationPolicy':'Foreground'},
                'invalid target delete preconditions')
        end=k.deadline(timeout);self._cluster(end)
        k.bounded_output([self.binary,'kubectl','delete','--raw='+request.path,'-f','-'],
                          timeout=k.remaining(end),data=locked.canonical(body));self._cluster(end)

    def get_target(self,key,*,timeout):
        kind,name,ns=key
        require(ns==q.NAMESPACE and (key in SCOPE or kind=='ConfigMap' and name.startswith('nats-ha-config-')),
                'unexpected reverse target read')
        end=k.deadline(timeout);self._cluster(end)
        raw=k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'get',target.TYPES[kind][1],name,
                             '--ignore-not-found','-o','json'],timeout=k.remaining(end))
        return k.strict_json(raw) if raw.strip() else None


def _root_intent(root,header):
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fd=os.open(INTENT,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
        try:target._record(fd,header);os.fsync(d);return fd
        except BaseException:os.close(fd);raise
    finally:os.close(d)


def _rollback_base(transport,expected,planned,remaining,dryruns,reviewed,retained,end):
    states,raw=target._inventories(transport,expected,end);target._retained(raw,expected)
    observed=target._objects(raw);target._target_prefix(observed,planned,remaining,dryruns)
    labels=[{'app':'nats','broker':'nats-ha','peer':'nats-ha-'+x} for x in 'abc']
    target._policy_guard(observed,reviewed,labels,created=remaining,old_allowed=False)
    claims=broker._objects(raw['claims'],'v1','PersistentVolumeClaim');vols=storage._volumes(raw['pvs'])
    require(tuple(storage._claim(item.pvc,claims,vols) for item in retained)==retained,
            'HA target retained store identity changed during rollback')
    pods=broker._objects(raw['pods'],'v1','Pod')
    for pod,_,_ in pods.values():
        for vol in pod['spec'].get('volumes',[]):
            claim=vol.get('persistentVolumeClaim',{}).get('claimName')
            require(claim not in storage.HA.pvcs or
                    pod['metadata']['name']==claim.removeprefix('data-'),
                    'target broker store mounted by unexpected Pod')
    return states,raw,observed,pods


def _target_terminating(transport,expected,retiring,end,error):
    if retiring is None or error.code!='invalid_inventory' or str(error)!='Pod is terminating':return False
    raw=k.strict_json(transport.read_list('pods',q.NAMESPACE,timeout=min(30,k.remaining(end))))
    if not isinstance(raw,dict) or not isinstance(raw.get('items'),list) or raw.get('metadata',{}).get('continue'):return False
    seen=False
    for pod in raw['items']:
        meta=pod.get('metadata',{})
        if not meta.get('deletionTimestamp'):continue
        refs=meta.get('ownerReferences',[])
        if (seen or meta.get('name')!=retiring.pod or meta.get('uid')!=retiring.pod_uid
            or meta.get('namespace')!=q.NAMESPACE or len(refs)!=1 or
            refs[0].get('kind')!='StatefulSet' or refs[0].get('name')!=retiring.statefulset
            or refs[0].get('uid')!=retiring.statefulset_uid or refs[0].get('controller') is not True):
            return False
        seen=True
    return True


def _await_scale(root,lock_fd,journal,transport,planned,remaining,dryruns,reviewed,retained,retiring,end):
    key=('StatefulSet',retiring.statefulset,q.NAMESPACE)
    while True:
        locked._guard(root,lock_fd,journal)
        try:_,raw,observed,pods=_rollback_base(transport,journal,planned,remaining,dryruns,reviewed,retained,end)
        except q.QuiesceError as error:
            if not _target_terminating(transport,journal,retiring,end,error):raise
            time.sleep(min(.5,k.remaining(end)));continue
        obj=observed[key];status=obj.get('status',{})
        if retiring.pod not in pods and status.get('observedGeneration')==obj['metadata'].get('generation') and all(
             type(status.get(name,0)) is int and status.get(name,0)==0 for name in ('replicas','currentReplicas','readyReplicas','updatedReplicas')):
            return
        time.sleep(min(.5,k.remaining(end)))


def reverse_empty_target(*,root:Path,lock_fd:int,expected:j.Journal,profile,data,source,target_render,jobs,timeout:float=300):
    """Stop and remove only the exact empty pre-client HA target; preserve disks."""
    require(isinstance(expected,j.Journal) and expected.phase=='ha_clients_staged','staged-but-stopped Auth journal required')
    root=Path(root);end=k.deadline(timeout);locked._guard(root,lock_fd,expected)
    require(not any(os.path.lexists(root/name) for name in (INTENT,j.CLIENT_RESUME_INTENT_NAME,j.GATEWAY_INTENT_NAME,j.EDGE_FENCE_INTENT_NAME)),'interrupted rollback or client resume intent requires recovery')
    previous=j.Journal(expected.identity,'ha_brokers_ready',expected.sequence-1,expected.evidence[:-1])
    i=expected.identity;marker=entry.secure_read(root/'.env.cnpg',active.MAX_MARKER_BYTES,private=True)
    plan=op._reviewed_combined_plan(i,cluster_uid=i.cluster_uid,deployed_commit=i.deployed_commit,cnpg_marker_raw=marker,
                     profile=profile,data=data,source=source,target=target_render,jobs=jobs)
    reviewed=render.objects(plan['app']['items']);planned=auth._planned(reviewed);reviewed={**reviewed,**target._base_policies()}
    target_intent,created,original,secret_ids=auth._target_intent(root,previous,planned)
    auth_intent,auth_evidence=_auth_receipt(root,expected,previous,target_intent,original)
    transport=ReverseTransport(i.cluster_uid);material=target._tls_material(root)
    require(target._secret_receipt(transport,material,end)==secret_ids,'target TLS changed before rollback')
    dryruns={key:target._normalized(transport.dryrun_declared(req.body,timeout=min(30,k.remaining(end))),req.body) for key,req in planned.items()}
    old_auth=copy.deepcopy(render.objects(cnpg.build_operational_plan(profile,data,source,jobs)['app']['items'])[render.AUTH])
    old_auth['spec']['replicas']=0;old_spec=transport.dryrun_declared(old_auth,timeout=min(30,k.remaining(end)))['spec']
    staged=copy.deepcopy(old_spec);staged['template']['spec']['containers'][0]['env'].append({'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'})
    current_auth=transport.auth(timeout=min(15,k.remaining(end)))
    require(current_auth['metadata']['uid']==auth_evidence['auth_uid']==next(d.uid for d in i.deployments if d.name=='auth')
            and current_auth['spec']==staged and j.digest(locked.canonical(staged))==auth_evidence['auth_spec'],
            'staged Auth spec changed before reverse execution')
    states,before,evidence=auth._actual(transport,expected,planned,created,dryruns,reviewed,end)
    rounds=[]
    for n in range(3):
        if n:require(k.remaining(end)>=1.1,'rollback observation interval unavailable');time.sleep(1.1)
        rounds.append({b.pod:{e:transport.monitor(b,e,timeout=min(15,k.remaining(end))) for e in ready.ENDPOINTS} for b in evidence.topology.brokers})
    states_after,after,current=auth._actual(transport,expected,planned,created,dryruns,reviewed,end)
    fresh=ready.verify_target_ready(journal=ready._source_checkpoint(previous),states_before=states,states_after=states_after,
          cluster_uid=i.cluster_uid,deployed_commit=i.deployed_commit,cnpg_marker_raw=marker,
          before=target._broker_raw(before),after=target._broker_raw(after),rounds=rounds,observed_at=datetime.now(timezone.utc))
    ready.require_revalidated_staging_receipt(previous,original,fresh,current,datetime.now(timezone.utc))
    retained=current.active
    header={'journal':j.digest(expected.encode()),'target_intent':target_intent,'auth_intent':auth_intent,
            'empty_target':asdict(fresh),'retained':[asdict(x) for x in retained]}
    pending=expected.advance('rollback_pending',j.digest(locked.canonical(header)))
    locked._guard(root,lock_fd,expected)
    require(auth._target_intent(root,previous,planned)[0]==target_intent and
            _auth_receipt(root,expected,previous,target_intent,original)[0]==auth_intent,
            'durable input intent changed before rollback')
    require(target._secret_receipt(transport,material,end)==secret_ids,'target TLS changed before rollback commit')
    ready.require_revalidated_staging_receipt(previous,original,fresh,current,datetime.now(timezone.utc))
    fd=_root_intent(root,header)
    try:
        j.write_at(root,expected,pending,lock_fd=lock_fd)
        # Revert only the appended Auth env variable with CAS.
        current_auth=transport.auth(timeout=min(15,k.remaining(end)))
        require(current_auth['metadata']['uid']==auth_evidence['auth_uid'] and current_auth['spec']==staged,
                'Auth changed before reverse patch')
        env=staged['template']['spec']['containers'][0]['env']
        req=op.Request('PATCH',auth.AUTH_PATH,[
            {'op':'test','path':'/metadata/uid','value':current_auth['metadata']['uid']},
            {'op':'test','path':'/metadata/resourceVersion','value':current_auth['metadata']['resourceVersion']},
            {'op':'test','path':'/spec/replicas','value':0},
            {'op':'test','path':'/spec/template/spec/containers/0/name','value':'auth'},
            {'op':'test','path':'/spec/template/spec/containers/0/env','value':env},
            {'op':'remove','path':'/spec/template/spec/containers/0/env/'+str(len(env)-1)}])
        target._record(fd,{'attempt':'restore-auth-source-spec','request':j.digest(locked.canonical(asdict(req)))})
        response=transport.reset_auth(req,timeout=min(30,k.remaining(end)))
        require(response['metadata']['uid']==auth_evidence['auth_uid'] and response['spec']==old_spec,
                'reverse Auth patch changed more than reviewed env')
        require(transport.auth(timeout=min(15,k.remaining(end)))['spec']==old_spec,'reverse Auth spec not observed')
        target._record(fd,{'done':'restore-auth-source-spec','uid':auth_evidence['auth_uid']})
        remaining=dict(created)
        for retiring in current.topology.brokers:
            locked._guard(root,lock_fd,pending)
            _,_,observed,pods=_rollback_base(transport,pending,planned,remaining,dryruns,reviewed,retained,end)
            key=('StatefulSet',retiring.statefulset,q.NAMESPACE);obj=observed[key]
            require(retiring.pod in pods and pods[retiring.pod][2]==retiring.pod_uid,'target Pod replaced before stop')
            storage._retention(obj)
            transport._pod(retiring.pod,retiring.pod_uid,'nats',retiring.container_id,retiring.restart_count,end)
            req=op.Request('PATCH',op._HA_CREATE_PATHS['StatefulSet']+'/'+retiring.statefulset,[
              {'op':'test','path':'/metadata/uid','value':retiring.statefulset_uid},
              {'op':'test','path':'/metadata/resourceVersion','value':obj['metadata']['resourceVersion']},
              {'op':'test','path':'/spec/replicas','value':1},{'op':'replace','path':'/spec/replicas','value':0}])
            target._record(fd,{'attempt':['scale',retiring.statefulset],'request':j.digest(locked.canonical(asdict(req)))})
            response=transport.scale_zero(req,timeout=min(30,k.remaining(end)))
            require(response['metadata']['uid']==retiring.statefulset_uid and response['spec']['replicas']==0,'target scale response changed')
            dryruns[key]['spec']['replicas']=0
            _await_scale(root,lock_fd,pending,transport,planned,remaining,dryruns,reviewed,retained,retiring,end)
            target._record(fd,{'done':['scale',retiring.statefulset],'uid':retiring.statefulset_uid})
        # EndpointSlice removal can lag Pod termination. Require empty route
        # sets before deleting any target controller or service.
        while True:
            locked._guard(root,lock_fd,pending)
            _,raw,_,pods=_rollback_base(transport,pending,planned,remaining,dryruns,reviewed,retained,end)
            require(not (set(pods)&set(ready.PODS)),'HA broker Pod returned before deletion')
            slices=broker._objects(raw['slices'],'discovery.k8s.io/v1','EndpointSlice')
            if not any(obj.get('endpoints') for obj,meta,_ in slices.values()
                       if meta.get('labels',{}).get('kubernetes.io/service-name') in ('nats','nats-ha-metrics','nats-ha-peer')):
                break
            time.sleep(min(.5,k.remaining(end)))
        # All HA brokers and clients are now stopped. Delete only exact created
        # objects, never any claim or PV, and keep both sets of retained stores.
        for key in reversed(tuple(planned)):
            locked._guard(root,lock_fd,pending)
            _,_,observed,pods=_rollback_base(transport,pending,planned,remaining,dryruns,reviewed,retained,end)
            require(not (set(pods)&set(ready.PODS)),'HA broker Pod returned before deletion')
            obj=observed[key];uid=remaining[key]
            req=op.Request('DELETE',op._HA_CREATE_PATHS[key[0]]+'/'+key[1],
                    {'apiVersion':'v1','kind':'DeleteOptions','preconditions':{'uid':uid,'resourceVersion':obj['metadata']['resourceVersion']},'propagationPolicy':'Foreground'})
            target._record(fd,{'attempt':['delete',*key],'request':j.digest(locked.canonical(asdict(req)))})
            transport.delete_target(key,req,timeout=min(30,k.remaining(end)))
            while True:
                result=transport.get_target(key,timeout=min(15,k.remaining(end)))
                if result is None:break
                require(result.get('metadata',{}).get('uid')==uid,'target replaced during delete')
                time.sleep(min(.5,k.remaining(end)))
            del remaining[key];target._record(fd,{'done':['delete',*key],'uid':uid})
        locked._guard(root,lock_fd,pending)
        _,raw,_,pods=_rollback_base(transport,pending,planned,remaining,dryruns,reviewed,retained,end)
        require(not (set(pods)&set(ready.PODS)) and not remaining,'target teardown incomplete')
        # EndpointSlice garbage collection is asynchronous; wait only
        # read-only for the exact target Service names to disappear.
        while True:
            slices=broker._objects(raw['slices'],'discovery.k8s.io/v1','EndpointSlice')
            if not any(meta.get('labels',{}).get('kubernetes.io/service-name') in ('nats','nats-ha-metrics','nats-ha-peer') for _,meta,_ in slices.values()):
                break
            time.sleep(min(.5,k.remaining(end)))
            _,raw,_,_=_rollback_base(transport,pending,planned,remaining,dryruns,reviewed,retained,end)
        receipt=j.digest(locked.canonical({'journal':j.digest(pending.encode()),'original':asdict(op._original(pending)),
                                  'retained':[asdict(x) for x in retained]}))
        target._record(fd,{'target_removed':receipt})
        return pending,receipt
    finally:os.close(fd)
