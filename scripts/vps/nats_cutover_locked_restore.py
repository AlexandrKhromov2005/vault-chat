"""Recreate only the reviewed standalone broker after verified empty HA removal.

A durable authenticated source checkpoint is mandatory. The recovered broker
may have a new server/controller identity, but the original persistent claim
and all stream/consumer watermarks and retained HA disks must match. No
client resumption, no markers, no reissue of uncertain create requests.
"""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime,timezone
import os
from pathlib import Path
import time

from scripts.vps import (
    cnpg_active_profile as active,cnpg_activation_entry as entry,
    cnpg_nats_stage_render as render,nats_backup_watermark as watermark,
    nats_cutover_checkpoint as checkpoint,nats_cutover_journal as j,
    nats_cutover_locked_auth as auth,nats_cutover_locked_source as locked,
    nats_cutover_locked_target as target,nats_cutover_operations as op,
    nats_cutover_locked_rollback as reverse,nats_cutover_target_ready as ready,
    nats_cutover_storage as storage,nats_quiesce as q,nats_quiesce_broker as broker,
    nats_quiesce_k3s as k,
)

INTENT=j.SOURCE_RESTORE_INTENT_NAME


def require(ok,msg):
    if not ok:raise q.QuiesceError(msg,code='invalid_source_restore_action')


def _removed_proof(root,journal,target_plan):
    raw=entry.secure_read(root/j.ROLLBACK_INTENT_NAME,auth.MAX_INTENT_BYTES,private=True)
    require(raw.endswith(b'\n'),'incomplete rollback intent')
    lines=raw.splitlines();require(len(lines)==30,'target teardown is incomplete')
    records=[k.strict_json(line) for line in lines]
    require(all(type(x) is dict and locked.canonical(x)==l for x,l in zip(records,lines)),'noncanonical rollback intent')
    header=records[0];prior=j.Journal(journal.identity,'ha_clients_staged',journal.sequence-1,journal.evidence[:-1])
    require(set(header)=={'journal','target_intent','auth_intent','empty_target','retained'} and
            header['journal']==j.digest(prior.encode()) and
            journal.evidence[-1]==('rollback_pending',j.digest(locked.canonical(header))),
            'rollback intent not bound to journal')
    previous=j.Journal(prior.identity,'ha_brokers_ready',prior.sequence-1,prior.evidence[:-1])
    target_digest,created,original,_=auth._target_intent(root,previous,target_plan)
    auth_digest,auth_evidence=reverse._auth_receipt(root,prior,previous,target_digest,original)
    require(header['target_intent']==target_digest and header['auth_intent']==auth_digest,
            'rollback history does not bind original target and Auth staging')
    fresh=auth._receipt(header['empty_target']);ready._binding(previous,fresh,original=False)
    def persistent(receipt):
        return tuple(sorted((row[0],row[2],row[3],*row[7:]) for row in receipt.brokers))
    require(fresh.services==original.services and persistent(fresh)==persistent(original) and
            datetime.fromisoformat(fresh.observed_at)>datetime.fromisoformat(original.observed_at),
            'empty-target receipt does not preserve prior durable identities')
    for index in range(1,29,2):
        a,b=records[index:index+2]
        require(set(a)=={'attempt','request'} and set(b)=={'done','uid'} and
                a['attempt']==b['done'] and isinstance(a['request'],str) and j.SHA.fullmatch(a['request']) and
                isinstance(b['uid'],str) and j.UID.fullmatch(b['uid']),'incomplete reverse operation')
    require(records[1]['attempt']=='restore-auth-source-spec' and records[2]['uid']==auth_evidence['auth_uid']==
            next(d.uid for d in prior.identity.deployments if d.name=='auth'),'Auth reverse identity not recorded')
    require([records[n]['attempt'] for n in (3,5,7)]==[['scale',name] for name in storage.HA.statefulsets],
            'HA scale receipts incomplete')
    for index,name in zip((4,6,8),storage.HA.statefulsets,strict=True):
        require(records[index]['uid']==created[('StatefulSet',name,q.NAMESPACE)] and
                any(row[0]==name+'-0' and row[3]==records[index]['uid'] for row in fresh.brokers),
                'scaled controller UID differs from empty-target receipt')
    for index,key in enumerate(reversed(tuple(target_plan))):
        at=9+2*index
        require(records[at]['attempt']==['delete',*key] and records[at+1]['uid']==created[key],
                'target deletes are incomplete, reordered or replaced')
    claims=header.get('retained')
    require(type(claims) is list and len(claims)==3 and all(type(x) is dict and set(x)=={'pvc','uid','volume','volume_uid'} for x in claims),
            'retained HA storage receipt missing')
    retained=tuple(storage.RetainedClaim(**x) for x in claims)
    require({x.pvc for x in retained}==set(storage.HA.pvcs) and len({x.volume_uid for x in retained})==3 and
            {(x.pvc,x.uid,x.volume,x.volume_uid) for x in retained}=={tuple(row[7:]) for row in fresh.brokers},
            'invalid retained HA storage proof')
    result=j.digest(locked.canonical({'journal':j.digest(journal.encode()),'original':asdict(op._original(journal)),
                                  'retained':[asdict(x) for x in retained]}))
    require(records[-1]=={'target_removed':result},'target removed receipt differs')
    return j.digest(raw),retained


class RestoreTransport(target.TargetTransport):
    def post_source(self,req,*,dry,timeout):
        require(type(req) is op.Request and req.method=='POST' and type(dry) is bool,
                'standalone create-only request required')
        key=target._key(req.body);kind,name,ns=key
        require(key in render.REMOVE|{render.NATS} and req.path==op._HA_CREATE_PATHS.get(kind)
                and req.body.get('metadata',{}).get('namespace')==q.NAMESPACE and 'status' not in req.body,
                'restore request outside reviewed standalone scope')
        end=k.deadline(timeout);self._cluster(end)
        raw=k.bounded_output([self.binary,'kubectl','create','--raw='+req.path+('?dryRun=All' if dry else ''),'-f','-'],
                          timeout=k.remaining(end),data=locked.canonical(req.body))
        self._cluster(end);return k.strict_json(raw)


def _plan(journal,marker,profile,data,source,target_render,jobs):
    i=journal.identity
    combined=op._reviewed_combined_plan(i,cluster_uid=i.cluster_uid,deployed_commit=i.deployed_commit,cnpg_marker_raw=marker,
            profile=profile,data=data,source=source,target=target_render,jobs=jobs)
    old=render.objects(source);cm=render.cm_key(old,r'nats-[a-z0-9]{10}')
    keys=render.REMOVE|{render.NATS}
    require(len(keys)==4 and render.digest([old[x] for x in keys|{cm}])==render.SOURCE_BROKER_SHA256,
            'source broker render differs')
    result={key:op.Request('POST',op._HA_CREATE_PATHS[key[0]],old[key])
            for key in sorted(keys,key=lambda x:(op._HA_CREATE_ORDER.index(x[0]),x[1]))}
    return old,cm,result,auth._planned(render.objects(combined['app']['items']))


def _snapshot(transport,journal,old,cm,planned,created,dryruns,retained,end):
    states,raw=target._inventories(transport,journal,end);observed=target._objects(raw)
    claims=broker._objects(raw['claims'],'v1','PersistentVolumeClaim');vols=storage._volumes(raw['pvs'])
    require(storage._claim(storage.OLD,claims,vols)==op._original(journal) and
            tuple(storage._claim(x.pvc,claims,vols) for x in retained)==retained,'retained old or HA disk changed')
    require(cm in observed and observed[cm].get('data')==old[cm].get('data')
            and not observed[cm].get('binaryData'),'retained exact standalone ConfigMap differs')
    require(not (set(observed)&render.ADD) and not any(k[0]=='ConfigMap' and k[1].startswith('nats-ha-config-') for k in observed),
            'HA resource returned during source restoration')
    for key,req in planned.items():
        obj=observed.get(key)
        if key not in created:require(obj is None,'unplanned source resource already present')
        else:require(obj is not None and target._uid(obj,key)==created[key] and
                    target._normalized(obj,req.body)==dryruns[key],'source resource replaced or drifted')
    expected_policies={**old,**target._base_policies()}
    if ('NetworkPolicy','nats-metrics',q.NAMESPACE) not in created:
        expected_policies.pop(('NetworkPolicy','nats-metrics',q.NAMESPACE))
    pod_spec=old[('StatefulSet','nats',q.NAMESPACE)]['spec']['template']
    labels={**pod_spec['metadata']['labels'],
            'statefulset.kubernetes.io/pod-name':'nats-0','apps.kubernetes.io/pod-index':'0'}
    pods=broker._objects(raw['pods'],'v1','Pod')
    if 'nats-0' in pods:
        pod,meta,_=pods['nats-0'];references=meta.get('ownerReferences',[])
        controller=('StatefulSet','nats',q.NAMESPACE)
        require(controller in created and len(references)==1 and references[0].get('kind')=='StatefulSet'
                and references[0].get('name')=='nats' and references[0].get('uid')==created[controller]
                and references[0].get('controller') is True,'unexpected source Pod owner')
        require(all(meta.get('labels',{}).get(k)==v for k,v in pod_spec['metadata']['labels'].items()),
                'source Pod labels changed')
        labels.update(meta.get('labels',{}))
    for key,obj in observed.items():
        if key[0]=='Service' and key not in planned:
            selector=obj['spec'].get('selector')
            require(not (isinstance(selector,dict) and selector and all(labels.get(k)==v for k,v in selector.items())),
                    'unexpected Service selects standalone broker')
    target._policy_guard(observed,expected_policies,[labels],old_allowed=True)
    for name,(pod,meta,_) in pods.items():
        require(name not in ready_pods() and not(meta.get('labels',{}).get('broker')=='nats-ha'),'HA Pod returned')
        for volume in pod['spec'].get('volumes',[]):
            claim=volume.get('persistentVolumeClaim',{}).get('claimName')
            require(claim not in storage.HA.pvcs and (claim!=storage.OLD or name=='nats-0'),
                    'retained broker claim mounted by unexpected Pod')
    return states,raw


def ready_pods():return set(storage.HA.broker_pods)


def restore_source(*,root:Path,lock_fd:int,expected:j.Journal,profile,data,source,target_render,jobs,timeout:float=300):
    require(isinstance(expected,j.Journal) and expected.phase=='rollback_pending','pending verified rollback required')
    root=Path(root);end=k.deadline(timeout);locked._guard(root,lock_fd,expected)
    require(not os.path.lexists(root/INTENT),'interrupted source restore requires explicit recovery')
    cp=checkpoint.read(root,lock_fd,expected)
    marker=entry.secure_read(root/'.env.cnpg',active.MAX_MARKER_BYTES,private=True)
    old,cm,planned,target_plan=_plan(expected,marker,profile,data,source,target_render,jobs)
    removed_digest,retained=_removed_proof(root,expected,target_plan)
    transport=RestoreTransport(expected.identity.cluster_uid)
    material=target._tls_material(root);secret_ids=target._secret_receipt(transport,material,end)
    created={};dryruns={}
    _snapshot(transport,expected,old,cm,planned,created,dryruns,retained,end)
    for key,req in planned.items():
        result=transport.post_source(req,dry=True,timeout=min(30,k.remaining(end)))
        require(target._key(result)==key and op._declared_fields_equal(req.body,result),'source dry-run changed declared fields')
        dryruns[key]=target._normalized(result,req.body)
    locked._guard(root,lock_fd,expected)
    require(_removed_proof(root,expected,target_plan)[0]==removed_digest and checkpoint.read(root,lock_fd,expected)==cp,
            'source restore checkpoint changed after preflight')
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fd=os.open(INTENT,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
        try:
            target._record(fd,{'journal':j.digest(expected.encode()),'rollback_intent':removed_digest,
                       'checkpoint':cp.digest(),'requests':[j.digest(locked.canonical(asdict(x))) for x in planned.values()]})
            os.fsync(d)
        except BaseException:os.close(fd);raise
    finally:os.close(d)
    try:
        for key,req in planned.items():
            locked._guard(root,lock_fd,expected)
            _snapshot(transport,expected,old,cm,planned,created,dryruns,retained,end)
            require(target._secret_receipt(transport,material,end)==secret_ids,'TLS Secret changed during source restoration')
            target._record(fd,{'attempt':list(key),'request':j.digest(locked.canonical(asdict(req)))})
            response=transport.post_source(req,dry=False,timeout=min(30,k.remaining(end)));uid=target._uid(response,key)
            require(op._declared_fields_equal(req.body,response) and target._normalized(response,req.body)==dryruns[key],
                    'created standalone resource differs from exact dry-run')
            created[key]=uid;target._record(fd,{'done':list(key),'uid':uid})
        while True:
            locked._guard(root,lock_fd,expected)
            _,raw=_snapshot(transport,expected,old,cm,planned,created,dryruns,retained,end)
            try:evidence=storage.verify('rollback',original=op._original(expected),**target._broker_raw(raw))
            except q.QuiesceError:
                time.sleep(min(1,k.remaining(end)));continue
            break
        samples=[]
        for n in range(3):
            if n:require(k.remaining(end)>=1.1,'restore observation interval unavailable');time.sleep(1.1)
            samples.append(transport.read_broker(evidence.topology.brokers[0],timeout=min(30,k.remaining(end))))
        observed=watermark.phase(samples,observed_at=datetime.now(timezone.utc),topology='standalone')
        require(observed.watermark==cp.watermark,'restored standalone queue watermark differs from authenticated source')
        _,raw=_snapshot(transport,expected,old,cm,planned,created,dryruns,retained,end)
        require(storage.verify('rollback',original=op._original(expected),**target._broker_raw(raw))==evidence,
                'restored broker or store identity changed during observation')
        require(target._secret_receipt(transport,material,end)==secret_ids,'TLS Secret changed before source acceptance')
        locked._guard(root,lock_fd,expected)
        result={'journal':j.digest(expected.encode()),'checkpoint':cp.digest(),'created':list((list(k),v) for k,v in created.items()),
                'broker':asdict(evidence.topology.brokers[0]),'watermark':asdict(observed.watermark)}
        receipt=j.digest(locked.canonical(result));target._record(fd,{'ready':receipt,**result})
        updated=expected.advance('rollback_standalone_ready',receipt);j.write_at(root,expected,updated,lock_fd=lock_fd)
        return updated
    finally:os.close(fd)
