"""Locked internal resume of staged HA; never starts Gateway or commits HA.

The caller authenticates the real backup and provider authorization before
promoting the original source checkpoint or invoking this component. The
private provider SHA pins already-reviewed credentials, not authorization.
The synthetic fixture exercises a private local provider; production must
not be activated without separate provider and application acceptance.
"""
from __future__ import annotations

import base64,copy,os,time
from dataclasses import asdict
from datetime import datetime,timezone
from pathlib import Path
from scripts.vps import (
    cnpg_active_profile as active,cnpg_activation_entry as entry,
    cnpg_nats_stage_render as render,nats_cutover_checkpoint as checkpoint,
    nats_cutover_journal as j,nats_cutover_locked_auth as auth,
    nats_cutover_locked_rollback as reverse,nats_cutover_locked_source as locked,
    nats_cutover_locked_target as target,nats_cutover_operations as op,
    nats_cutover_resume_plan as plan,nats_cutover_storage as storage,
    nats_cutover_target_ready as ready,nats_quiesce as q,
    nats_quiesce_broker as broker,nats_quiesce_k3s as k,nats_quiesce_read as read,
)

INTENT=j.CLIENT_RESUME_INTENT_NAME
MAX_PROVIDER_BYTES=128*1024


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_locked_resume')


class ResumeTransport(auth.AuthTransport):
    def dryrun_app(self,obj,*,timeout):
        require(type(obj) is dict and obj.get('apiVersion')=='apps/v1' and obj.get('kind')=='Deployment' and
                obj.get('metadata',{}).get('name') in j.DEPLOYMENTS and obj['metadata'].get('namespace')==q.NAMESPACE and
                type(obj.get('spec')) is dict and obj['spec'].get('replicas')==0 and 'status' not in obj,
                'unexpected stopped application dry-run scope')
        ref=copy.deepcopy(obj);name='nats-resume-dry-'+obj['metadata']['name'];ref['metadata']['name']=name
        end=k.deadline(timeout);self._cluster(end)
        result=k.strict_json(k.bounded_output([self.binary,'kubectl','create','--dry-run=server','-f','-','-o','json'],
              timeout=k.remaining(end),data=locked.canonical(ref)))
        self._cluster(end)
        require(result.get('metadata',{}).get('name')==name and result.get('kind')=='Deployment' and
                op._declared_fields_equal(ref,result),'application dry-run changed declared fields')
        return result['spec']

    def secret(self,name,*,timeout):
        if name not in ('push','rpc-chat','rpc-calls','rpc-media'):return super().secret(name,timeout=timeout)
        end=k.deadline(timeout);self._cluster(end)
        result=k.strict_json(k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'get','secret',name,'-o','json'],
               timeout=k.remaining(end),limit=256*1024))
        self._cluster(end);return result

    def resume_internal(self,req,identity,*,timeout):
        require(type(req) is op.Request and type(identity) is j.DeploymentIdentity and identity.name in plan.ORDER and
                req.method=='PATCH' and req.path==plan.PATH+identity.name and type(req.body) is list and len(req.body)==4,
                'internal resume request outside reviewed scope')
        body=req.body;keys=[('test','/metadata/uid'),('test','/metadata/resourceVersion'),('test','/spec'),('replace','/spec/replicas')]
        require(all(type(row) is dict and set(row)=={'op','path','value'} and (row['op'],row['path'])==key
                    for row,key in zip(body,keys)), 'unexpected internal resume patch shape')
        uid,rv,spec,count=(row['value'] for row in body)
        require(uid==identity.uid and isinstance(rv,str) and op.RV.fullmatch(rv) and type(spec) is dict and
                type(spec.get('replicas')) is int and spec['replicas']==0 and type(count) is int and count==identity.replicas,
                'internal resume patch changed original identity or replica count')
        end=k.deadline(timeout);self._cluster(end)
        result=k.strict_json(k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'patch','deployment',identity.name,
                    '--type=json','--patch-file=/dev/stdin','-o','json'],timeout=k.remaining(end),data=locked.canonical(body)))
        self._cluster(end);return result


def _provider_receipt(root,transport,digest,end):
    require(isinstance(digest,str) and j.SHA.fullmatch(digest),'exact reviewed provider material digest required')
    location=root/'secrets'/'push'
    for path in (root/'secrets',location):
        st=path.lstat();require(path.is_dir() and not path.is_symlink() and st.st_uid==0 and not st.st_mode&0o022,
                                'unsafe private provider material parent')
    raw=entry.secure_read(location/'fcm.json',MAX_PROVIDER_BYTES,private=True)
    require(j.digest(raw)==digest,'private provider material digest differs from approved scope')
    doc=k.strict_json(raw)
    require(type(doc) is dict and doc.get('type')=='service_account' and all(isinstance(doc.get(n),str) and doc[n]
            for n in ('project_id','private_key','client_email','token_uri')),'invalid provider credential shape')
    obj=transport.secret('push',timeout=min(15,k.remaining(end)));meta=obj.get('metadata',{})
    require(obj.get('kind')=='Secret' and obj.get('apiVersion')=='v1' and meta.get('name')=='push' and
            meta.get('namespace')==q.NAMESPACE and not meta.get('deletionTimestamp') and
            isinstance(meta.get('uid'),str) and j.UID.fullmatch(meta['uid']) and
            isinstance(meta.get('resourceVersion'),str) and op.RV.fullmatch(meta['resourceVersion']) and
            obj.get('type')=='Opaque' and set(obj.get('data',{}))=={'fcm.json'},'provider Secret identity differs')
    try:content=base64.b64decode(obj['data']['fcm.json'],validate=True)
    except (ValueError,TypeError):require(False,'invalid provider Secret encoding')
    require(content==raw,'provider Secret differs from exact reviewed private material')
    return (meta['uid'],meta['resourceVersion'],digest)


def _rpc_receipts(root,transport,nats_ca,end):
    result=[]
    for service in ('auth','chat','calls','media'):
        name='rpc-'+service;material=target._rpc_material(root,service)
        require(material['ca.pem']==nats_ca,'internal RPC CA differs from NATS CA')
        obj=transport.secret(name,timeout=min(15,k.remaining(end)));meta=obj.get('metadata',{})
        require(obj.get('kind')=='Secret' and obj.get('apiVersion')=='v1' and meta.get('name')==name and
                meta.get('namespace')==q.NAMESPACE and not meta.get('deletionTimestamp') and
                isinstance(meta.get('uid'),str) and j.UID.fullmatch(meta['uid']) and
                isinstance(meta.get('resourceVersion'),str) and op.RV.fullmatch(meta['resourceVersion']) and
                set(obj.get('data',{}))==set(material)==set(target.KEYS),'internal application RPC Secret differs')
        try:exact={key:base64.b64decode(value,validate=True) for key,value in obj['data'].items()}
        except (ValueError,TypeError):require(False,'invalid internal RPC Secret encoding')
        require(exact==material,'internal application RPC Secret differs from verified leaf')
        result.append((name,meta['uid'],meta['resourceVersion']))
    require(len({x[1] for x in result})==4,'internal RPC Secret identities overlap');return tuple(result)

def _live(transport,end):
    # Start with a strict converged inventory. Reconcile full specs with the
    # same resourceVersions; never use partially observed scale status.
    snap=read.collect_inventory(transport,timeout=min(30,k.remaining(end)))
    raw=transport.read_list('deployments',q.NAMESPACE,timeout=min(30,k.remaining(end)))
    _,versions=read._deployment_projection(raw)
    require(tuple(versions[n] for n in sorted(versions))==snap.versions,'deployment versions drifted after inventory')
    observed={name:obj for name,(obj,_,_) in broker._objects(raw,'apps/v1','Deployment').items() if name in j.DEPLOYMENTS}
    return snap.snapshot.states,observed


def _broker_raw(transport,end):
    raw={name:transport.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(end))) for name,kind in locked.KINDS.items()}
    raw['pvs']=transport.volumes(timeout=min(30,k.remaining(end)))
    raw['configmaps']=transport.read_list('configmaps',q.NAMESPACE,timeout=min(30,k.remaining(end)))
    raw['networkpolicies']=transport.read_list('networkpolicies',q.NAMESPACE,timeout=min(30,k.remaining(end)))
    for name in raw:storage._list_document(raw[name],name)
    return raw


def _ha_snapshot(transport,expected,planned,created,dryruns,reviewed,end):
    raw=_broker_raw(transport,end);target._retained(raw,expected);observed=target._objects(raw)
    require(('NetworkPolicy',target.OLD_POLICY,q.NAMESPACE) not in observed,'old metrics policy returned')
    target._target_prefix(observed,planned,created,dryruns)
    labels=[{'app':'nats','broker':'nats-ha','peer':'nats-ha-'+x} for x in 'abc']
    target._policy_guard(observed,reviewed,labels,created=created,old_allowed=False)
    return storage.verify('ha',original=op._original(expected),**target._broker_raw(raw))


def _wait_prefix(transport,expected,reviewed,defaults,resumed,end):
    # K8s status may still converge after a successful CAS. Only reads are
    # retried; a transport failure on the CAS leaves the intent pending.
    while True:
        try:states,observed=_live(transport,end)
        except q.QuiesceError as error:
            if error.code not in ('invalid_inventory','unexpected_replacement') and str(error)!='deployment versions drifted after inventory':raise
            time.sleep(min(.5,k.remaining(end)));continue
        plan.validate_internal_prefix(journal=expected,reviewed=reviewed,defaults=defaults,observed=observed,states=states,resumed=resumed)
        return states,observed


def _intent(root,header):
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fd=os.open(INTENT,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
        try:target._record(fd,header);os.fsync(d);return fd
        except BaseException:os.close(fd);raise
    finally:os.close(d)


def run_internal_resume(*,root:Path,lock_fd:int,expected:j.Journal,profile,data,source,target_render,jobs,
                        provider_sha256:str,timeout:float=300):
    """Resume the four original internal apps after fresh empty HA proof.

    Does not open Gateway, send a test notification, publish a profile or
    advance to ha_verified. The caller must separately authenticate actual
    provider/application acceptance; any partial intent requires recovery.
    """
    require(isinstance(expected,j.Journal) and expected.phase=='ha_clients_staged','HA staged checkpoint required')
    root=Path(root);end=k.deadline(timeout);locked._guard(root,lock_fd,expected)
    require(not any(os.path.lexists(root/name) for name in (INTENT,j.ROLLBACK_INTENT_NAME,j.SOURCE_RESTORE_INTENT_NAME,j.GATEWAY_INTENT_NAME,j.EDGE_FENCE_INTENT_NAME)),
            'interrupted resume or rollback intent requires recovery')
    cp=checkpoint.read(root,lock_fd,expected);marker=entry.secure_read(root/'.env.cnpg',active.MAX_MARKER_BYTES,private=True)
    i=expected.identity;combined=op._reviewed_combined_plan(i,cluster_uid=i.cluster_uid,deployed_commit=i.deployed_commit,
        cnpg_marker_raw=marker,profile=profile,data=data,source=source,target=target_render,jobs=jobs)
    reviewed=render.objects(combined['app']['items']);planned=auth._planned(reviewed);reviewed={**reviewed,**target._base_policies()}
    previous=j.Journal(i,'ha_brokers_ready',expected.sequence-1,expected.evidence[:-1]);target_intent,created,original,secret_ids=auth._target_intent(root,previous,planned)
    auth_intent,auth_evidence=reverse._auth_receipt(root,expected,previous,target_intent,original)
    transport=ResumeTransport(i.cluster_uid);material=target._tls_material(root);auth_material=target._rpc_material(root,'auth')
    require(auth_material['ca.pem']==material['rpc-nats']['ca.pem'],'Auth and NATS CA differs')
    require(target._secret_receipt(transport,material,end)==secret_ids,'HA TLS changed before resume')
    rpc_ids=_rpc_receipts(root,transport,material['rpc-nats']['ca.pem'],end);provider=_provider_receipt(root,transport,provider_sha256,end)
    dryruns={key:target._normalized(transport.dryrun_declared(req.body,timeout=min(30,k.remaining(end))),req.body) for key,req in planned.items()}
    app_review=plan.reviewed_zero_apps(journal=expected,marker=marker,profile=profile,data=data,source=source,target=target_render,jobs=jobs)
    defaults={name:transport.dryrun_app(obj,timeout=min(30,k.remaining(end))) for name,obj in app_review.items()}
    require(j.digest(locked.canonical(defaults['auth']))==auth_evidence['auth_spec'],'staged Auth reviewed spec digest differs')
    states,observed=_wait_prefix(transport,expected,app_review,defaults,(),end)
    _,before,current=auth._actual(transport,expected,planned,created,dryruns,reviewed,end)
    rounds=[]
    for n in range(3):
        if n:require(k.remaining(end)>=1.1,'resume observation interval unavailable');time.sleep(1.1)
        rounds.append({b.pod:{e:transport.monitor(b,e,timeout=min(15,k.remaining(end))) for e in ready.ENDPOINTS} for b in current.topology.brokers})
    states_after,after,after_current=auth._actual(transport,expected,planned,created,dryruns,reviewed,end)
    fresh=ready.verify_target_ready(journal=ready._source_checkpoint(previous),states_before=states,states_after=states_after,
            cluster_uid=i.cluster_uid,deployed_commit=i.deployed_commit,cnpg_marker_raw=marker,before=target._broker_raw(before),
            after=target._broker_raw(after),rounds=rounds,observed_at=datetime.now(timezone.utc))
    ready.require_revalidated_staging_receipt(previous,original,fresh,after_current,datetime.now(timezone.utc))
    locked._guard(root,lock_fd,expected)
    require(checkpoint.read(root,lock_fd,expected)==cp and auth._target_intent(root,previous,planned)[0]==target_intent and
            reverse._auth_receipt(root,expected,previous,target_intent,original)[0]==auth_intent,'durable input receipt changed before resume')
    resumed=();fd=_intent(root,{'journal':j.digest(expected.encode()),'checkpoint':cp.digest(),'target_intent':target_intent,
          'auth_intent':auth_intent,'fresh_empty':asdict(fresh),'rpc':rpc_ids,'provider':provider,'order':list(plan.ORDER)})
    try:
        for name in plan.ORDER:
            locked._guard(root,lock_fd,expected)
            require(_ha_snapshot(transport,expected,planned,created,dryruns,reviewed,end)==after_current,
                    'HA runtime, Service or retained stores changed during internal resume')
            require(target._secret_receipt(transport,material,end)==secret_ids and _rpc_receipts(root,transport,material['rpc-nats']['ca.pem'],end)==rpc_ids and
                    _provider_receipt(root,transport,provider_sha256,end)==provider,'TLS or provider material changed during resume')
            states,observed=_wait_prefix(transport,expected,app_review,defaults,resumed,end)
            req=plan.next_internal_request(journal=expected,reviewed=app_review,defaults=defaults,observed=observed,states=states,resumed=resumed)
            identity=next(d for d in i.deployments if d.name==name)
            target._record(fd,{'attempt':name,'request':j.digest(locked.canonical(asdict(req)))})
            response=transport.resume_internal(req,identity,timeout=min(30,k.remaining(end)))
            want=copy.deepcopy(defaults[name]);want['replicas']=identity.replicas
            require(response.get('metadata',{}).get('uid')==identity.uid and response.get('spec')==want,'internal resume response changed spec')
            resumed+=name,;states,_=_wait_prefix(transport,expected,app_review,defaults,resumed,end)
            state=next(s for s in states if s.name==name)
            target._record(fd,{'done':name,'uid':identity.uid,'pods':[asdict(p) for p in state.pods]})
        locked._guard(root,lock_fd,expected);states,_=_wait_prefix(transport,expected,app_review,defaults,resumed,end)
        require(_ha_snapshot(transport,expected,planned,created,dryruns,reviewed,end)==after_current and
                target._secret_receipt(transport,material,end)==secret_ids and _rpc_receipts(root,transport,material['rpc-nats']['ca.pem'],end)==rpc_ids and
                _provider_receipt(root,transport,provider_sha256,end)==provider,'HA or provider changed before receipt')
        result={'journal':j.digest(expected.encode()),'checkpoint':cp.digest(),'resumed':list(resumed),'gateway_zero':True,
                'states':[asdict(x) for x in states],'provider_verified':False}
        receipt=j.digest(locked.canonical(result));target._record(fd,{'internal_ready':receipt,**result})
        return receipt
    finally:os.close(fd)
