"""Explicit locked empty-target revalidation and Auth configuration staging.

No process starts, no profile marker is written and no provider is contacted.
The existing readiness journal is immutable; the prior target receipt and
intent must authenticate against it. A separate durable staging intent
prevents an ambiguous PATCH from being resent.
"""
from __future__ import annotations

import base64
import copy
from dataclasses import asdict,fields
from datetime import datetime,timezone
import os
from pathlib import Path
import time

from scripts.vps import (
    cnpg_active_profile as active,cnpg_activation_entry as entry,
    cnpg_nats_stage_render as render,cnpg_operational_profile as cnpg,
    nats_cutover_journal as j,nats_cutover_locked_source as locked,
    nats_cutover_locked_target as target,nats_cutover_operations as op,
    nats_cutover_storage as storage,nats_cutover_target_ready as ready,
    nats_quiesce as q,nats_quiesce_k3s as k,
)

INTENT=j.AUTH_INTENT_NAME
AUTH=('Deployment','auth',q.NAMESPACE)
AUTH_PATH='/apis/apps/v1/namespaces/vault-chat/deployments/auth'
MAX_INTENT_BYTES=128*1024


def require(ok,msg):
    if not ok:raise q.QuiesceError(msg,code='invalid_auth_stage_action')


def _receipt(raw):
    require(type(raw) is dict and set(raw)=={f.name for f in fields(ready.TargetReadyReceipt)},
            'invalid durable ready receipt schema')
    converted=dict(raw)
    for name in ('brokers','services'):
        require(type(raw[name]) is list and all(type(x) is list for x in raw[name]),'invalid ready receipt identities')
        converted[name]=tuple(tuple(x) for x in raw[name])
    require(type(raw['round_digests']) is list and all(type(x) is list and all(type(y) is list for y in x)
            for x in raw['round_digests']),'invalid ready receipt rounds')
    converted['round_digests']=tuple(tuple(tuple(y) for y in x) for x in raw['round_digests'])
    return ready.TargetReadyReceipt(**converted)


def _planned(reviewed):
    cmap=render.cm_key(reviewed,r'nats-ha-config-[a-z0-9]{10}')
    keys=render.ADD|{cmap,render.NATS}
    result={key:op.Request('POST',op._HA_CREATE_PATHS[key[0]],reviewed[key])
            for key in sorted(keys,key=lambda x:(op._HA_CREATE_ORDER.index(x[0]),x[1]))}
    require(len(result)==10 and render.digest([x.body for x in result.values()])==render.TARGET_BROKER_SHA256,
            'exact target request digest changed')
    return result


def _target_intent(root,journal,planned):
    # All lines were canonicalized and fsynced by the locked target executor.
    # Refuse partial writes, unknown records or altered request ordering.
    raw=entry.secure_read(root/j.TARGET_INTENT_NAME,MAX_INTENT_BYTES,private=True)
    require(raw.endswith(b'\n'),'target intent has incomplete final record')
    lines=raw.splitlines();require(len(lines)==24,'target intent is incomplete')
    records=[k.strict_json(line) for line in lines]
    require(all(type(x) is dict and locked.canonical(x)==line for x,line in zip(records,lines)),
            'noncanonical target intent')
    header=records[0];prior=ready._source_checkpoint(journal)
    require(set(header)=={'journal','old_policy_uid','requests','tls_secret_identities'} and
            header['journal']==j.digest(prior.encode()) and
            isinstance(header['old_policy_uid'],str) and j.UID.fullmatch(header['old_policy_uid']) and
            header['requests']==[j.digest(locked.canonical(asdict(x))) for x in planned.values()],
            'target intent does not bind the reviewed plan')
    attempt,done=records[1:3]
    require(set(attempt)=={'attempt','request'} and attempt['attempt']=='remove-old-policy' and
            isinstance(attempt['request'],str) and j.SHA.fullmatch(attempt['request']) and
            done=={'done':'remove-old-policy','uid':header['old_policy_uid']},
            'incomplete old metrics policy transition')
    created={}
    for index,(key,req) in enumerate(planned.items()):
        attempt,done=records[3+2*index:5+2*index]
        require(attempt=={'attempt':list(key),'request':j.digest(locked.canonical(asdict(req)))} and
                set(done)=={'done','uid'} and done['done']==list(key) and
                isinstance(done['uid'],str) and j.UID.fullmatch(done['uid']),
                'incomplete or inconsistent target create receipt')
        created[key]=done['uid']
    require(len(set(created.values()))==10,'duplicate created target identity')
    end=records[-1];require(set(end)=={'ready','receipt'},'target ready receipt missing')
    receipt=_receipt(end['receipt']);ready._binding(journal,receipt,original=True)
    require(end['ready']==receipt.sha256(),'target ready receipt changed')
    tls=header['tls_secret_identities']
    require(type(tls) is list and len(tls)==4 and all(type(row) is list and len(row)==3 for row in tls),
            'target TLS identity receipt missing')
    return j.digest(raw),created,receipt,tuple(tuple(row) for row in tls)


class AuthTransport(target.TargetTransport):
    def secret(self,name,*,timeout):
        if name!='rpc-auth':return super().secret(name,timeout=timeout)
        end=k.deadline(timeout);self._cluster(end)
        return k.strict_json(k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'get','secret','rpc-auth','-o','json'],
                             timeout=k.remaining(end),limit=256*1024))

    def dryrun_declared(self,body,*,timeout):
        # This command can only ever issue a server dry run with a dedicated
        # unused name. No actual create is available through this method.
        obj=copy.deepcopy(body);key=(obj.get('kind'),obj.get('metadata',{}).get('name'),q.NAMESPACE)
        require(key==AUTH or key in render.ADD|{render.NATS} or
                key[0]=='ConfigMap' and key[1].startswith('nats-ha-config-'),
                'unexpected client-stage dry-run resource')
        require(obj['metadata'].get('namespace')==q.NAMESPACE and 'status' not in obj,
                'unexpected dry-run scope')
        name='nats-stage-dry-'+j.digest(locked.canonical(list(key)))[:16]
        obj['metadata']['name']=name
        end=k.deadline(timeout);self._cluster(end)
        result=k.strict_json(k.bounded_output([self.binary,'kubectl','create','--dry-run=server','-f','-','-o','json'],
                             timeout=k.remaining(end),data=locked.canonical(obj)))
        require(result.get('metadata',{}).get('name')==name and result.get('kind')==key[0]
                and op._declared_fields_equal(obj,result),'client-stage server dry-run changed fields')
        return result

    def auth(self,*,timeout):
        end=k.deadline(timeout);self._cluster(end)
        return k.strict_json(k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'get','deployment','auth','-o','json'],
                             timeout=k.remaining(end)))

    def patch_auth(self,request,*,timeout):
        expected=[('test','/metadata/uid'),('test','/metadata/resourceVersion'),
                  ('test','/spec/replicas'),('test','/spec/template/spec/containers/0/name'),
                  ('test','/spec/template/spec/containers/0/env'),('add','/spec/template/spec/containers/0/env/-')]
        require(type(request) is op.Request and request.method=='PATCH' and request.path==AUTH_PATH
                and type(request.body) is list and len(request.body)==6 and
                all(type(obj) is dict and set(obj)=={'op','path','value'} and
                    (obj['op'],obj['path'])==key for obj,key in zip(request.body,expected)),
                'unexpected Auth staging request')
        vals=[x['value'] for x in request.body]
        require(isinstance(vals[0],str) and j.UID.fullmatch(vals[0]) and
                isinstance(vals[1],str) and op.RV.fullmatch(vals[1]) and
                type(vals[2]) is int and vals[2]==0 and vals[3]=='auth' and type(vals[4]) is list and
                vals[5]=={'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'},'unexpected Auth staging values')
        end=k.deadline(timeout);self._cluster(end)
        raw=k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'patch','deployment','auth','--type=json',
                            '--patch-file=/dev/stdin','-o','json'],timeout=k.remaining(end),data=locked.canonical(request.body))
        self._cluster(end);return k.strict_json(raw)


def _auth_secret(transport,material,end):
    obj=transport.secret('rpc-auth',timeout=min(15,k.remaining(end)));meta=obj.get('metadata',{})
    require(obj.get('kind')=='Secret' and obj.get('apiVersion')=='v1' and meta.get('name')=='rpc-auth'
            and meta.get('namespace')==q.NAMESPACE and not meta.get('deletionTimestamp')
            and isinstance(meta.get('uid'),str) and j.UID.fullmatch(meta['uid'])
            and isinstance(meta.get('resourceVersion'),str) and op.RV.fullmatch(meta['resourceVersion'])
            and set(obj.get('data',{}))==set(material)==set(target.KEYS),'Auth RPC Secret differs')
    try:actual={key:base64.b64decode(value,validate=True) for key,value in obj['data'].items()}
    except (ValueError,TypeError):require(False,'Auth RPC Secret encoding invalid')
    require(actual==material,'Auth RPC Secret differs from verified leaf')
    return meta['uid'],meta['resourceVersion']


def _actual(transport,journal,planned,created,dryruns,reviewed,end):
    states,raw=target._inventories(transport,journal,end);target._retained(raw,journal)
    observed=target._objects(raw)
    require(('NetworkPolicy',target.OLD_POLICY,q.NAMESPACE) not in observed,'old metrics policy returned')
    target._target_prefix(observed,planned,created,dryruns)
    labels=[{'app':'nats','broker':'nats-ha','peer':'nats-ha-'+x} for x in 'abc']
    target._policy_guard(observed,reviewed,labels,created=created,old_allowed=False)
    return states,raw,storage.verify('ha',original=op._original(journal),**target._broker_raw(raw))


def _intent_open(root,header):
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fd=os.open(INTENT,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
        try:target._record(fd,header);os.fsync(d);return fd
        except BaseException:os.close(fd);raise
    finally:os.close(d)


def run_auth_stage(*,root:Path,lock_fd:int,expected:j.Journal,
                   profile,data,source,target_render,jobs,timeout:float=300):
    """Explicit fresh empty-target attestation, then one Auth zero-replica CAS."""
    require(isinstance(expected,j.Journal) and expected.phase=='ha_brokers_ready','HA-ready checkpoint required')
    root=Path(root);end=k.deadline(timeout);locked._guard(root,lock_fd,expected)
    require(not os.path.lexists(root/INTENT),'interrupted Auth staging intent requires explicit recovery')
    marker=entry.secure_read(root/'.env.cnpg',active.MAX_MARKER_BYTES,private=True)
    i=expected.identity
    plan=op._reviewed_combined_plan(i,cluster_uid=i.cluster_uid,deployed_commit=i.deployed_commit,
        cnpg_marker_raw=marker,profile=profile,data=data,source=source,target=target_render,jobs=jobs)
    reviewed=render.objects(plan['app']['items']);planned=_planned(reviewed)
    reviewed={**reviewed,**target._base_policies()}
    intent_digest,created,original,secret_ids=_target_intent(root,expected,planned)
    transport=AuthTransport(i.cluster_uid);material=target._tls_material(root)
    auth_material=target._rpc_material(root,'auth')
    require(auth_material['ca.pem']==material['rpc-nats']['ca.pem'],'Auth and NATS RPC CA differ')
    require(target._secret_receipt(transport,material,end)==secret_ids,'HA TLS Secret changed since target creation')
    auth_secret_id=_auth_secret(transport,auth_material,end)
    dryruns={key:target._normalized(transport.dryrun_declared(req.body,timeout=min(30,k.remaining(end))),req.body) for key,req in planned.items()}
    old_auth=copy.deepcopy(render.objects(cnpg.build_operational_plan(profile,data,source,jobs)['app']['items'])[render.AUTH])
    old_auth['spec']['replicas']=0
    dry_spec=transport.dryrun_declared(old_auth,timeout=min(30,k.remaining(end)))['spec']
    # Directly reobserve all brokers under this operation lock. The old
    # ready journal remains unchanged, even if Pod/container IDs restarted.
    states,before,evidence=_actual(transport,expected,planned,created,dryruns,reviewed,end)
    rounds=[]
    for n in range(3):
        if n:
            require(k.remaining(end)>=1.1,'staging revalidation interval unavailable');time.sleep(1.1)
        round_={}
        for br in evidence.topology.brokers:
            round_[br.pod]={endpoint:transport.monitor(br,endpoint,timeout=min(15,k.remaining(end))) for endpoint in ready.ENDPOINTS}
        rounds.append(round_)
    after_states,after,current=_actual(transport,expected,planned,created,dryruns,reviewed,end)
    fresh=ready.verify_target_ready(journal=ready._source_checkpoint(expected),states_before=states,
          states_after=after_states,cluster_uid=i.cluster_uid,deployed_commit=i.deployed_commit,
          cnpg_marker_raw=marker,before=target._broker_raw(before),after=target._broker_raw(after),
          rounds=rounds,observed_at=datetime.now(timezone.utc))
    ready.require_revalidated_staging_receipt(expected,original,fresh,current,datetime.now(timezone.utc))
    observed=transport.auth(timeout=min(15,k.remaining(end)))
    request=op.stage_auth_ha_client_request(journal=expected,states=after_states,cluster_uid=i.cluster_uid,
       deployed_commit=i.deployed_commit,cnpg_marker_raw=marker,profile=profile,data=data,source=source,
       target=target_render,jobs=jobs,observed=observed,source_spec_dryrun=dry_spec,
       target_ready_receipt=original,revalidated_receipt=fresh,observed_at=datetime.now(timezone.utc),
       **target._broker_raw(after))
    wanted=copy.deepcopy(dry_spec)
    wanted['template']['spec']['containers'][0]['env'].append({'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'})
    locked._guard(root,lock_fd,expected)
    require(target._secret_receipt(transport,material,end)==secret_ids and
            _auth_secret(transport,auth_material,end)==auth_secret_id,'TLS Secret changed before Auth staging')
    require(_target_intent(root,expected,planned)[0]==intent_digest,'target intent changed before Auth staging')
    ready.require_revalidated_staging_receipt(expected,original,fresh,current,datetime.now(timezone.utc))
    fd=_intent_open(root,{'journal':j.digest(expected.encode()),'target_intent':intent_digest,
             'original':original.sha256(),'fresh':fresh.sha256(),'revalidation':asdict(fresh),
             'auth_tls_identity':auth_secret_id,'attempt':j.digest(locked.canonical(asdict(request)))})
    try:
        response=transport.patch_auth(request,timeout=min(30,k.remaining(end)))
        require(response.get('metadata',{}).get('uid')==observed['metadata']['uid']
                and response.get('spec')==wanted,'Auth stage response differs from exact zero-replica spec')
        actual=transport.auth(timeout=min(15,k.remaining(end)))
        require(actual.get('metadata',{}).get('uid')==observed['metadata']['uid'] and actual.get('spec')==wanted,
                'Auth UID or staged spec changed')
        final_states,_,final_storage=_actual(transport,expected,planned,created,dryruns,reviewed,end)
        require(final_storage==current,'HA target identity changed during client staging')
        op.require_applications_stopped(expected,final_states)
        locked._guard(root,lock_fd,expected)
        require(target._secret_receipt(transport,material,end)==secret_ids and
                _auth_secret(transport,auth_material,end)==auth_secret_id,'TLS Secret changed after staging')
        evidence={'auth_uid':actual['metadata']['uid'],'auth_spec':j.digest(locked.canonical(wanted)),
             'fresh':fresh.sha256(),'target_intent':intent_digest,'request':j.digest(locked.canonical(asdict(request)))}
        receipt=j.digest(locked.canonical(evidence));target._record(fd,{'done':receipt,**evidence})
        updated=expected.advance('ha_clients_staged',receipt)
        j.write_at(root,expected,updated,lock_fd=lock_fd)
        return updated
    finally:os.close(fd)
