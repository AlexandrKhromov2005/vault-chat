"""Locked creation and pre-client verification of the reviewed HA target.

No production entry point, app resume, marker write, or rollback. The durable
private intent is deliberately retained on failure (including uncertain POST
responses); the executor will not retry a partially attempted target.
"""
from __future__ import annotations

import base64
import copy
from dataclasses import asdict
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

from scripts.vps import (
    cnpg_active_profile as active, cnpg_activation_entry as entry,
    cnpg_nats_stage_render as render, nats_cutover_journal as j,
    nats_cutover_locked_source as locked, nats_cutover_operations as op,
    nats_cutover_storage as storage, nats_cutover_target_ready as ready,
    nats_profile, nats_quiesce as q,
    nats_quiesce_broker as broker, nats_quiesce_k3s as k,
)

INTENT=j.TARGET_INTENT_NAME
OLD_POLICY='nats-metrics'
KEYS=('ca.pem','tls.crt','tls.key')
MAX_CERT_BYTES=1024*1024
SECRET_NAMES=('rpc-nats',*nats_profile.NATS_HA_ROUTE_SECRETS)
ENDPOINTS={'routez':'http://127.0.0.1:8222/routez',
           'varz':'http://127.0.0.1:8222/varz','jsz':broker.HA_JSZ_PATH}
# The reviewed VPS base is installed separately from the app render.
# These are the only base selectors matching an HA broker, pinned to
# deployments/k8s/vps/base/{kustomization,network-policies}.yaml.
BASE_POLICY_SPECS={
    'default-deny':{'podSelector':{},'policyTypes':['Ingress']},
    'default-egress':{'podSelector':{},'policyTypes':['Egress'],'egress':[
        {'to':[{'podSelector':{}}]},
        {'to':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'kube-system'}},
                'podSelector':{'matchLabels':{'k8s-app':'kube-dns'}}}],
         'ports':[{'port':53,'protocol':'UDP'},{'port':53,'protocol':'TCP'}]}]},
    'nats':{'podSelector':{'matchLabels':{'app':'nats'}},'policyTypes':['Ingress'],
            'ingress':[{'from':[{'podSelector':{'matchExpressions':[{'key':'app','operator':'In','values':['auth','chat']}]}}],
                        'ports':[{'port':4222,'protocol':'TCP'}]}]},
}

def _base_policies():
    return {('NetworkPolicy',name,q.NAMESPACE):{'apiVersion':'networking.k8s.io/v1',
        'kind':'NetworkPolicy','metadata':{'name':name,'namespace':q.NAMESPACE},'spec':copy.deepcopy(spec)}
        for name,spec in BASE_POLICY_SPECS.items()}

TYPES={'NetworkPolicy':('networking.k8s.io/v1','networkpolicies'),
       'ConfigMap':('v1','configmaps'),'Service':('v1','services'),
       'StatefulSet':('apps/v1','statefulsets')}


def fail(msg):
    raise q.QuiesceError(msg,code='invalid_ha_target_action')


def require(ok,msg):
    if not ok:fail(msg)


def _key(body):
    return body['kind'],body['metadata']['name'],q.NAMESPACE


def _uid(obj,key):
    kind,name,ns=key
    meta=obj.get('metadata',{})
    require(obj.get('kind')==kind and obj.get('apiVersion')==TYPES[kind][0]
        and meta.get('name')==name and meta.get('namespace')==ns and not meta.get('deletionTimestamp')
        and isinstance(meta.get('uid'),str) and j.UID.fullmatch(meta['uid'])
        and isinstance(meta.get('resourceVersion'),str) and op.RV.fullmatch(meta['resourceVersion']),
        'unexpected API resource identity')
    return meta['uid']


def _normalized(obj, reviewed):
    # API-assigned Service networking fields may vary between dry-run/POST.
    # All declared fields and every other spec field must still match.
    result={name:copy.deepcopy(obj[name]) for name in ('spec','data','binaryData','immutable') if name in obj}
    if obj['kind']=='Service':
        for name in ('clusterIP','clusterIPs','ipFamilies','ipFamilyPolicy','internalTrafficPolicy'):
            if name not in reviewed['spec']:result['spec'].pop(name,None)
    return result


def _policy_spec(spec):
    result=copy.deepcopy(spec)
    result.setdefault('policyTypes',['Ingress']+(['Egress'] if 'egress' in result else []))
    for direction in ('ingress','egress'):
        if direction.capitalize() in result['policyTypes']:result.setdefault(direction,[])
        for rule in result.get(direction,[]):
            for port in rule.get('ports',[]):port.setdefault('protocol','TCP')
    return result


def _policy_applies(spec, labels):
    selector=spec.get('podSelector')
    require(type(selector) is dict and not(set(selector)-{'matchLabels','matchExpressions'}),'malformed policy selector')
    matches=selector.get('matchLabels',{});expr=selector.get('matchExpressions',[])
    require(type(matches) is dict and type(expr) is list,'malformed policy labels')
    for key,value in matches.items():
        if labels.get(key)!=value:return False
    for term in expr:
        require(type(term) is dict and set(term)<={'key','operator','values'},'malformed policy expression')
        key,operator,values=term.get('key'),term.get('operator'),term.get('values',[])
        require(isinstance(key,str) and type(values) is list and operator in ('In','NotIn','Exists','DoesNotExist'),'unknown policy expression')
        if operator=='In' and labels.get(key) not in values:return False
        if operator=='NotIn' and labels.get(key) in values:return False
        if operator=='Exists' and key not in labels:return False
        if operator=='DoesNotExist' and key in labels:return False
    return True


def _openssl(*args):
    try:
        result=subprocess.run(['openssl',*map(str,args)],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
    except (OSError,subprocess.SubprocessError):fail('RPC TLS verification failed')
    require(result.returncode==0 and len(result.stdout)<=MAX_CERT_BYTES,'RPC TLS verification failed')
    return result.stdout


def _rpc_material(root,service="nats"):
    require(service in ("nats","auth","chat","calls","media"),"unexpected RPC certificate identity")
    # RPC leaf directory/files are deployed with UID/GID 65532; the root
    # parent is private. Never collect the internal CA signing key.
    leaf=root/'secrets'/'rpc'/service
    for parent in (root/'secrets',root/'secrets'/'rpc',leaf):
        st=parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0,65532)
                and not st.st_mode&0o022,'unsafe RPC certificate directory')
    result={}
    for name in KEYS:
        fd=os.open(leaf/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            st=os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid in (0,65532) and st.st_nlink==1
                    and not st.st_mode&(0o077 if name=='tls.key' else 0o022)
                    and 0<st.st_size<=MAX_CERT_BYTES,'unsafe RPC NATS certificate entry')
            with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(MAX_CERT_BYTES+1)
            require(0<len(raw)<=MAX_CERT_BYTES,'RPC certificate exceeds bound');result[name]=raw
        finally:os.close(fd)
    # Validate exactly the bytes later compared with the Kubernetes Secret,
    # not a second potentially changed read of service-owned leaf paths.
    with tempfile.TemporaryDirectory(prefix='.nats-tls-check-',dir=root) as tmp:
        tmp=Path(tmp)
        for name,raw in result.items():
            fd=os.open(tmp/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as f:f.write(raw)
        _openssl('verify','-verify_hostname',service+'.vault.internal','-purpose','sslserver' if service=='nats' else 'sslclient',
                       '-CAfile',tmp/'ca.pem',tmp/'tls.crt')
        if service in ('auth','chat','calls','media'):
            _openssl('verify','-verify_hostname',service+'.vault.internal','-purpose','sslserver','-CAfile',tmp/'ca.pem',tmp/'tls.crt')
        san=_openssl('x509','-in',tmp/'tls.crt','-noout','-ext','subjectAltName').decode('ascii','replace')
        require('URI:spiffe://vault-chat/service/'+service in {part.strip() for part in san.replace('\n',',').split(',')},'RPC identity URI differs')
        require(_openssl('pkey','-in',tmp/'tls.key','-pubout')==_openssl('x509','-in',tmp/'tls.crt','-noout','-pubkey'),
                'RPC NATS leaf key mismatch')
    return result


def _tls_material(root):
    return {'rpc-nats':_rpc_material(root),**nats_profile.route_secret_entries(root)}


class TargetTransport(locked.SourceTransport):
    def read_list(self,kind,namespace,*,timeout):
        if kind not in ('configmaps','networkpolicies'):
            return super().read_list(kind,namespace,timeout=timeout)
        require(namespace==q.NAMESPACE,'unexpected target inventory namespace')
        end=k.deadline(timeout);self._cluster(end)
        return k.bounded_output([self.binary,'kubectl','-n',namespace,'get',kind,'-o','json'],timeout=k.remaining(end))

    def secret(self,name,*,timeout):
        require(name in SECRET_NAMES,'unexpected target Secret name')
        end=k.deadline(timeout);self._cluster(end)
        raw=k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'get','secret',name,'-o','json'],
                             timeout=k.remaining(end),limit=256*1024)
        return k.strict_json(raw)

    def post(self,request,*,dry,timeout):
        require(type(request) is op.Request and request.method=='POST' and type(dry) is bool,
                'target create-only request required')
        key=_key(request.body);kind,name,ns=key
        require(request.body.get('apiVersion')==TYPES.get(kind,('', ''))[0] and
                request.body['metadata'].get('namespace')==q.NAMESPACE and
                'status' not in request.body and request.path==op._HA_CREATE_PATHS.get(kind) and
                (key in render.ADD|{render.NATS} or
                 kind=='ConfigMap' and re.fullmatch(r'nats-ha-config-[a-z0-9]{10}',name)),
                'create outside exact target resource scope')
        end=k.deadline(timeout);self._cluster(end)
        path=request.path+('?dryRun=All' if dry else '')
        raw=k.bounded_output([self.binary,'kubectl','create','--raw='+path,'-f','-'],
                             timeout=k.remaining(end),data=locked.canonical(request.body))
        self._cluster(end)
        return k.strict_json(raw)

    def remove_metrics_policy(self,request,*,timeout):
        path='/apis/networking.k8s.io/v1/namespaces/vault-chat/networkpolicies/nats-metrics'
        body=request.body;pre=body.get('preconditions',{}) if type(body) is dict else {}
        require(type(request) is op.Request and request.method=='DELETE' and request.path==path and type(pre) is dict
                and isinstance(pre.get('uid'),str) and j.UID.fullmatch(pre['uid'])
                and isinstance(pre.get('resourceVersion'),str) and op.RV.fullmatch(pre['resourceVersion'])
                and body=={'apiVersion':'v1','kind':'DeleteOptions','preconditions':pre,'propagationPolicy':'Foreground'}
                and set(pre)=={'uid','resourceVersion'},'unexpected old metrics policy request')
        end=k.deadline(timeout);self._cluster(end)
        k.bounded_output([self.binary,'kubectl','delete','--raw='+path,'-f','-'],
                         timeout=k.remaining(end),data=locked.canonical(body))
        self._cluster(end)

    def monitor(self,identity,endpoint,*,timeout):
        require(type(identity) is broker.Broker and identity.pod in ready.PODS and endpoint in ENDPOINTS,
                'unexpected direct HA monitoring target')
        end=k.deadline(timeout)
        self._pod(identity.pod,identity.pod_uid,'nats',identity.container_id,identity.restart_count,end)
        raw=k.bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'exec',identity.pod,'-c','nats',
                            '--','wget','-qO-',ENDPOINTS[endpoint]],timeout=k.remaining(end),
                            limit=broker.m.MAX_MONITORING_BYTES)
        self._pod(identity.pod,identity.pod_uid,'nats',identity.container_id,identity.restart_count,end)
        return raw


def _secret_receipt(transport, material, end):
    require(set(material)==set(SECRET_NAMES),'incomplete target TLS material')
    result=[]
    for name in SECRET_NAMES:
        obj=transport.secret(name,timeout=min(15,k.remaining(end)));meta=obj.get('metadata',{})
        require(obj.get('apiVersion')=='v1' and obj.get('kind')=='Secret'
                and meta.get('namespace')==q.NAMESPACE and meta.get('name')==name
                and isinstance(meta.get('uid'),str) and j.UID.fullmatch(meta['uid'])
                and isinstance(meta.get('resourceVersion'),str) and op.RV.fullmatch(meta['resourceVersion'])
                and not meta.get('deletionTimestamp') and obj.get('type') in ('Opaque','kubernetes.io/tls')
                and set(obj.get('data',{}))==set(material[name])==set(KEYS),
                'target TLS Secret identity or shape changed')
        try:exact={key:base64.b64decode(value,validate=True) for key,value in obj['data'].items()}
        except (TypeError,ValueError):fail('invalid target TLS Secret encoding')
        require(exact==material[name],'target TLS Secret differs from verified private material')
        result.append((name,meta['uid'],meta['resourceVersion']))
    require(len({x[1] for x in result})==len(result),'duplicate TLS Secret UID')
    return tuple(result)


def _inventories(transport,expected,end):
    # Kubernetes controllers may update Deployment resourceVersions while
    # status settles, including unrelated retained cache/Redis Deployments.
    # Retry only a read-only inconsistent snapshot, never the preceding POST
    # or DELETE. Each successful full snapshot still proves original stopped
    # app UIDs/zero pods and the previous target state before another mutation.
    while True:
        try:
            states,raw=locked._inventory(transport,expected,end)
            break
        except q.QuiesceError as error:
            if str(error) not in ('stopped application inventory changed during broker read',
                                  'Deployment changed during inventory collection'):
                raise
            time.sleep(min(.5,k.remaining(end)))
    raw['configmaps']=transport.read_list('configmaps',q.NAMESPACE,timeout=min(30,k.remaining(end)))
    raw['networkpolicies']=transport.read_list('networkpolicies',q.NAMESPACE,timeout=min(30,k.remaining(end)))
    for kind in raw:storage._list_document(raw[kind],kind)
    return states,raw


def _broker_raw(raw):
    return {name:raw[name] for name in ready.INVENTORY_KEYS}


def _objects(raw):
    result={}
    for kind,(api,key) in TYPES.items():
        for name,(obj,_,_) in broker._objects(raw[key],api,kind).items():
            result[(kind,name,q.NAMESPACE)]=obj
    return result


def _policy_guard(observed, expected, target_labels, *, created=(), old_allowed=False):
    policies={key:obj for key,obj in observed.items() if key[0]=='NetworkPolicy'
              and any(_policy_applies(obj['spec'],labels) for labels in target_labels)}
    want={key:obj for key,obj in expected.items() if key[0]=='NetworkPolicy'
          and (key not in render.ADD or key in created)
          and (key[1]!=OLD_POLICY or old_allowed)
          and any(_policy_applies(obj['spec'],labels) for labels in target_labels)}
    require(policies.keys()==want.keys(),'missing or unexpected NetworkPolicy selecting target broker')
    for key,obj in policies.items():
        require(_policy_spec(obj['spec'])==_policy_spec(want[key]['spec']),
                'unexpected NetworkPolicy selecting target broker')


def _target_prefix(observed,planned,created,dryruns):
    require(('StatefulSet','nats',q.NAMESPACE) not in observed and
            ('Service','nats-metrics',q.NAMESPACE) not in observed,'old broker resource returned')
    for key,req in planned.items():
        obj=observed.get(key)
        if key not in created:
            require(obj is None,'unplanned target object already exists')
        else:
            require(obj is not None and _uid(obj,key)==created[key] and
                    _normalized(obj,req.body)==dryruns[key],'created object replaced or changed')
    for key,obj in observed.items():
        if key[0]=='Service' and key not in planned:
            sel=obj['spec'].get('selector')
            if isinstance(sel,dict) and sel:
                require(not any(all(l.get(k)==v for k,v in sel.items()) for l in
                    [{'app':'nats','broker':'nats-ha','peer':'nats-ha-'+x} for x in 'abc']),
                    'unexpected Service selects target broker')


def _retained(raw,expected):
    claims=broker._objects(raw['claims'],'v1','PersistentVolumeClaim')
    require(storage._claim(storage.OLD,claims,storage._volumes(raw['pvs']))==op._original(expected),
            'retained standalone store identity changed')
    pods=broker._objects(raw['pods'],'v1','Pod')
    for pod,_,_ in pods.values():
        require(all(v.get('persistentVolumeClaim',{}).get('claimName')!=storage.OLD
                    for v in pod['spec'].get('volumes',[])),'retained old store mounted after source removal')


def _intent_open(root,expected,requests,policy_uid,secret_ids):
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fd=os.open(INTENT,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
        try:
            _record(fd,{'journal':j.digest(expected.encode()),'old_policy_uid':policy_uid,
                       'requests':[j.digest(locked.canonical(asdict(x))) for x in requests],
                       'tls_secret_identities':secret_ids})
            os.fsync(d);return fd
        except BaseException:os.close(fd);raise
    finally:os.close(d)


def _record(fd,record):
    raw=locked.canonical(record)+b'\n'
    require(len(raw)<=8192,'target intent record too large')
    view=memoryview(raw)
    while view:
        count=os.write(fd,view);require(count>0,'target intent write failed');view=view[count:]
    os.fsync(fd)


def run_target(*,root:Path,lock_fd:int,expected:j.Journal,profile,data,source,target,jobs,
               timeout:float=300):
    """Run only target creation; return exact ready receipt for immediate staging."""
    require(isinstance(expected,j.Journal) and expected.phase=='standalone_resources_removed',
            'removed standalone journal required')
    root=Path(root);end=k.deadline(timeout);locked._guard(root,lock_fd,expected)
    require(not os.path.lexists(root/INTENT),'interrupted target intent requires explicit recovery')
    marker=entry.secure_read(root/'.env.cnpg',active.MAX_MARKER_BYTES,private=True)
    identity=expected.identity;transport=TargetTransport(identity.cluster_uid)
    states,raw=_inventories(transport,expected,end)
    args=dict(journal=expected,states=states,cluster_uid=identity.cluster_uid,
        deployed_commit=identity.deployed_commit,cnpg_marker_raw=marker,profile=profile,
        data=data,source=source,target=target,jobs=jobs,configmaps=raw['configmaps'],
        networkpolicies=raw['networkpolicies'],**_broker_raw(raw))
    requests=op.create_ha_broker_requests(**args)
    require(len(requests)==10 and render.digest([x.body for x in requests])==render.TARGET_BROKER_SHA256,
            'exact reviewed target batch digest changed')
    plan=op._reviewed_combined_plan(identity,cluster_uid=identity.cluster_uid,
        deployed_commit=identity.deployed_commit,cnpg_marker_raw=marker,profile=profile,
        data=data,source=source,target=target,jobs=jobs)
    reviewed=render.objects(plan['app']['items']);old=render.objects(source)
    base=_base_policies()
    require(not (base.keys()&reviewed.keys()),'reviewed base policies unexpectedly in app render')
    reviewed={**reviewed,**base}
    oldkey=('NetworkPolicy',OLD_POLICY,q.NAMESPACE)
    policy_expected={**reviewed,oldkey:old[oldkey]};observed=_objects(raw)
    original_policy=observed.get(oldkey)
    require(original_policy is not None and _policy_spec(original_policy['spec'])==_policy_spec(old[oldkey]['spec']),
            'old metrics policy differs from reviewed source')
    policy_uid=_uid(original_policy,oldkey);labels=[{'app':'nats','broker':'nats-ha','peer':'nats-ha-'+x} for x in 'abc']
    _policy_guard(observed,policy_expected,labels,old_allowed=True)
    material=_tls_material(root);secret_ids=_secret_receipt(transport,material,end)
    planned={_key(x.body):x for x in requests};dryruns={};created={}
    _target_prefix(observed,planned,created,dryruns)
    for key,req in planned.items():
        d=transport.post(req,dry=True,timeout=min(30,k.remaining(end)))
        require(_key(d)==key and op._declared_fields_equal(req.body,d),'target server dry-run changed declared fields')
        dryruns[key]=_normalized(d,req.body)
    locked._guard(root,lock_fd,expected)
    states,raw=_inventories(transport,expected,end);locked._verify_inactive(expected,locked.REMOVED,_broker_raw(raw));observed=_objects(raw)
    require(oldkey in observed and _uid(observed[oldkey],oldkey)==policy_uid and
            _policy_spec(observed[oldkey]['spec'])==_policy_spec(old[oldkey]['spec']),
            'old metrics policy changed after preflight')
    require(_secret_receipt(transport,material,end)==secret_ids,'target TLS Secret changed after preflight')
    _target_prefix(observed,planned,created,dryruns);_policy_guard(observed,policy_expected,labels,old_allowed=True)
    fd=_intent_open(root,expected,requests,policy_uid,secret_ids)
    try:
        request=op.Request('DELETE','/apis/networking.k8s.io/v1/namespaces/vault-chat/networkpolicies/nats-metrics',
              {'apiVersion':'v1','kind':'DeleteOptions','preconditions':{'uid':policy_uid,
               'resourceVersion':observed[oldkey]['metadata']['resourceVersion']},'propagationPolicy':'Foreground'})
        _record(fd,{'attempt':'remove-old-policy','request':j.digest(locked.canonical(asdict(request)))})
        transport.remove_metrics_policy(request,timeout=min(30,k.remaining(end)))
        # Foreground response is not enough; confirm actual absence.
        while True:
            locked._guard(root,lock_fd,expected)
            policies=transport.read_list('networkpolicies',q.NAMESPACE,timeout=min(30,k.remaining(end)))
            storage._list_document(policies,'networkpolicies')
            document=k.strict_json(policies)
            require(type(document) is dict and type(document.get('items')) is list,'invalid policy inventory')
            matches=[p for p in document['items'] if p.get('metadata',{}).get('name')==OLD_POLICY]
            if not matches:break
            require(len(matches)==1 and matches[0]['metadata'].get('uid')==policy_uid and
                    matches[0]['metadata'].get('namespace')==q.NAMESPACE,'old policy replaced during deletion')
            time.sleep(min(.5,k.remaining(end)))
        _record(fd,{'done':'remove-old-policy','uid':policy_uid})
        for key,req in planned.items():
            locked._guard(root,lock_fd,expected)
            states,raw=_inventories(transport,expected,end);_retained(raw,expected);observed=_objects(raw)
            require(oldkey not in observed,'old metrics policy returned')
            _target_prefix(observed,planned,created,dryruns)
            _policy_guard(observed,reviewed,labels,created=created,old_allowed=False)
            require(_secret_receipt(transport,material,end)==secret_ids,'target TLS Secrets changed during create')
            _record(fd,{'attempt':list(key),'request':j.digest(locked.canonical(asdict(req)))})
            response=transport.post(req,dry=False,timeout=min(30,k.remaining(end)))
            uid=_uid(response,key)
            if not (op._declared_fields_equal(req.body,response) and _normalized(response,req.body)==dryruns[key]):
                _record(fd,{'unexpected_created':list(key),'uid':uid})
                fail('created resource differs from exact dry-run')
            created[key]=uid;_record(fd,{'done':list(key),'uid':uid})
        # Bounded readiness polls, no reissue of POSTs.
        while True:
            locked._guard(root,lock_fd,expected)
            states,before=_inventories(transport,expected,end);_retained(before,expected)
            observed=_objects(before);_target_prefix(observed,planned,created,dryruns)
            _policy_guard(observed,reviewed,labels,created=created,old_allowed=False)
            try:evidence=storage.verify('ha',original=op._original(expected),**_broker_raw(before))
            except q.QuiesceError:
                time.sleep(min(1,k.remaining(end)));continue
            rounds=[]
            try:
                for n in range(3):
                    if n:
                        require(k.remaining(end)>=1.1,'target observation interval unavailable')
                        time.sleep(1.1)
                    snapshot={}
                    for item in evidence.topology.brokers:
                        snapshot[item.pod]={endpoint:transport.monitor(item,endpoint,timeout=min(15,k.remaining(end)))
                                           for endpoint in ready.ENDPOINTS}
                        # Any unexpected data is a terminal error, never a
                        # readiness delay that can be waited away.
                        js=ready._parse_endpoint('jsz',snapshot[item.pod]['jsz'])
                        require(all(ready._count(js.get(key),0) for key in ('streams','consumers','messages')),
                                'target JetStream is not empty during direct observation')
                    rounds.append(snapshot)
            except q.QuiesceError as error:
                if error.code!='transport_failed':raise
                time.sleep(min(1,k.remaining(end)));continue
            after_states,after=_inventories(transport,expected,end)
            observed=_objects(after);_target_prefix(observed,planned,created,dryruns)
            _policy_guard(observed,reviewed,labels,created=created,old_allowed=False)
            try:receipt=ready.verify_target_ready(journal=expected,states_before=states,states_after=after_states,
                    cluster_uid=identity.cluster_uid,deployed_commit=identity.deployed_commit,cnpg_marker_raw=marker,
                    before=_broker_raw(before),after=_broker_raw(after),rounds=rounds,observed_at=datetime.now(timezone.utc))
            except q.QuiesceError as error:
                # The cluster may still elect a meta leader or establish
                # peer routes; do not retry an identity/TLS/data mismatch.
                if str(error) not in ('incomplete route mesh','incomplete peer/account route mesh',
                    'missing meta raft topology','unexpected or busy metacluster',
                    'meta leader/follower not current','meta leader or peer identities disagree',
                    'HA route or metacluster identity changed between rounds',
                    'meta peer set incomplete','missing meta peer views','reported meta leader peer ID differs'):
                    raise
                time.sleep(min(1,k.remaining(end)));continue
            break
        locked._guard(root,lock_fd,expected)
        require(_tls_material(root)==material and _secret_receipt(transport,material,end)==secret_ids,
                'target TLS material or Secret changed before ready checkpoint')
        updated=expected.advance('ha_brokers_ready',receipt.sha256())
        _record(fd,{'ready':receipt.sha256(),'receipt':asdict(receipt)})
        j.write_at(root,expected,updated,lock_fd=lock_fd)
        return updated,receipt
    finally:os.close(fd)
