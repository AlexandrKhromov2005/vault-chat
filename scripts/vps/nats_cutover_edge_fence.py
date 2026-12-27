"""Pure plans and receipts for fencing the real VPS HTTPS edge.

VPS uses a headless Gateway Service and a hostNetwork HAProxy listener;
its base demo NodePort is not the production ingress. The coordinator must
read all Services, exact Deployment/Pod inventory, host listener state and
an independent outside TLS probe under the operation lock. These helpers
never perform network/cluster IO or assert that an operator guess is evidence.
"""
from dataclasses import dataclass
from datetime import datetime
import copy

from scripts.vps import (nats_cutover_journal as j, nats_cutover_locked_source as locked,
                         nats_cutover_operations as op, nats_quiesce as q)

EDGE='vault-chat-edge'
PATH='/apis/apps/v1/namespaces/'+EDGE+'/deployments/haproxy'


def require(value,message):
    if not value:
        raise q.QuiesceError(message,code='invalid_nats_edge_fence')


def _reference(obj,api,kind,namespace,name):
    require(type(obj) is dict and obj.get('apiVersion')==api and obj.get('kind')==kind,
            'unexpected edge resource type')
    meta=obj.get('metadata')
    require(type(meta) is dict and meta.get('namespace')==namespace and meta.get('name')==name and
            meta.get('deletionTimestamp') is None and isinstance(meta.get('uid'),str) and
            j.UID.fullmatch(meta['uid']) and isinstance(meta.get('resourceVersion'),str) and
            op.RV.fullmatch(meta['resourceVersion']), 'invalid edge resource identity')
    return meta['uid'],meta['resourceVersion']


def _items(document,kinds):
    require(type(document) is dict and document.get('apiVersion')=='v1' and
            document.get('kind') in kinds and type(document.get('items')) is list and
            len(document['items'])<=4096,'bounded complete live resource list required')
    meta=document.get('metadata',{})
    require(type(meta) is dict and not meta.get('continue') and not meta.get('remainingItemCount'),
            'partial edge inventory is not evidence')
    return document['items']


def service_digest(services):
    """Reject any alternate public Service and require the live VPS Gateway."""
    rows=[];names=set();uids=set();gateway=False
    for obj in _items(services,('List','ServiceList')):
        require(type(obj) is dict and type(obj.get('metadata')) is dict,'invalid Service object')
        meta=obj['metadata'];ns,name=meta.get('namespace'),meta.get('name')
        require(isinstance(ns,str) and j.VOLUME.fullmatch(ns) and isinstance(name,str) and
                j.VOLUME.fullmatch(name) and (ns,name) not in names,'duplicate Service identity')
        uid,_=_reference(obj,'v1','Service',ns,name)
        require(uid not in uids,'duplicate Service UID');names.add((ns,name));uids.add(uid)
        spec=obj.get('spec');require(type(spec) is dict and spec.get('type')=='ClusterIP' and
                not spec.get('externalIPs') and not spec.get('externalName') and
                not spec.get('loadBalancerIP') and type(spec.get('ports')) is list and
                all(type(p) is dict and 'nodePort' not in p for p in spec['ports']),
                'alternate external Service or unexpected service type')
        if (ns,name)==(q.NAMESPACE,'gateway'):
            require(spec.get('clusterIP')=='None' and spec.get('selector')=={'app':'gateway'} and
                    len(spec['ports'])==1 and spec['ports'][0].get('port')==8080 and
                    spec['ports'][0].get('targetPort')==8080 and spec['ports'][0].get('protocol')=='TCP',
                    'not the expected headless VPS Gateway Service')
            gateway=True
        rows.append((ns,name,uid,spec))
    require(gateway,'headless Gateway Service missing')
    return j.digest(locked.canonical(sorted(rows,key=lambda x:x[:2])))


@dataclass(frozen=True)
class EdgeIdentity:
    journal_sha256:str
    uid:str
    spec:dict
    services_sha256:str


def prepare(*,journal,reviewed,defaulted,observed,services):
    """Capture exact baseline and plan one compare-and-swap to zero."""
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged',
            'not an appropriate staged NATS phase')
    uid,rv=_reference(observed,'apps/v1','Deployment',EDGE,'haproxy')
    require(type(reviewed) is dict and reviewed.get('apiVersion')=='apps/v1' and
            reviewed.get('kind')=='Deployment' and reviewed.get('metadata',{}).get('name')=='haproxy' and
            reviewed['metadata'].get('namespace')==EDGE and type(reviewed.get('spec')) is dict and
            type(defaulted) is dict and op._declared_fields_equal(reviewed['spec'],defaulted) and
            observed.get('spec')==defaulted and type(defaulted.get('replicas')) is int and
            defaulted['replicas']==1,'edge is not the exact reviewed defaulted one-replica workload')
    template=defaulted.get('template',{});pod=template.get('spec',{});containers=pod.get('containers',[])
    require(defaulted.get('selector')=={'matchLabels':{'app':'haproxy'}} and
            template.get('metadata',{}).get('labels',{}).get('app')=='haproxy' and
            pod.get('hostNetwork') is True and type(containers) is list and len(containers)==1 and
            containers[0].get('name')=='haproxy' and any(type(p) is dict and p.get('containerPort')==443
            for p in containers[0].get('ports',[])),'unexpected HAProxy ingress configuration')
    identity=EdgeIdentity(j.digest(journal.encode()),uid,copy.deepcopy(defaulted),service_digest(services))
    request=op.Request('PATCH',PATH,[{'op':'test','path':'/metadata/uid','value':uid},
        {'op':'test','path':'/metadata/resourceVersion','value':rv},
        {'op':'test','path':'/spec','value':copy.deepcopy(defaulted)},
        {'op':'replace','path':'/spec/replicas','value':0}])
    return identity,request


@dataclass(frozen=True)
class FenceReceipt:
    identity_sha256:str
    observed_at:datetime
    scope:str
    edge_uid:str
    edge_rv:str
    services_sha256:str
    probe_id:str


def verify(*,identity,journal,observed,services,pods,host_listener_output,
           outside_tls_reachable,probe_id,scope,observed_at,now):
    """Require stopped exact edge, fresh independent list and external probe.

    ``host_listener_output`` must be the successful direct output of
    ``ss -H -ltn 'sport = :443'``; a command failure is not empty output.
    Outside TLS probe must originate outside the host/test guest and have
    a successful baseline on the same endpoint before fencing. Unavailable
    probe (None) is not evidence that the endpoint is unreachable.
    """
    require(type(identity) is EdgeIdentity and type(journal) is j.Journal and
            identity.journal_sha256==j.digest(journal.encode()) and
            scope in ('synthetic-fixture','approved-real-provider') and isinstance(probe_id,str) and j.SHA.fullmatch(probe_id),'edge receipt scope/journal/probe differs')
    q._require_fresh(observed_at,now,'edge fence observation',code='invalid_nats_edge_fence')
    uid,rv=_reference(observed,'apps/v1','Deployment',EDGE,'haproxy')
    stopped=copy.deepcopy(identity.spec);stopped['replicas']=0
    status=observed.get('status');generation=observed['metadata'].get('generation')
    require(uid==identity.uid and observed.get('spec')==stopped and type(status) is dict and
            type(generation) is int and generation>0 and status.get('observedGeneration')==generation and
            all(type(status.get(key,0)) is int and status.get(key,0)==0 for key in
            ('replicas','readyReplicas','availableReplicas','updatedReplicas','terminatingReplicas')),
            'HAProxy not independently observed stopped at exact UID/spec')
    seen_pods=set();seen_uids=set()
    for pod in _items(pods,('List','PodList')):
        require(type(pod) is dict and pod.get('apiVersion')=='v1' and pod.get('kind')=='Pod' and type(pod.get('metadata')) is dict and
                pod['metadata'].get('namespace')==EDGE and type(pod['metadata'].get('labels',{})) is dict,
                'unexpected edge Pod inventory')
        meta=pod['metadata'];name=meta.get('name');pod_uid=meta.get('uid')
        require(isinstance(name,str) and j.VOLUME.fullmatch(name) and isinstance(pod_uid,str) and j.UID.fullmatch(pod_uid) and
                name not in seen_pods and pod_uid not in seen_uids,'duplicate or invalid edge Pod identity')
        seen_pods.add(name);seen_uids.add(pod_uid)
        require(meta.get('labels',{}).get('app')!='haproxy','HAProxy Pod still exists')
    digest=service_digest(services)
    require(digest==identity.services_sha256 and type(host_listener_output) is str and
            not host_listener_output.strip() and outside_tls_reachable is False,
            'alternate Service, host listener or external edge remains reachable')
    return FenceReceipt(identity_digest(identity),observed_at,scope,uid,rv,digest,probe_id)


def identity_digest(identity):
    require(type(identity) is EdgeIdentity,'exact EdgeIdentity required')
    return j.digest(locked.canonical({'journal':identity.journal_sha256,'uid':identity.uid,
                                     'spec':identity.spec,'services':identity.services_sha256}))
