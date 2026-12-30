"""Narrow CAS transport for the staged HTTPS edge and Gateway deployment.

Only an authenticated coordinator holding the existing host lock may call
these methods, after creating the corresponding durable intent and collecting
independent live evidence. Methods do not retry an uncertain patch, reopen
HAProxy, advance the journal, or activate the HA operational profile.
"""
from dataclasses import asdict
from datetime import datetime
import copy
import os
from pathlib import Path

from scripts.vps import (nats_cutover_gateway_plan as gp,nats_cutover_edge_fence as edge,
    nats_cutover_edge_intent as edge_intent,nats_cutover_journal as j,
    nats_cutover_locked_source as locked,nats_cutover_locked_resume as resume,
    nats_cutover_operations as op,nats_cutover_provider_intent as provider,
    nats_quiesce as q,nats_quiesce_k3s as k)


def require(value,message):
    if not value:
        raise q.QuiesceError(message,code='invalid_gateway_transport')


def _shape(request,path,uid,spec,replicas):
    require(type(request) is op.Request and request.method=='PATCH' and request.path==path and
            type(request.body) is list and len(request.body)==4,'unexpected exact CAS scope')
    body=request.body
    require(body[0]=={'op':'test','path':'/metadata/uid','value':uid} and
            type(body[1]) is dict and set(body[1])=={'op','path','value'} and
            body[1]['op']=='test' and body[1]['path']=='/metadata/resourceVersion' and
            isinstance(body[1]['value'],str) and op.RV.fullmatch(body[1]['value']) and
            type(spec) is dict and body[2]=={'op':'test','path':'/spec','value':spec} and
            type(replicas) is int and body[3]=={'op':'replace','path':'/spec/replicas','value':replicas},
            'CAS fields, original UID, full spec or replica count differ')


def _attempt(root,marker,intent_digest,request):
    require(not os.path.lexists(root/marker),'patch attempt already exists; reconcile without retry')
    raw=provider._canonical({'version':1,'intent':intent_digest,'request':asdict(request)})
    provider._write(root,marker,raw)
    require(provider._read(root,marker)==raw,'persisted patch attempt differs')


class GatewayTransport(resume.ResumeTransport):
    def _json(self,args,end,data=None):
        self._cluster(end)
        result=k.strict_json(k.bounded_output([self.binary,'kubectl',*args],
                        timeout=k.remaining(end),data=data))
        self._cluster(end)
        return result

    def dryrun_edge(self,reviewed,*,timeout):
        require(type(reviewed) is dict and reviewed.get('apiVersion')=='apps/v1' and
                reviewed.get('kind')=='Deployment' and reviewed.get('metadata',{}).get('name')=='haproxy' and
                reviewed['metadata'].get('namespace')==edge.EDGE and 'status' not in reviewed,
                'unexpected HAProxy reviewed scope')
        ref=copy.deepcopy(reviewed);ref['metadata']['name']='nats-edge-dry-run-haproxy'
        end=k.deadline(timeout);result=self._json(['create','--dry-run=server','-f','-','-o','json'],end,locked.canonical(ref))
        require(result.get('metadata',{}).get('name')==ref['metadata']['name'] and
                op._declared_fields_equal(ref,result),'edge dry-run altered declared fields')
        return result['spec']

    def edge_observation(self,*,timeout):
        end=k.deadline(timeout)
        deployment=self._json(['-n',edge.EDGE,'get','deployment','haproxy','-o','json'],end)
        services=self._json(['get','services','-A','-o','json'],end)
        pods=self._json(['-n',edge.EDGE,'get','pods','-o','json'],end)
        listeners=k.bounded_output(['ss','-H','-ltn','sport = :443'],timeout=k.remaining(end))
        self._cluster(end)
        if isinstance(listeners,bytes):listeners=listeners.decode('utf-8','strict')
        return deployment,services,pods,listeners

    def _apply(self,request,namespace,name,end):
        return self._json(['-n',namespace,'patch','deployment',name,'--type=json',
                           '--patch-file=/dev/stdin','-o','json'],end,locked.canonical(request.body))

    def fence_edge(self,*,root,lock_fd,journal,identity,scope,probe_id,request,timeout):
        root=Path(root);locked._guard(root,lock_fd,journal)
        digest=edge_intent.require_bound(root,identity=identity,journal=journal,scope=scope,probe_id=probe_id)
        persisted=k.strict_json(provider._read(root,j.EDGE_FENCE_INTENT_NAME))
        require(persisted['request']==asdict(request),'edge request differs from durable intent')
        q._require_fresh(datetime.fromisoformat(persisted['inventory_at']),provider._now(),'edge CAS inventory',code='invalid_gateway_transport')
        _shape(request,edge.PATH,identity.uid,identity.spec,0)
        locked._guard(root,lock_fd,journal)
        _attempt(root,j.EDGE_APPLY_ATTEMPT_NAME,digest,request)
        result=self._apply(request,edge.EDGE,'haproxy',k.deadline(timeout))
        stopped=copy.deepcopy(identity.spec);stopped['replicas']=0
        require(result.get('metadata',{}).get('uid')==identity.uid and result.get('spec')==stopped,
                'edge patch response differs from exact requested result')
        return result

    def resume_gateway(self,*,root,lock_fd,journal,receipt,intent_sha256,request,
                       edge_identity,edge_observed,edge_services,edge_pods,host_listener_output,
                       outside_tls_reachable,probe_id,edge_observed_at,scope,timeout):
        root=Path(root);provider._guard(root,lock_fd,journal,receipt)
        require(isinstance(intent_sha256,str) and j.SHA.fullmatch(intent_sha256),'exact Gateway intent digest required')
        raw=provider._read(root,j.GATEWAY_INTENT_NAME);obj=k.strict_json(raw)
        require(j.digest(raw)==intent_sha256 and type(obj) is dict and provider._canonical(obj)==raw and
                obj['journal']==j.digest(journal.encode()) and obj['internal']==receipt.sha256 and
                obj['provider_intent']==j.digest(provider._read(root,j.PROVIDER_INTENT_NAME)) and
                obj['provider_proof']==j.digest(provider._read(root,j.PROVIDER_PROOF_NAME)) and
                obj['request']==asdict(request),'Gateway request differs from durable intent')
        now=provider._now()
        q._require_fresh(datetime.fromisoformat(obj['created_at']),now,'Gateway intent',code='invalid_gateway_transport')
        q._require_fresh(datetime.fromisoformat(obj['accepted_at']),now,'provider acceptance at CAS',code='invalid_gateway_transport')
        edge_digest=edge_intent.require_bound(root,identity=edge_identity,journal=journal,scope=scope,probe_id=probe_id)
        fresh=edge.verify(identity=edge_identity,journal=journal,observed=edge_observed,services=edge_services,
            pods=edge_pods,host_listener_output=host_listener_output,outside_tls_reachable=outside_tls_reachable,
            probe_id=probe_id,scope=scope,observed_at=edge_observed_at,now=provider._now())
        prior=obj['fence'];current=k.strict_json(provider._canonical(asdict(fresh)))
        require(obj['edge_intent']==edge_digest and obj['edge_attempt']==edge_intent.require_attempt(root,intent_digest=edge_digest) and all(prior[key]==current[key] for key in current if key!='observed_at'),
                'edge identities or probe scope changed since Gateway intent')
        identity=next(x for x in journal.identity.deployments if x.name=='gateway')
        require(len(request.body)==4 and type(request.body[2]) is dict,'missing Gateway exact spec')
        spec=request.body[2].get('value');require(type(spec) is dict and spec.get('replicas')==0,'Gateway not fenced')
        _shape(request,gp.plan.PATH+'gateway',identity.uid,spec,identity.replicas)
        provider._guard(root,lock_fd,journal,receipt)
        _attempt(root,j.GATEWAY_APPLY_ATTEMPT_NAME,intent_sha256,request)
        result=self._apply(request,q.NAMESPACE,'gateway',k.deadline(timeout))
        wanted=copy.deepcopy(spec);wanted['replicas']=identity.replicas
        require(result.get('metadata',{}).get('uid')==identity.uid and result.get('spec')==wanted,
                'Gateway patch response differs from reviewed spec')
        return result
