"""Pure parsing of the durable internal resume intent, without ingress or IO.

A receipt authenticates the exact root-private record chain when supplied by
an authenticated reader. It is not a provider health observation or authority
to open ingress. A fresh live workload and provider observation is mandatory.
"""
from __future__ import annotations

from dataclasses import dataclass
from scripts.vps import nats_cutover_journal as j,nats_cutover_locked_source as locked,nats_cutover_locked_auth as auth,nats_cutover_target_ready as ready,nats_cutover_resume_plan as plan,nats_cutover_operations as op,nats_quiesce as q,nats_quiesce_k3s as k

MAX_BYTES=128*1024


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_internal_receipt')


def _sha(x):return isinstance(x,str) and j.SHA.fullmatch(x) is not None

def _uid(x):return isinstance(x,str) and j.UID.fullmatch(x) is not None


def _pods(raw,count,original):
    require(type(raw) is list and len(raw)==count,'wrong internal Pod receipt count')
    require(all(type(row) is dict and set(row)=={'name','uid'} and isinstance(row['name'],str) and
                j.VOLUME.fullmatch(row['name']) and _uid(row['uid']) for row in raw),'invalid internal Pod identity')
    items=tuple((row['name'],row['uid']) for row in raw)
    require(len({x[0] for x in items})==len({x[1] for x in items})==count and
            not ({x[1] for x in items}&{x[1] for x in original.pods}),'old or duplicate application Pod receipt')
    return items


@dataclass(frozen=True)
class InternalReceipt:
    sha256:str
    intent_sha256:str
    checkpoint_sha256:str
    provider_identity:tuple[str,str,str]
    states:tuple


def parse(raw:bytes,*,journal:j.Journal,checkpoint_sha256:str,target_intent_sha256:str,auth_intent_sha256:str,original_ready:ready.TargetReadyReceipt):
    require(type(raw) is bytes and 0<len(raw)<=MAX_BYTES and raw.endswith(b'\n'),'bounded complete internal resume intent required')
    require(isinstance(journal,j.Journal) and journal.phase=='ha_clients_staged' and all(_sha(x) for x in (checkpoint_sha256,target_intent_sha256,auth_intent_sha256)), 'exact staged journal and checkpoint required')
    lines=raw.splitlines();require(len(lines)==10,'internal resume intent incomplete');records=[k.strict_json(x) for x in lines]
    require(all(type(x) is dict and locked.canonical(x)==line for x,line in zip(records,lines)),'noncanonical internal intent')
    header=records[0];require(set(header)=={'journal','checkpoint','target_intent','auth_intent','fresh_empty','rpc','provider','order'} and
        header['journal']==j.digest(journal.encode()) and header['checkpoint']==checkpoint_sha256 and dict(journal.evidence).get('applications_quiesced')==checkpoint_sha256 and
        header['target_intent']==target_intent_sha256 and header['auth_intent']==auth_intent_sha256 and header['order']==list(plan.ORDER),'internal intent header differs from trusted chain')
    previous=j.Journal(journal.identity,'ha_brokers_ready',journal.sequence-1,journal.evidence[:-1]);fresh=auth._receipt(header['fresh_empty']);ready._binding(previous,original_ready,original=True);ready._binding(previous,fresh,original=False)
    def persistent(receipt):return tuple(sorted((row[0],row[2],row[3],*row[7:]) for row in receipt.brokers))
    from datetime import datetime
    require(fresh.services==original_ready.services and persistent(fresh)==persistent(original_ready) and datetime.fromisoformat(fresh.observed_at)>datetime.fromisoformat(original_ready.observed_at),'fresh HA receipt changed durable identity or observation order')
    rpc=header['rpc'];provider=header['provider']
    require(type(rpc) is list and len(rpc)==4 and all(type(x) is list and len(x)==3 and _uid(x[1]) and isinstance(x[2],str) and op.RV.fullmatch(x[2]) for x in rpc) and
            [x[0] for x in rpc]==['rpc-auth','rpc-chat','rpc-calls','rpc-media'] and len({x[1] for x in rpc})==4,'invalid internal RPC identities')
    require(type(provider) is list and len(provider)==3 and _uid(provider[0]) and isinstance(provider[1],str) and op.RV.fullmatch(provider[1]) and _sha(provider[2]),'invalid private provider identity')
    originals={x.name:x for x in journal.identity.deployments};done_pods={}
    for i,name in enumerate(plan.ORDER):
        attempt,done=records[1+2*i:3+2*i];old=originals[name]
        require(set(attempt)=={'attempt','request'} and attempt['attempt']==name and _sha(attempt['request']) and
                set(done)=={'done','uid','pods'} and done['done']==name and done['uid']==old.uid,'incomplete ordered internal mutation receipt')
        done_pods[name]=_pods(done['pods'],old.replicas,old)
    final=records[-1];require(set(final)=={'internal_ready','journal','checkpoint','resumed','gateway_zero','states','provider_verified'} and
        final['journal']==header['journal'] and final['checkpoint']==checkpoint_sha256 and final['resumed']==list(plan.ORDER) and
        final['gateway_zero'] is True and final['provider_verified'] is False,'internal receipt cannot claim provider or ingress')
    payload={key:value for key,value in final.items() if key!='internal_ready'};require(final['internal_ready']==j.digest(locked.canonical(payload)),'internal receipt digest differs')
    require(type(final['states']) is list and len(final['states'])==len(originals),'incomplete final app receipt');seen=set();pods_seen=set();states=[]
    for state in final['states']:
        require(type(state) is dict and set(state)=={'namespace','name','uid','replicas','pods','ready'} and state['name'] in originals and state['name'] not in seen,'invalid final app identity')
        name=state['name'];seen.add(name);old=originals[name];count=0 if name=='gateway' else old.replicas
        require(state['namespace']==q.NAMESPACE and state['uid']==old.uid and type(state['replicas']) is int and state['replicas']==count and (count==0 or state['ready'] is True),'final internal app not in exact ready state')
        pods=_pods(state['pods'],count,old);require(not pods_seen.intersection(x[1] for x in pods),'duplicate final Pod UID');pods_seen.update(x[1] for x in pods)
        # Earlier mutation records are evidence of an observed successful
        # transition, not a guarantee that no application restarted later.
        # The final identities are the fresh reference for provider checking.
        states.append(q.DeploymentState(q.NAMESPACE,name,old.uid,count,tuple(q.PodIdentity(*x) for x in pods),state['ready']))
    return InternalReceipt(final['internal_ready'],j.digest(raw),checkpoint_sha256,tuple(provider),tuple(states))
