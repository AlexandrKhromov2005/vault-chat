"""One-shot durable edge fence before the isolated provider challenge.

No network/cluster mutation. The trusted locked executor must obtain all
live resource observations and the independent external TLS positive control
from the same reviewed endpoint before applying the returned CAS.
"""
from dataclasses import asdict
from datetime import datetime
import os
from pathlib import Path

from scripts.vps import (nats_cutover_edge_fence as edge,nats_cutover_journal as j,
    nats_cutover_locked_source as locked,nats_cutover_provider_intent as provider,
    nats_quiesce as q,nats_quiesce_k3s as k)


def require(value,message):
    if not value:
        raise q.QuiesceError(message,code='invalid_nats_edge_intent')


def begin(*,root,lock_fd,journal,reviewed,defaulted,observed,services,scope,
          outside_tls_reachable,baseline_at,probe_id,observed_at):
    root=Path(root);locked._guard(root,lock_fd,journal)
    require(scope in ('synthetic-fixture','approved-real-provider') and outside_tls_reachable is True and isinstance(probe_id,str) and j.SHA.fullmatch(probe_id),
            'independent same-endpoint TLS positive control required')
    now=provider._now()
    q._require_fresh(observed_at,now,'edge inventory',code='invalid_nats_edge_intent')
    # The positive control is collected before the source Gateway is stopped;
    # it is bound to the same independent probe and bounded maintenance window.
    require(isinstance(baseline_at,datetime) and baseline_at.tzinfo is not None and
            isinstance(observed_at,datetime) and 0<=(observed_at-baseline_at).total_seconds()<=1200,
            'positive TLS control outside bounded maintenance window')
    require(not any(os.path.lexists(root/name) for name in (j.EDGE_FENCE_INTENT_NAME,j.EDGE_APPLY_ATTEMPT_NAME,j.GATEWAY_APPLY_ATTEMPT_NAME,
        j.PROVIDER_INTENT_NAME,j.PROVIDER_PROOF_NAME,j.GATEWAY_INTENT_NAME,
        j.ROLLBACK_INTENT_NAME,j.SOURCE_RESTORE_INTENT_NAME,'.env.nats_ha')),
        'existing edge/provider/rollback intent requires reconciliation')
    identity,request=edge.prepare(journal=journal,reviewed=reviewed,defaulted=defaulted,
                                  observed=observed,services=services)
    raw=provider._canonical({'version':1,'journal':j.digest(journal.encode()),
        'identity':edge.identity_digest(identity),'scope':scope,'baseline_at':baseline_at,'inventory_at':observed_at,'probe_id':probe_id,
        'request':asdict(request)})
    provider._write(root,j.EDGE_FENCE_INTENT_NAME,raw)
    require(provider._read(root,j.EDGE_FENCE_INTENT_NAME)==raw,'persisted edge intent differs')
    return identity,request


def require_bound(root,*,identity,journal,scope,probe_id):
    raw=provider._read(Path(root),j.EDGE_FENCE_INTENT_NAME)
    obj=k.strict_json(raw)
    require(type(obj) is dict and provider._canonical(obj)==raw and
            set(obj)=={'version','journal','identity','scope','baseline_at','inventory_at','probe_id','request'} and
            obj['version']==1 and obj['journal']==j.digest(journal.encode()) and
            obj['identity']==edge.identity_digest(identity) and obj['scope']==scope and
            obj['probe_id']==probe_id and isinstance(probe_id,str) and j.SHA.fullmatch(probe_id),
            'edge baseline intent differs from authenticated fence')
    req=obj['request'];body=req.get('body') if type(req) is dict else None
    require(type(req) is dict and set(req)=={'method','path','body'} and req['method']=='PATCH' and
            req['path']==edge.PATH and type(body) is list and len(body)==4 and
            body[0]=={'op':'test','path':'/metadata/uid','value':identity.uid} and
            type(body[1]) is dict and set(body[1])=={'op','path','value'} and
            body[1]['op']=='test' and body[1]['path']=='/metadata/resourceVersion' and
            isinstance(body[1]['value'],str) and edge.op.RV.fullmatch(body[1]['value']) and
            body[2]=={'op':'test','path':'/spec','value':identity.spec} and
            body[3]=={'op':'replace','path':'/spec/replicas','value':0},'invalid persisted edge CAS')
    return j.digest(raw)


def require_attempt(root, *, intent_digest):
    """The edge CAS attempt must have been durably recorded before fence proof."""
    root=Path(root);raw=provider._read(root,j.EDGE_APPLY_ATTEMPT_NAME)
    expected=k.strict_json(provider._read(root,j.EDGE_FENCE_INTENT_NAME))
    record=provider._canonical({'version':1,'intent':intent_digest,'request':expected['request']})
    require(raw==record,'edge CAS attempt does not bind exact durable intent')
    return j.digest(raw)
