"""Bind the actual NEW recovery stage, replay and application proof.

Only trusted local synthetic coordinators supply independently retained digests.
This evidence is NOT a marker, edge-opening authority, or approval of a real
provider. A separate live guard must still confirm the recovered identity.
"""
from dataclasses import asdict,dataclass
from datetime import datetime
from scripts.vps import (cnpg_nats_post_recovery_replay as typed,cnpg_nats_runtime_identity as identity,
    nats_combined_paired_receipt as paired,nats_cutover_journal as j,
    nats_cutover_provider_intent as canonical,nats_quiesce as q)

REPLAY_KEYS=(paired.REPLAY_KEYS-{'journal_sha256'})|{'stage_sha256','source_runtime_sha256'}
APP_KEYS={'kind','scope','stage_sha256','replay_sha256','cluster_uid','gateway_count','gateway_evidence_sha256',
    'external_accepted_message_sha256','restored_attachment_sha256','new_message_sha256','edge_fenced','activation'}


def require(ok,message):
    if not ok:raise q.QuiesceError(message,code='invalid_post_containment_recovery_pair')


def receipts(*,stage_raw,stage_sha256,record,record_sha256,checkpoint_sha256,receipt_sha256,attempt_sha256,
             replay_raw,replay_sha256,app_raw,app_sha256,external_message_sha256,attachment_sha256):
    stage=typed.verified_stage(raw=stage_raw,expected_sha256=stage_sha256,record=record,record_sha256=record_sha256,
        checkpoint_sha256=checkpoint_sha256,receipt_sha256=receipt_sha256,attempt_sha256=attempt_sha256)
    rv=paired._document(replay_raw,replay_sha256,REPLAY_KEYS);ap=paired._document(app_raw,app_sha256,APP_KEYS)
    require(type(rv['version']) is int and rv['version']==1 and rv['kind']=='post-containment-fresh-replay-evidence' and
        ap['kind']=='post-containment-new-restored-application-proof' and stage.scope==rv['scope']==ap['scope']=='synthetic-fixture' and
        stage.sha256==rv['stage_sha256']==ap['stage_sha256'] and stage.target_uid==rv['cluster_uid']==ap['cluster_uid'] and
        stage.record_sha256==rv['source_runtime_sha256'] and stage.checkpoint_sha256==rv['checkpoint_sha256'] and
        ap['replay_sha256']==replay_sha256 and rv['activation'] is rv['restore_verified'] is ap['activation'] is False and ap['edge_fenced'] is True,
        'receipt scope, source or restored target differs')
    require(all(type(rv[name]) is int and rv[name]==count for name,count in {'old_provider_calls':0,'new_provider_calls':1,'new_mark_count':1,'old_ack':1,'new_ack':1}.items()) and
        rv['old_mark_unchanged'] is rv['provider_http_200'] is True and rv['device_delivery'] is False and
        all(identity.matches(j.SHA,rv[name]) for name in ('baseline_sha256','replayed_sha256','positive_sha256','internal_apps_sha256','old_puback','new_puback')) and
        rv['old_puback']!=rv['new_puback'] and identity.matches(j.UID,rv['recipient_uid']), 'new restored replay incomplete')
    require(type(ap['gateway_count']) is int and ap['gateway_count']==dict(stage.replicas)['gateway']>=2 and
        identity.matches(j.SHA,ap['gateway_evidence_sha256']) and identity.matches(j.SHA,external_message_sha256) and
        identity.matches(j.SHA,attachment_sha256) and ap['external_accepted_message_sha256']==external_message_sha256 and
        ap['restored_attachment_sha256']==attachment_sha256 and identity.matches(j.SHA,ap['new_message_sha256']) and
        ap['new_message_sha256']!=external_message_sha256,'every Gateway proof and exact accepted data hashes required')
    return stage,rv,ap


def live_apps(stage,states,rv):
    require(type(stage) is typed.Stage and type(states) in (tuple,list) and len(states)==len(j.DEPLOYMENTS),
        'exact fresh runtime app inventory required')
    actual={x.name:x for x in states if type(x) is q.DeploymentState}
    require(set(actual)==set(j.DEPLOYMENTS),'unexpected app inventory')
    ids=set()
    for name,count in stage.replicas:
        state=actual[name];require(state.namespace==q.NAMESPACE and type(state.replicas) is int and state.replicas==count and
            len(state.pods)==count and state.ready is True,'restored application no longer exactly ready')
        group=[state.uid,*[x.uid for x in state.pods]]
        require(all(identity.matches(j.UID,x) for x in group) and len(set(group))==len(group) and not ids&set(group),
            'restored application UID collision');ids.update(group)
    apps=tuple(sorted(states,key=lambda x:x.name))
    require(rv['internal_apps_sha256']==j.digest(canonical._canonical([asdict(x) for x in apps if x.name!='gateway'])),
        'internal app identities changed since independently authenticated replay')
    return apps


@dataclass(frozen=True)
class LiveGatewayRead:
    pod_uid:str
    observed_at:datetime
    ready_http:int
    external_accepted_message_sha256:str
    restored_attachment_sha256:str
    restored_new_message_sha256:str


def verify_gateway_reads(stage,apps,ap,observations,*,now):
    gateway=next(x for x in apps if x.name=='gateway')
    require(type(observations) is tuple and len(observations)==gateway.replicas==dict(stage.replicas)['gateway'] and
        all(type(x) is LiveGatewayRead for x in observations) and {x.pod_uid for x in observations}=={p.uid for p in gateway.pods},
        'every exact currently ready Gateway requires an independent TLS data read')
    for value in observations:
        q._require_fresh(value.observed_at,now,'new restored Gateway data read',code='invalid_post_containment_recovery_pair')
        require(type(value.ready_http) is int and value.ready_http==200 and
            (value.external_accepted_message_sha256,value.restored_attachment_sha256,value.restored_new_message_sha256)==
            (ap['external_accepted_message_sha256'],ap['restored_attachment_sha256'],ap['new_message_sha256']),
            'live Gateway read does not prove accepted and restored data')
    return j.digest(canonical._canonical([asdict(x) for x in sorted(observations,key=lambda x:x.pod_uid)]))


def bind_live(*,source_record,storage,states,pending_sha256,edge_fenced,gateway_reads,now,**proof):
    """Produce evidence only after a trusted lock-owning live coordinator observes it."""
    require(edge_fenced is True,'local edge fence required')
    return _bind_live(source_record=source_record,storage=storage,states=states,pending_sha256=pending_sha256,
        edge_fenced=True,gateway_reads=gateway_reads,now=now,**proof)


def _bind_live(*,source_record,storage,states,pending_sha256,edge_fenced,gateway_reads,now,**proof):
    stage,rv,ap=receipts(record=source_record,**proof)
    stage_sha256=proof['stage_sha256'];replay_sha256=proof['replay_sha256'];app_sha256=proof['app_sha256']
    require(identity.matches(j.SHA,pending_sha256) and type(edge_fenced) is bool,'exact pending state and observed edge state required')
    apps=live_apps(stage,states,rv);stores,old=identity._evidence(storage,'fresh-recovery')
    require(old is None and stores==stage.stores,'fresh recovered physical stores changed')
    gateway=next(x for x in apps if x.name=='gateway');live_gateway=verify_gateway_reads(stage,apps,ap,gateway_reads,now=now)
    return canonical._canonical({'version':1,'kind':'post-containment-recovery-paired-read-only' if edge_fenced else 'post-containment-recovery-paired-active-read-only','scope':stage.scope,
        'source_cluster_uid':source_record.cluster_uid,'target_cluster_uid':stage.target_uid,'source_runtime_sha256':stage.record_sha256,
        'checkpoint_sha256':stage.checkpoint_sha256,'stage_sha256':stage_sha256,'replay_sha256':replay_sha256,'app_sha256':app_sha256,
        'pending_sha256':pending_sha256,'active_stores':[asdict(x) for x in stores],
        'live_apps_sha256':j.digest(canonical._canonical([asdict(x) for x in apps])),
        'ready_gateway_uids':sorted(x.uid for x in gateway.pods),'previous_gateway_evidence_sha256':ap['gateway_evidence_sha256'],'live_gateway_evidence_sha256':live_gateway,
        'edge_fenced':edge_fenced,'activation':False,'restore_verified':False})
