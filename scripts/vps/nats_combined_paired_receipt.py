"""Bind independently retained stage, replay and application evidence.

This produces a paired *candidate* receipt for the later locked runtime
coordinator. A raw digest is not a trusted observation: the expected stage
and replay digests must have been retained independently by that coordinator.
Only explicit trusted fresh TLS application observations may complete this
component. It never writes active markers or opens the edge.
"""
from dataclasses import dataclass,asdict
from datetime import datetime
import json
from scripts.vps import (nats_cutover_journal as j, nats_cutover_provider_intent as canonical,
    cnpg_nats_runtime_identity as identity, cnpg_nats_combined_runtime as runtime,
    nats_quiesce as q)


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_combined_paired_receipt')


def _document(raw,expected,keys):
    require(type(raw) is bytes and 0<len(raw)<=canonical.MAX_BYTES and identity.matches(j.SHA,expected) and
            j.digest(raw)==expected,'component receipt digest differs from trusted digest')
    try:
        obj=json.loads(raw,object_pairs_hook=identity._pairs)
        require(type(obj) is dict and set(obj)==keys and canonical._canonical(obj)==raw,
                'component receipt is not exact canonical schema')
        return obj
    except (ValueError,TypeError,KeyError,UnicodeDecodeError) as exc:
        raise q.QuiesceError('invalid component receipt',code='invalid_combined_paired_receipt') from exc


STAGE_KEYS={'version','kind','scope','backup_id','journal_sha256','checkpoint_sha256','base_manifest_sha256','source_cluster_uid','source_commit','target_cluster_uid','restored_domains','media_objects','media_hashes_sha256','active_stores','applications_zero','edge_fenced','activation','restore_verified'}
REPLAY_KEYS={'version','kind','scope','journal_sha256','checkpoint_sha256','cluster_uid','recipient_uid','baseline_sha256','replayed_sha256','positive_sha256','internal_apps_sha256','old_puback','new_puback','old_provider_calls','new_provider_calls','old_mark_unchanged','new_mark_count','old_ack','new_ack','provider_http_200','device_delivery','activation','restore_verified'}


@dataclass(frozen=True)
class GatewayRead:
    pod_uid:str
    observed_at:datetime
    ready_http:int
    restored_message_sha256:str
    restored_attachment_sha256:str
    new_message_sha256:str


def bind(*,journal,scope,target_uid,checkpoint_sha256,stage_raw,stage_sha256,replay_raw,replay_sha256,
         storage,states,gateway_reads,expected_message_sha256,expected_attachment_sha256,new_message_sha256,
         observed_at,now,edge_fenced):
    """Final pure verification; caller owns exact runtime observations and lock."""
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and scope in identity.SCOPES and
            identity.matches(j.UID,target_uid) and target_uid!=journal.identity.cluster_uid and
            identity.matches(j.SHA,checkpoint_sha256) and edge_fenced is True,'distinct fenced recovery runtime required')
    stage=_document(stage_raw,stage_sha256,STAGE_KEYS);rv=_document(replay_raw,replay_sha256,REPLAY_KEYS)
    for value,kind in ((stage,'fresh-recovery-stage-evidence'),(rv,'fresh-recovery-replay-evidence')):
        require(type(value['version']) is int and value['version']==1 and value['kind']==kind and value['scope']==scope and
                value['journal_sha256']==j.digest(journal.encode()) and value['checkpoint_sha256']==checkpoint_sha256 and
                value['activation'] is False and value['restore_verified'] is False,'component scope, journal or checkpoint differs')
    require(stage['source_cluster_uid']==journal.identity.cluster_uid and stage['source_commit']==journal.identity.deployed_commit and
            stage['target_cluster_uid']==rv['cluster_uid']==target_uid and stage['applications_zero'] is True and stage['edge_fenced'] is True,
            'stage/replay belongs to another cluster or revision')
    require(type(stage['restored_domains']) is dict and set(stage['restored_domains'])=={'auth','chat','media','calls'} and
            all(type(x) is dict and set(x)=={'fingerprint','sequence','members'} and type(x['members']) is int and x['members']==3 and
                all(identity.matches(j.SHA,x[v]) for v in ('fingerprint','sequence')) for x in stage['restored_domains'].values()) and
            type(stage['media_objects']) is int and stage['media_objects']>=0 and identity.matches(j.SHA,stage['media_hashes_sha256']),
            'stage data fingerprints incomplete')
    require(all(type(rv[name]) is int and rv[name]==count for name,count in {'old_provider_calls':0,'new_provider_calls':1,'new_mark_count':1,'old_ack':1,'new_ack':1}.items()) and
            rv['old_mark_unchanged'] is True and rv['provider_http_200'] is True and rv['device_delivery'] is False and
            all(identity.matches(j.SHA,rv[name]) for name in ('baseline_sha256','replayed_sha256','positive_sha256','internal_apps_sha256','old_puback','new_puback')) and
            rv['old_puback']!=rv['new_puback'] and identity.matches(j.UID,rv['recipient_uid']), 'replay acceptance is incomplete')
    stores,old=identity._evidence(storage,'fresh-recovery')
    require(old is None and type(stage['active_stores']) is list and tuple(identity._decode_store(x) for x in stage['active_stores'])==stores,
            'durable broker stores changed after stage')
    apps=runtime.require_recovered_apps_ready(journal,states);gateway=next(x for x in apps if x.name=='gateway')
    require(rv['internal_apps_sha256']==j.digest(canonical._canonical([asdict(x) for x in apps if x.name!='gateway'])),
            'internal app identities changed after replay acceptance')
    require(type(gateway_reads) is tuple and len(gateway_reads)==gateway.replicas and len(gateway_reads)>=2 and
            all(type(x) is GatewayRead for x in gateway_reads) and {x.pod_uid for x in gateway_reads}=={x.uid for x in gateway.pods},
            'every exact ready Gateway must pass separate TLS application checks')
    require(all(identity.matches(j.SHA,h) for h in (expected_message_sha256,expected_attachment_sha256,new_message_sha256)) and expected_message_sha256!=new_message_sha256,
            'exact distinct application challenge hashes required')
    q._require_fresh(observed_at,now,'paired recovery final observation',code='invalid_combined_paired_receipt')
    for result in gateway_reads:
        q._require_fresh(result.observed_at,observed_at,'Gateway TLS application check',code='invalid_combined_paired_receipt')
        require(type(result.ready_http) is int and result.ready_http==200 and
                (result.restored_message_sha256,result.restored_attachment_sha256,result.new_message_sha256)==
                (expected_message_sha256,expected_attachment_sha256,new_message_sha256),'Gateway TLS application result differs')
    return canonical._canonical({'version':1,'kind':'paired-recovery-candidate','scope':scope,'journal_sha256':j.digest(journal.encode()),
        'checkpoint_sha256':checkpoint_sha256,'stage_sha256':stage_sha256,'replay_sha256':replay_sha256,
        'source_cluster_uid':journal.identity.cluster_uid,'target_cluster_uid':target_uid,'source_commit':journal.identity.deployed_commit,
        'active_stores':[asdict(x) for x in stores],'gateway_evidence_sha256':j.digest(canonical._canonical([asdict(x) for x in gateway_reads])),
        'observed_at':observed_at,'edge_fenced':True,'activation':False,'restore_verified':False})


PAIRED_KEYS={'version','kind','scope','journal_sha256','checkpoint_sha256','stage_sha256','replay_sha256','source_cluster_uid','target_cluster_uid','source_commit','active_stores','gateway_evidence_sha256','observed_at','edge_fenced','activation','restore_verified'}


def verify_runtime_pair(*,raw,expected_sha256,record,journal,scope):
    """Verify a separately authenticated paired candidate against runtime intent.

    Migration and fresh recovery bind different physical stores. A fresh
    candidate proves restoration into exactly the recovered cluster, whereas
    a later migration candidate must retain the original store and belong to
    the source cluster, with independently verified migration observations.
    No caller may treat the candidate as activation permission by itself.
    """
    require(type(record) is identity.RuntimeIdentity and type(journal) is j.Journal and
            scope in identity.SCOPES and record.scope==scope and record.recovery_receipt_sha256==expected_sha256,
            'runtime identity not bound to independently retained paired candidate')
    obj=_document(raw,expected_sha256,PAIRED_KEYS);i=journal.identity
    require(type(obj['version']) is int and obj['version']==1 and obj['kind']=='paired-recovery-candidate' and
            obj['scope']==scope and obj['journal_sha256']==j.digest(journal.encode()) and
            obj['checkpoint_sha256']==record.checkpoint_sha256 and obj['source_commit']==record.deployed_commit==i.deployed_commit and
            obj['source_cluster_uid']==i.cluster_uid and identity.matches(j.UID,obj['target_cluster_uid']) and
            obj['target_cluster_uid']!=i.cluster_uid and obj['edge_fenced'] is True and obj['activation'] is False and
            obj['restore_verified'] is False and all(identity.matches(j.SHA,obj[x]) for x in ('stage_sha256','replay_sha256','gateway_evidence_sha256')),
            'paired candidate identity or scope differs')
    try:observed=datetime.fromisoformat(obj['observed_at'])
    except (ValueError,TypeError) as exc:raise q.QuiesceError('invalid paired timestamp',code='invalid_combined_paired_receipt') from exc
    require(observed.tzinfo is not None and type(obj['active_stores']) is list,'paired observation time or stores invalid')
    recovered=tuple(identity._decode_store(x) for x in obj['active_stores']);identity._stores(recovered,None,'fresh-recovery')
    if record.origin=='fresh-recovery':
        require(record.cluster_uid==obj['target_cluster_uid'] and recovered==record.active_stores and record.retained_original is None,
                'recovered physical stores differ from paired candidate')
    else:
        require(record.origin=='migration' and record.cluster_uid==i.cluster_uid and record.retained_original is not None and
                not ({x.uid for x in recovered}&{x.uid for x in record.active_stores}) and
                not ({x.volume_uid for x in recovered}&{x.volume_uid for x in record.active_stores}),
                'migration and independent fresh recovery must not reuse physical stores')
    return {'status':'paired-runtime-identity-verified','scope':scope,'paired_sha256':expected_sha256,
            'activation':False,'restore_verified':False}
