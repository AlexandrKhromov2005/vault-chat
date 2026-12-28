"""Read-only post-containment verification for the accepted fresh HA runtime.

This never replays a start/stop CAS or rolls data back. It proves that the
exact reviewed edge is still at zero after a possible client write. It does
not yet attest an independent external TLS probe, quiesce applications,
create a backup, grant restore authorization or activate the profile.
"""
import copy,json
from pathlib import Path
from scripts.vps import (
    cnpg_activation_entry as entry,cnpg_nats_fresh_edge as edge,
    cnpg_nats_fresh_edge_start as start,cnpg_nats_combined_runtime as runtime,
    cnpg_nats_runtime_identity as identity,nats_cutover_journal as j,
    nats_cutover_gateway_transport as transport,nats_cutover_operations as op,
)


def _document(raw,digest,keys,kind,scope):
    edge.require(type(raw) is bytes and identity.matches(j.SHA,digest) and j.digest(raw)==digest,
                 'independently retained containment digest differs')
    try:
        value=json.loads(raw,object_pairs_hook=identity._pairs)
        edge.require(type(value) is dict and set(value)==keys and edge.private._canonical(value)==raw and
                     type(value['version']) is int and value['version']==1 and value['kind']==kind and
                     value['scope']==scope and value['activation'] is False,'noncanonical containment record')
        return value
    except (ValueError,TypeError,KeyError,UnicodeDecodeError) as exc:
        raise edge.q.QuiesceError('invalid containment record',code='invalid_combined_fresh_edge') from exc


def _requests(doc,names,expected,replicas):
    edge.require(type(doc['requests']) is list and len(doc['requests'])==2,'exact two edge CAS requests required')
    result={}
    for value,name in zip(doc['requests'],names,strict=True):
        try:
            request=op.Request(**value);uid=request.body[0]['value'];spec=request.body[2]['value']
            transport._shape(request,'/apis/apps/v1/namespaces/'+edge.EDGE+'/deployments/'+name,uid,spec,replicas)
            edge.require(uid==expected[name] and type(spec.get('replicas')) is int and spec['replicas']==1-replicas,
                         'edge CAS must match exact retained UID and origin replica count')
            result[name]=copy.deepcopy(spec)
        except (ValueError,TypeError,KeyError,IndexError) as exc:
            raise edge.q.QuiesceError('invalid post-containment edge request',code='invalid_combined_fresh_edge') from exc
    return result


def bind(*,record,edge_render,edge_sha256,stage_raw,stage_sha256,start_raw,start_sha256,
         stop_raw,stop_sha256,expected_ids,scope):
    """Strictly bind the three durable records before any live observation."""
    edge.require(type(record) is identity.RuntimeIdentity and scope==record.scope=='synthetic-fixture' and
                 record.origin=='fresh-recovery','only explicitly isolated fresh-recovery scope implemented')
    zero=edge.reviewed_zero(edge_render,edge_sha256)
    edge.require(type(expected_ids) is dict and set(expected_ids)=={x['metadata']['name'] for x in zero} and
                 len(set(expected_ids.values()))==4 and all(identity.matches(j.UID,x) for x in expected_ids.values()),
                 'independently retained exact four edge resource identities required')
    stage_doc=_document(stage_raw,stage_sha256,{'version','kind','scope','cluster_uid','plan_sha256','intent_sha256',
        'edge_sha256','zero_sha256','services_sha256','activation'},'combined-fresh-edge-stage',scope)
    start_doc=_document(start_raw,start_sha256,{'version','kind','scope','stage_sha256','probe_sha256','requests','activation'},
        'combined-fresh-edge-start-attempt',scope)
    stop_doc=_document(stop_raw,stop_sha256,{'version','kind','scope','stage_sha256','start_sha256','requests','activation','data_rollback'},
        'combined-fresh-edge-stop-attempt',scope)
    edge.require(stage_doc['cluster_uid']==record.cluster_uid and stage_doc['edge_sha256']==edge_sha256 and
        stage_doc['zero_sha256']==j.digest(edge.private._canonical(zero)) and
        all(identity.matches(j.SHA,stage_doc[k]) for k in ('plan_sha256','intent_sha256','services_sha256')) and
        identity.matches(j.SHA,start_doc['probe_sha256']) and start_doc['stage_sha256']==stop_doc['stage_sha256']==stage_sha256 and
        stop_doc['start_sha256']==start_sha256 and stop_doc['data_rollback'] is False and
        len({stage_sha256,start_sha256,stop_sha256})==3,'containment operation chain differs')
    before=_requests(start_doc,('coturn','haproxy'),expected_ids,1)
    stopped=_requests(stop_doc,('haproxy','coturn'),expected_ids,0)
    for name in before:
        value=copy.deepcopy(before[name]);value['replicas']=1
        edge.require(value==stopped[name],'stop CAS did not fence the same started edge spec')
    return zero,before,stage_doc['services_sha256']


def verify(*,cluster,record,journal,marker_raw,source,ha,paired_raw,paired_sha256,
           edge_render,edge_sha256,stage_sha256,start_sha256,stop_sha256,expected_ids,scope):
    """Check retained records and live exact zero edge twice, no mutation."""
    root=Path(cluster.ROOT);entry.require_lock(root)
    names=(edge.INTENT,j.COMBINED_EDGE_START_ATTEMPT_NAME,j.COMBINED_EDGE_STOP_ATTEMPT_NAME)
    def read():return tuple(edge.private._read(root,n) for n in names)
    raw=read();zero,expected,service_sha=bind(record=record,edge_render=edge_render,edge_sha256=edge_sha256,
        stage_raw=raw[0],stage_sha256=stage_sha256,start_raw=raw[1],start_sha256=start_sha256,
        stop_raw=raw[2],stop_sha256=stop_sha256,expected_ids=expected_ids,scope=scope)
    def observe():
        live=start._observe(cluster=cluster,zero=zero,expected_ids=expected_ids,service_sha=service_sha)
        edge.require(all(live[name][2]==spec for name,spec in expected.items()),'stopped edge differs from original reviewed spec')
        return live
    before=observe();verified=runtime.verify_paired_runtime(root=root,record=record,journal=journal,
        marker_raw=marker_raw,source=source,ha=ha,kubectl=cluster.kubectl,scope=scope,
        paired_raw=paired_raw,paired_sha256=paired_sha256)
    edge.require(verified['scope']==scope and verified['activation'] is False and
        verified['identity_sha256']==j.digest(record.encode()) and before==observe() and read()==raw,
        'runtime, durable chain or fence changed during containment observation')
    entry.require_lock(root)
    return {'status':'post-containment-local-read-only-guard','scope':scope,'runtime_identity_sha256':j.digest(record.encode()),
        'stage_sha256':stage_sha256,'start_sha256':start_sha256,'stop_sha256':stop_sha256,
        'activation':False,'data_rollback':False,'external_fence_verified':False,'backup_verified':False}
