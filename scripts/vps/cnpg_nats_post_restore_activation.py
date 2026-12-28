"""Synthetic-only commit of the independently accepted NEW recovered runtime.

The durable root journal remains until every exact original pending document
has been copied to a private, fsynced archive and all three markers are written.
Any interruption is fail-closed. Ordinary production scope remains unsupported;
this module never applies manifests or changes edge, application or broker data.
"""
from dataclasses import dataclass
from datetime import datetime
import copy,os,socket,subprocess
from pathlib import Path
from scripts.vps import (cnpg_activation as activation,cnpg_activation_entry as entry,cnpg_active_profile as active,
    cnpg_nats_active_profile as profile,cnpg_nats_operational_plan as plan,cnpg_nats_post_restore_edge as edge,
    cnpg_nats_post_restore_guard as guard,cnpg_nats_post_restore_pair as pair,cnpg_nats_runtime_identity as identity,
    cnpg_nats_stage_render as render,nats_combined_fresh_restore as fresh,nats_combined_paired_receipt as paired,
    nats_cutover_edge_fence as fence,nats_cutover_gateway_transport as transport,nats_cutover_operations as op,
    nats_cutover_journal as j,nats_cutover_provider_intent as private,nats_profile,nats_quiesce as q)

require=edge.require
ARCHIVE='.combined-activation-receipts'
PENDING=('.env.cnpg-transition',j.COMBINED_EDGE_START_ATTEMPT_NAME,j.COMBINED_EDGE_STAGE_NAME,j.RECOVERY_INTENT_NAME)
MARKERS=(active.MARKER_NAME,nats_profile.NATS_HA_MARKER_NAME,profile.NAME)
EXTERNAL_KEYS={'version','kind','scope','cluster_uid','stage_sha256','attempt_sha256','app_sha256','attachment_sha256',
    'external_accepted_message_sha256','restored_new_message_sha256','new_external_message_sha256','ready_http','activation'}
ATTEMPT_KEYS={'version','kind','scope','stage_sha256','paired_sha256','negative_sha256','requests','activation'}

@dataclass(frozen=True)
class ExternalRead:
    pod_uid:str
    observed_at:datetime
    message_sha256:str


def _fixture(root,record):
    entry.require_lock(root)
    require(root==Path('/opt/vault-chat') and record.scope=='synthetic-fixture' and os.geteuid()==0 and
        socket.gethostname()=='vault-k3s-restore-test' and Path('/run/vault-siem-disposable').is_file() and
        subprocess.check_output(['systemd-detect-virt'],text=True,timeout=10).strip()=='kvm','isolated synthetic fixture only')
    require(not any(os.path.lexists(root/name) for name in (*MARKERS,ARCHIVE,j.COMBINED_INTENT_NAME,j.COMBINED_EDGE_STOP_ATTEMPT_NAME)),
        'prior activation/containment attempt or active marker requires reconciliation')
    # Reject every other transition, including unknown journal-shaped files.
    candidates={p.name for p in root.iterdir() if p.name.startswith('.env.nats-') or p.name=='.env.cnpg-transition'}
    require(candidates==set(PENDING),'unexpected or missing pending transition evidence')


def _external(raw,sha,*,stage,attempt_sha,edge_stage_sha,ap,app_sha):
    doc=paired._document(raw,sha,EXTERNAL_KEYS)
    require(type(doc['version']) is int and doc['version']==1 and doc['kind']=='new-post-restore-external-acceptance' and
        doc['scope']==stage.scope=='synthetic-fixture' and doc['cluster_uid']==stage.target_uid and
        doc['stage_sha256']==edge_stage_sha and doc['attempt_sha256']==attempt_sha and doc['app_sha256']==app_sha and
        doc['attachment_sha256']==ap['restored_attachment_sha256'] and doc['external_accepted_message_sha256']==ap['external_accepted_message_sha256'] and
        doc['restored_new_message_sha256']==ap['new_message_sha256'] and type(doc['ready_http']) is int and doc['ready_http']==200 and
        doc['activation'] is False and identity.matches(j.SHA,doc['new_external_message_sha256']) and
        doc['new_external_message_sha256'] not in {ap['external_accepted_message_sha256'],ap['new_message_sha256']},
        'external evidence does not bind successful exact restored data and new external send')
    return doc


def _same_active_pair(raw,sha,live):
    previous=paired._document(raw,sha,edge.PAIR_KEYS);current=paired._document(live,j.digest(live),edge.PAIR_KEYS)
    require(previous['kind']=='post-containment-recovery-paired-read-only' and previous['edge_fenced'] is True and
        current['kind']=='post-containment-recovery-paired-active-read-only' and current['edge_fenced'] is False and
        previous['scope']==current['scope']=='synthetic-fixture' and previous['activation'] is current['activation'] is False and
        previous['restore_verified'] is current['restore_verified'] is False and
        all(identity.matches(j.SHA,x['live_gateway_evidence_sha256']) for x in (previous,current)) and
        all(previous[k]==current[k] for k in edge.PAIR_KEYS-{'kind','edge_fenced','live_gateway_evidence_sha256'}),
        'active observed runtime differs from independently fenced paired evidence')
    return current


def _check_reads(reads,paired_doc,external,now):
    require(type(reads) is tuple and len(reads)==len(paired_doc['ready_gateway_uids']) and
        all(type(r) is ExternalRead for r in reads) and {r.pod_uid for r in reads}==set(paired_doc['ready_gateway_uids']),
        'every exact Gateway must read the externally accepted new message')
    for r in reads:
        q._require_fresh(r.observed_at,now,'external accepted message on current Gateway',code='invalid_combined_fresh_edge')
        require(r.message_sha256==external['new_external_message_sha256'],'external accepted message absent from current Gateway')


def _active_edge(cluster,stage,attempt,expected_ids,zero):
    require(fence.service_digest(fresh._get(cluster,'services','-A',namespace=None))==stage['services_sha256'], 'public Service inventory changed')
    require(type(attempt['requests']) is list and len(attempt['requests'])==2, 'exact edge CAS pair required')
    ids={};observed=[]
    for item in zero:
        name=item['metadata']['name'];obj=edge.edge._get(cluster,item['kind'],name)
        if item['kind']=='ConfigMap':
            uid=edge.edge._check(obj,item);require(uid==expected_ids[name],'active edge ConfigMap changed');observed.append((name,uid,obj.get('data')));ids[name]=uid
    for value,name in zip(attempt['requests'],('coturn','haproxy'),strict=True):
        req=op.Request(**value);uid=req.body[0]['value'];old=req.body[2]['value'];transport._shape(req,'/apis/apps/v1/namespaces/'+edge.edge.EDGE+'/deployments/'+name,uid,old,1)
        require(uid==expected_ids[name] and type(old.get('replicas')) is int and old['replicas']==0,'edge start did not originate from exact staged identities')
        spec=copy.deepcopy(old);spec['replicas']=1;obj=edge.edge._get(cluster,'Deployment',name);status=obj['status']
        require(obj['metadata']['uid']==uid and obj['spec']==spec and status.get('observedGeneration')==obj['metadata']['generation'] and
            all(type(status.get(k)) is int and status[k]==1 for k in ('replicas','readyReplicas','availableReplicas','updatedReplicas')) and
            status.get('terminatingReplicas',0)==0,'active edge identity/spec/readiness differs')
        ids[name]=uid;observed.append((name,uid,spec))
    require(ids==expected_ids,'active edge identity incomplete')
    require(not cluster.host_ports_free() and not cluster.private_edge_ports_free(),'expected active edge missing')
    return tuple(observed)


def _archive_commit(root,marker_raw,value,documents,external_raw):
    """Called only after locked exact live verification; don't erase unarchived evidence."""
    entry.require_lock(root);require(value.runtime.scope=='synthetic-fixture' and tuple(documents)==PENDING,'pending evidence order or synthetic scope changed')
    require(not any(os.path.lexists(root/n) for n in (*MARKERS,ARCHIVE,j.COMBINED_INTENT_NAME)),'existing commit requires reconciliation')
    marker_bytes=(marker_raw,nats_profile.NATS_HA_MARKER_CONTENT,value.encode())
    intent=private._canonical({'version':1,'kind':'new-synthetic-combined-activation-intent','scope':value.runtime.scope,
        'runtime_sha256':j.digest(value.runtime.encode()),'documents':{n:j.digest(raw) for n,raw in documents.items()},
        'markers':dict(zip(MARKERS,[j.digest(b) for b in marker_bytes],strict=True)), 'external_sha256':j.digest(external_raw)})
    private._write(root,j.COMBINED_INTENT_NAME,intent)
    archive=root/ARCHIVE;archive.mkdir(mode=0o700);activation._fsync_directory(root)
    for n,raw in (*documents.items(),(j.COMBINED_INTENT_NAME,intent),('external-acceptance.json',external_raw)):
        private._write(archive,n,raw);require(private._read(archive,n)==raw,'archived evidence differs')
    for n,raw in zip(MARKERS,marker_bytes,strict=True):
        private._write(root,n,raw);require(private._read(root,n)==raw,'active marker differs')
    for n,raw in (*documents.items(),(j.COMBINED_INTENT_NAME,intent)):
        entry.require_lock(root);require(private._read(root,n)==raw and private._read(archive,n)==raw and
            all(private._read(root,k)==b for k,b in zip(MARKERS,marker_bytes,strict=True)),'pending or committed evidence changed; stop without automatic retry')
        (root/n).unlink();activation._fsync_directory(root)
    return j.digest(intent)


def commit(*,cluster,paired_raw,paired_sha256,external_raw,external_sha256,edge_stage_sha256,attempt_sha256,
           edge_render,edge_sha256,expected_ids,data,jobs,data_sha256,jobs_sha256,backup_sha256,external_reads,guard_args):
    root=Path(cluster.ROOT);record=guard_args['source_record'];_fixture(root,record)
    proof={k:v for k,v in guard_args.items() if k not in ('directory','source_record','marker_raw','source','ha','gateway_reads')}
    stage,rv,ap=pair.receipts(record=record,**proof)
    external=_external(external_raw,external_sha256,stage=stage,attempt_sha=attempt_sha256,edge_stage_sha=edge_stage_sha256,ap=ap,app_sha=proof['app_sha256'])
    documents={n:private._read(root,n) for n in PENDING}
    st=paired._document(documents[j.COMBINED_EDGE_STAGE_NAME],edge_stage_sha256,edge.STAGE_KEYS)
    attempt=paired._document(documents[j.COMBINED_EDGE_START_ATTEMPT_NAME],attempt_sha256,ATTEMPT_KEYS)
    zero=edge.edge.reviewed_zero(edge_render,edge_sha256)
    require(st['kind']=='new-post-restore-edge-stage' and st['scope']==stage.scope and st['cluster_uid']==stage.target_uid and
        st['paired_sha256']==paired_sha256 and st['edge_sha256']==edge_sha256 and st['zero_sha256']==j.digest(private._canonical(zero)) and st['activation'] is False and
        attempt['kind']=='new-post-restore-edge-start-attempt' and attempt['scope']==stage.scope and attempt['stage_sha256']==edge_stage_sha256 and
        attempt['paired_sha256']==paired_sha256 and attempt['activation'] is False and identity.matches(j.SHA,attempt['negative_sha256']), 'edge stage/start not bound to accepted pair')
    require(type(expected_ids) is dict and set(expected_ids)=={x['metadata']['name'] for x in zero} and len(set(expected_ids.values()))==4 and
        all(identity.matches(j.UID,v) for v in expected_ids.values()), 'independent edge identities required')
    def observe():return _active_edge(cluster,st,attempt,expected_ids,zero)
    live=guard._inspect(cluster=cluster,edge_observer=observe,edge_fenced=False,**guard_args);pd=_same_active_pair(paired_raw,paired_sha256,live)
    _check_reads(external_reads,pd,external,private._now())
    pins={k:proof[k] for k in ('record_sha256','checkpoint_sha256','receipt_sha256','attempt_sha256')}
    h=guard.handoff.verify_prepared(guard_args['directory'],**pins)
    require(h['base_manifest_sha256']==backup_sha256 and render.digest(data)==data_sha256 and render.digest(jobs)==jobs_sha256,'independent backup and rendered data/Jobs pins differ')
    runtime=identity.RuntimeIdentity(1,identity.KIND,stage.scope,'fresh-recovery',stage.target_uid,record.deployed_commit,record.cnpg_marker_sha256,
        record.standalone_render_sha256,record.ha_render_sha256,stage.checkpoint_sha256,paired_sha256,stage.stores,None)
    value=profile.CombinedProfile(runtime,backup_sha256,stage.sha256,external_sha256,stage.replicas,data_sha256,jobs_sha256)
    # Validate the operational rendering before making any marker change.
    candidate=plan.build(value=value,marker_raw=guard_args['marker_raw'],data=data,source=guard_args['source'],ha=guard_args['ha'],jobs=jobs)
    require(candidate['activation_performed'] is False and candidate['scope']==stage.scope,'normal same-revision candidate differs')
    _fixture(root,record);require(all(private._read(root,n)==raw for n,raw in documents.items()),'pending evidence changed before commit')
    _check_reads(external_reads,pd,external,private._now());intent_sha=_archive_commit(root,guard_args['marker_raw'],value,documents,external_raw)
    require(profile.read(root,scope=stage.scope)==value,'committed operational profile not validated')
    checked=plan.preflight_existing(cluster=cluster,data=data,source=guard_args['source'],ha=guard_args['ha'],jobs=jobs,scope=stage.scope)
    require(checked['marker_sha256']==j.digest(value.encode()),'committed operational guard differs')
    return {'status':'synthetic-combined-marker-committed','scope':stage.scope,'intent_sha256':intent_sha,'marker_sha256':j.digest(value.encode()),'ordinary_preflight':checked,'production_activation':False}
