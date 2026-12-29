"""One-shot planned maintenance fence after accepted real source exposure.

This is not failure containment, a backup, or ordinary activation. Subsequent
real HA clean drain/backup/restore must use the newly retained fence proof.
Only the existing HAProxy is changed; never retry the CAS or roll back data.
"""
from dataclasses import asdict
from datetime import datetime
import copy
import os
from pathlib import Path

from scripts.vps import cnpg_nats_real_cutover as c

e,m,j,pair,private,q=c.e,c.m,c.j,c.pair,c.private,c.q
require=m.require
ATTEMPT,PROOF=j.REAL_POST_FENCE_ATTEMPT_NAME,j.REAL_POST_FENCE_PROOF_NAME
CANDIDATE_KEYS={'version','kind','scope','cluster_uid','runtime_identity_sha256','intent_sha256',
                'start_sha256','external_sha256','challenge_sha256','gateway_reads','activation',
                'restore_verified','backup_verified'}
ATTEMPT_KEYS={'version','kind','scope','cluster_uid','candidate_sha256','intent_sha256','start_sha256',
              'external_sha256','challenge_sha256','positive','request','created_at','activation','data_rollback'}
PROOF_KEYS={'version','kind','scope','cluster_uid','candidate_sha256','attempt_sha256','fence',
            'activation','backup_verified','restore_verified','data_rollback'}


def _time(value):
    try: stamp=datetime.fromisoformat(value)
    except (ValueError,TypeError):require(False,'invalid real post-acceptance timestamp')
    require(stamp.tzinfo is not None and stamp<=private._now(),'invalid real post-acceptance timestamp')
    return stamp


def _positive(raw,args,challenge):
    require(type(raw) is dict and set(raw)=={'probe_id','observed_at','tls_validated','ready_http',*asdict(challenge)}
            and raw['probe_id']==args['probe_id'] and raw['tls_validated'] is True and
            type(raw['ready_http']) is int and raw['ready_http']==200 and
            all(raw[k]==v for k,v in asdict(challenge).items()),'positive accepted canary observation differs')
    return _time(raw['observed_at'])


def _bound(*,args,intent_sha256,start_sha256,candidate_sha256,external_raw,external_sha256,challenge):
    root=Path(args['cluster'].ROOT);m.entry.require_lock(root)
    require(args['record'].scope==m.SCOPE and args['record'].origin=='migration' and
            not os.path.lexists(root/e.STOP),'planned fence requires accepted real source, not containment')
    evidence=e._attempt(args,intent_sha256,start_sha256,challenge)
    candidate=private._read(root,c.NAME);doc=pair._document(candidate,candidate_sha256,CANDIDATE_KEYS)
    require(type(doc['version']) is int and doc['version']==1 and doc['kind']=='real-source-cutover-acceptance-candidate'
            and doc['scope']==m.SCOPE and doc['cluster_uid']==args['record'].cluster_uid and
            doc['runtime_identity_sha256']==j.digest(args['record'].encode()) and
            doc['intent_sha256']==intent_sha256 and doc['start_sha256']==start_sha256 and
            doc['external_sha256']==external_sha256 and doc['challenge_sha256']==e._challenge(challenge) and
            doc['activation'] is doc['restore_verified'] is doc['backup_verified'] is False,
            'durable accepted candidate differs from independent pins')
    ext=pair._document(external_raw,external_sha256,c.EXTERNAL_KEYS)
    require(type(ext['version']) is int and ext['version']==1 and ext['kind']=='real-source-edge-external-acceptance'
            and ext['scope']==m.SCOPE and ext['cluster_uid']==doc['cluster_uid'] and
            ext['intent_sha256']==intent_sha256 and ext['attempt_sha256']==start_sha256 and
            ext['activation'] is ext['restore_verified'] is False,'independent external acceptance differs')
    external_at=_positive(ext['proof'],args,challenge)
    require(external_at>evidence[2] and type(doc['gateway_reads']) is list and len(doc['gateway_reads'])>=2,
            'accepted independent external and Gateway data required')
    ids=[]
    for value in doc['gateway_reads']:
        require(type(value) is dict and set(value)==set(pair.GatewayRead.__dataclass_fields__) and
                m.identity.matches(j.UID,value['pod_uid']) and value['pod_uid'] not in ids and
                type(value['ready_http']) is int and value['ready_http']==200 and
                (value['restored_message_sha256'],value['restored_attachment_sha256'],value['new_message_sha256'])==
                (challenge.old_message_sha256,challenge.attachment_sha256,challenge.new_message_sha256) and
                _time(value['observed_at'])>=external_at,'accepted direct Gateway evidence differs')
        ids.append(value['pod_uid'])
    return evidence,candidate,tuple(ids),external_at


def begin(*,intent_sha256,start_sha256,candidate_sha256,external_raw,external_sha256,challenge,
          positive_observer,retain,**args):
    """Bind accepted source then retain a separate planned 1->0 CAS and proof."""
    root=Path(args['cluster'].ROOT);m.entry.require_lock(root)
    require(callable(positive_observer) and callable(retain) and
            not any(os.path.lexists(root/n) for n in (ATTEMPT,PROOF)),
            'prior planned fence requires reconciliation or independent observer missing')
    pins=dict(args=args,intent_sha256=intent_sha256,start_sha256=start_sha256,candidate_sha256=candidate_sha256,
              external_raw=external_raw,external_sha256=external_sha256,challenge=challenge)
    bound=_bound(**pins);inventory,pods=c._inventory(args)
    require(set(bound[2])=={p.uid for p in pods} and len(bound[2])==len(pods),'accepted Gateway identity changed')
    before=e._active(args)
    live=m.runtime.verify_paired_runtime(root=root,kubectl=args['cluster'].kubectl,scope=m.SCOPE,
           **{k:args[k] for k in ('record','journal','marker_raw','source','ha','paired_raw','paired_sha256')})
    require(live['activation'] is False and live['identity_sha256']==j.digest(args['record'].encode()),
            'accepted live source identity differs')
    positive=positive_observer()
    require(type(positive) is e.ExternalAcceptance,'fresh independent accepted-data read required')
    require(type(positive.observed_at) is datetime,'positive observation timestamp required')
    positive_doc=asdict(positive);positive_doc['observed_at']=positive.observed_at.isoformat()
    positive_at=_positive(positive_doc,args,challenge)
    require(positive_at>bound[3] and _bound(**pins)==bound and c._inventory(args)==(inventory,pods) and
            e._active(args)==before,'accepted source changed across positive read')
    q._require_fresh(positive_at,private._now(),'planned fence positive accepted-data observation',code='invalid_real_migration_intent')
    uid,rv,spec=before;request=e._request(uid,rv,spec,0)
    raw=private._canonical({'version':1,'kind':'real-source-planned-post-fence-attempt','scope':m.SCOPE,
         'cluster_uid':args['record'].cluster_uid,'candidate_sha256':candidate_sha256,'intent_sha256':intent_sha256,
         'start_sha256':start_sha256,'external_sha256':external_sha256,'challenge_sha256':e._challenge(challenge),
         'positive':positive_doc,'request':asdict(request),'created_at':private._now(),'activation':False,'data_rollback':False})
    m.entry.require_lock(root);private._write(root,ATTEMPT,raw)
    require(private._read(root,ATTEMPT)==raw and c._retain(retain,'real-post-fence-attempt',raw)==j.digest(raw),
            'planned fence attempt not independently retained')
    require(private._read(root,ATTEMPT)==raw and _bound(**pins)==bound and c._inventory(args)==(inventory,pods) and
            e._active(args)==before,'accepted source changed during independent retention')
    q._require_fresh(positive_at,private._now(),'planned fence positive accepted-data observation',code='invalid_real_migration_intent')
    m.entry.require_lock(root);result=e._patch(args['cluster'],request,0)
    zero=copy.deepcopy(spec);zero['replicas']=0
    e.stop._wait_stopped(args['cluster'],'haproxy',uid,zero,result['metadata'].get('generation'))
    e._wait_local_fence(args)
    fence,_,_=m._observe(cluster=args['cluster'],journal=args['journal'],edge_identity=args['edge_identity'],
                         probe_id=args['probe_id'],outside_observer=args['outside_observer'])
    require(fence.observed_at>positive_at and _bound(**pins)==bound and private._read(root,ATTEMPT)==raw,
            'planned fence observation differs from accepted source')
    proof=private._canonical({'version':1,'kind':'real-source-planned-post-fence-proof','scope':m.SCOPE,
          'cluster_uid':args['record'].cluster_uid,'candidate_sha256':candidate_sha256,'attempt_sha256':j.digest(raw),
          'fence':asdict(fence),'activation':False,'backup_verified':False,'restore_verified':False,'data_rollback':False})
    proof_sha=c._retain(retain,'real-post-fence-proof',proof)
    current,_,_=m._observe(cluster=args['cluster'],journal=args['journal'],edge_identity=args['edge_identity'],
                           probe_id=args['probe_id'],outside_observer=args['outside_observer'])
    require(current.observed_at>=fence.observed_at and current.edge_uid==fence.edge_uid and
            current.edge_rv==fence.edge_rv and current.services_sha256==fence.services_sha256 and
            private._read(root,ATTEMPT)==raw and _bound(**pins)==bound,'fence changed across independent proof retention')
    m.entry.require_lock(root);private._write(root,PROOF,proof)
    require(private._read(root,PROOF)==proof,'durable planned fence proof differs')
    return {'status':'real-source-planned-post-fence','attempt_sha256':j.digest(raw),'proof_sha256':proof_sha,
            'activation':False,'backup_verified':False,'restore_verified':False,'data_rollback':False}


def require_fenced(*,intent_sha256,start_sha256,candidate_sha256,external_raw,external_sha256,challenge,
                   attempt_sha256,proof_sha256,**args):
    """Revalidate independently pinned planned fence before any later drain.

    The historical proof may be retained, but the live zero-edge observation
    must be fresh. This deliberately does not require the client Pods to be
    ready, so a later exact clean-drain guard can call it throughout capture.
    """
    root=Path(args['cluster'].ROOT);m.entry.require_lock(root)
    pins=dict(args=args,intent_sha256=intent_sha256,start_sha256=start_sha256,candidate_sha256=candidate_sha256,
              external_raw=external_raw,external_sha256=external_sha256,challenge=challenge)
    bound=_bound(**pins)
    raw=private._read(root,ATTEMPT);attempt=pair._document(raw,attempt_sha256,ATTEMPT_KEYS)
    require(type(attempt['version']) is int and attempt['version']==1 and
            attempt['kind']=='real-source-planned-post-fence-attempt' and attempt['scope']==m.SCOPE and
            attempt['cluster_uid']==args['record'].cluster_uid and attempt['candidate_sha256']==candidate_sha256 and
            attempt['intent_sha256']==intent_sha256 and attempt['start_sha256']==start_sha256 and
            attempt['external_sha256']==external_sha256 and attempt['challenge_sha256']==e._challenge(challenge) and
            attempt['activation'] is attempt['data_rollback'] is False,'planned fence attempt differs')
    positive_at=_positive(attempt['positive'],args,challenge);created=_time(attempt['created_at'])
    require(bound[3]<positive_at<=created,'planned fence positive observation order differs')
    edge_id=args['edge_identity'];spec=copy.deepcopy(edge_id.spec);spec['replicas']=1
    require(type(attempt['request']) is dict and set(attempt['request'])==set(e.op.Request.__dataclass_fields__),
            'invalid planned fence CAS schema')
    e.transport._shape(e.op.Request(**attempt['request']),e.edge.PATH,edge_id.uid,spec,0)
    proof_raw=private._read(root,PROOF);proof=pair._document(proof_raw,proof_sha256,PROOF_KEYS)
    require(type(proof['version']) is int and proof['version']==1 and proof['kind']=='real-source-planned-post-fence-proof' and
            proof['scope']==m.SCOPE and proof['cluster_uid']==args['record'].cluster_uid and
            proof['candidate_sha256']==candidate_sha256 and proof['attempt_sha256']==attempt_sha256 and
            proof['activation'] is proof['backup_verified'] is proof['restore_verified'] is proof['data_rollback'] is False,
            'planned fence durable proof differs')
    observed=proof['fence']
    require(type(observed) is dict and set(observed)==set(e.edge.FenceReceipt.__dataclass_fields__) and
            observed['identity_sha256']==e.edge.identity_digest(edge_id) and observed['scope']==m.SCOPE and
            observed['edge_uid']==edge_id.uid and observed['services_sha256']==edge_id.services_sha256 and
            observed['probe_id']==args['probe_id'] and isinstance(observed['edge_rv'],str) and
            e.op.RV.fullmatch(observed['edge_rv']) and _time(observed['observed_at'])>created,
            'planned fence proof not exact original source')
    current,_,_=m._observe(cluster=args['cluster'],journal=args['journal'],edge_identity=edge_id,
                           probe_id=args['probe_id'],outside_observer=args['outside_observer'])
    current_doc=asdict(current);current_doc['observed_at']=current.observed_at.isoformat()
    require(current.observed_at>=_time(observed['observed_at']) and
            all(current_doc[k]==v for k,v in observed.items() if k!='observed_at') and
            private._read(root,ATTEMPT)==raw and private._read(root,PROOF)==proof_raw and _bound(**pins)==bound,
            'planned fence changed; reconcile without repeating CAS')
    return current
