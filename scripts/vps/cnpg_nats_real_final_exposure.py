"""One final exact real-source HTTPS exposure after independently restored backup.

This produces a durable, independently retained final candidate, not an active
profile. Do not execute it until the real provider/recovery proof has been
qualified and ordinary operational backup/recovery steps are reviewed. An
ambiguous attempt needs reconciliation, never repeated CAS or data rollback.
"""
from dataclasses import asdict
import copy
from datetime import datetime
import os
from pathlib import Path

from scripts.vps import cnpg_nats_real_post_restore_verify as restored

v=restored;d=v.drain;c=d.c;e=d.fence.e;m=d.m;j=d.j;private=d.private;q=d.q
require=d.require
INTENT,START,STOP,NAME=(j.REAL_FINAL_EXPOSURE_INTENT_NAME,j.REAL_FINAL_EXPOSURE_START_NAME,
                        j.REAL_FINAL_EXPOSURE_STOP_NAME,j.REAL_FINAL_EXPOSURE_CANDIDATE_NAME)
RESTORE_KEYS={'drain_pin','attempt_sha256','candidate_sha256','completion_raw','completion_sha256','stage_raw','stage_sha256',
              'replay_raw','replay_sha256','new_paired_raw','new_paired_sha256','gateway_reads','recipient_uid',
              'new_message_sha256','external_raw'}


def _proven(restore,args):
    p=restore['drain_pin'];fp=p.fence_pin;root=Path(args['cluster'].ROOT)
    record,journal=args['record'],args['journal'];d.locked._guard(root,8,journal)
    # Authenticate all original source evidence, whether the edge is zero or one.
    d.fence._bound(args=args,intent_sha256=fp.intent_sha256,start_sha256=fp.start_sha256,candidate_sha256=fp.candidate_sha256,
                   external_raw=restore['external_raw'],external_sha256=fp.external_sha256,challenge=e.Challenge(**fp.source_pin.challenge))
    for name,digest in ((d.fence.ATTEMPT,p.fence_attempt_sha256),(d.fence.PROOF,p.fence_proof_sha256)):
        require(j.digest(private._read(root,name))==digest,'earlier planned fence changed')
    return v.verify(record=record,journal=journal,drain_pin=p,attempt_raw=private._read(root,d.ATTEMPT),attempt_sha256=restore['attempt_sha256'],
              candidate_raw=private._read(root,d.NAME),candidate_sha256=restore['candidate_sha256'],completion_raw=restore['completion_raw'],
              completion_sha256=restore['completion_sha256'],original_pair_raw=args['paired_raw'],original_pair_sha256=args['paired_sha256'],
              stage_raw=restore['stage_raw'],stage_sha256=restore['stage_sha256'],replay_raw=restore['replay_raw'],replay_sha256=restore['replay_sha256'],
              paired_raw=restore['new_paired_raw'],paired_sha256=restore['new_paired_sha256'],gateway_reads=restore['gateway_reads'],
              recipient_uid=restore['recipient_uid'],new_message_sha256=restore['new_message_sha256'],now=private._now())


def _fenced(restore,args):
    p=restore['drain_pin'];fp=p.fence_pin
    return d.fence.require_fenced(intent_sha256=fp.intent_sha256,start_sha256=fp.start_sha256,candidate_sha256=fp.candidate_sha256,
           external_raw=restore['external_raw'],external_sha256=fp.external_sha256,challenge=e.Challenge(**fp.source_pin.challenge),
           attempt_sha256=p.fence_attempt_sha256,proof_sha256=p.fence_proof_sha256,**args)


def _live(args):
    result=d.runtime.verify_paired_runtime(root=Path(args['cluster'].ROOT),kubectl=args['cluster'].kubectl,scope=m.SCOPE,
                **{k:args[k] for k in ('record','journal','marker_raw','source','ha','paired_raw','paired_sha256')})
    require(result['activation'] is False and result['identity_sha256']==j.digest(args['record'].encode()),'real source runtime changed')
    return result


def _bound(root,restore,args,proof,intent,start=None):
    require(_proven(restore,args)==proof and private._read(root,INTENT)==intent,'final exposure intent or independent restore proof changed')
    if start is not None:require(private._read(root,START)==start,'final exposure start changed')
    return True



def _contain_bound(root,restore,args,intent,start):
    """Containment uses immutable start and original source, not a stale new proof."""
    fp=restore['drain_pin'].fence_pin;record=args['record'];journal=args['journal']
    d.locked._guard(root,8,journal)
    d.fence._bound(args=args,intent_sha256=fp.intent_sha256,start_sha256=fp.start_sha256,candidate_sha256=fp.candidate_sha256,
                   external_raw=restore['external_raw'],external_sha256=fp.external_sha256,challenge=e.Challenge(**fp.source_pin.challenge))
    require(private._read(root,INTENT)==intent and private._read(root,START)==start,'final containment intent changed')
    doc=d.fence.pair._document(start,j.digest(start),{'version','kind','scope','cluster_uid','intent_sha256','restore_proof_sha256',
                                                      'created_at','request','activation','data_rollback'})
    require(type(doc['version']) is int and doc['version']==1 and doc['kind']=='real-source-final-exposure-start' and doc['scope']==m.SCOPE and
            doc['cluster_uid']==record.cluster_uid and doc['intent_sha256']==j.digest(intent) and
            doc['activation'] is doc['data_rollback'] is False,'final containment start scope differs')
    spec=copy.deepcopy(args['edge_identity'].spec);spec['replicas']=0
    e.transport._shape(e.op.Request(**doc['request']),e.edge.PATH,args['edge_identity'].uid,spec,1)
    return True

def _contain(root,restore,args,proof,intent,start):
    """One local exact containment after ambiguous/failed exposure, no rollback."""
    _contain_bound(root,restore,args,intent,start)
    require(not os.path.lexists(root/STOP),'prior final containment requires reconciliation')
    obj=m.fresh._get(args['cluster'],'deployment','haproxy',namespace=m.edge.EDGE);replicas=obj.get('spec',{}).get('replicas')
    require(type(replicas) is int and replicas in (0,1),'final source edge state uncertain')
    e._deployment(args,replicas)
    if replicas==1:
        _,uid,rv,spec=e._deployment(args,1);request=e._request(uid,rv,spec,0)
        raw=private._canonical({'version':1,'kind':'real-source-final-exposure-containment','scope':m.SCOPE,
             'intent_sha256':j.digest(intent),'start_sha256':j.digest(start),'request':asdict(request),'activation':False,'data_rollback':False})
        private._write(root,STOP,raw);require(private._read(root,STOP)==raw,'final containment intent changed')
        _contain_bound(root,restore,args,intent,start)
        result=e._patch(args['cluster'],request,0);zero=copy.deepcopy(spec);zero['replicas']=0
        e.stop._wait_stopped(args['cluster'],'haproxy',uid,zero,result['metadata'].get('generation'))
    e._wait_local_fence(args)
    # The original zero resourceVersion is historical after a final CAS.
    # Re-observe the same exact edge identity and independent outside refusal.
    m._observe(cluster=args['cluster'],journal=args['journal'],edge_identity=args['edge_identity'],probe_id=args['probe_id'],outside_observer=args['outside_observer'])
    _contain_bound(root,restore,args,intent,start)
    return True


def expose(*,lock_fd,restore,retain,outside_confirm_accepted,gateway_reader,**args):
    """No new message send here: read exact already accepted source canary."""
    root=Path(args['cluster'].ROOT);record=args['record'];journal=args['journal']
    require(type(lock_fd) is int and lock_fd==8 and type(restore) is dict and set(restore)==RESTORE_KEYS and
            type(restore['drain_pin']) is v.drain_rpc.Pin and type(record) is d.identity.RuntimeIdentity and record.scope==m.SCOPE and
            record.origin=='migration' and all(callable(a) for a in (retain,outside_confirm_accepted,gateway_reader,args.get('outside_observer'))),
            'exact locked real final exposure and independent callbacks required')
    require(not any(os.path.lexists(root/n) for n in (INTENT,START,STOP,NAME)),'earlier final exposure requires reconciliation')
    d.locked._guard(root,lock_fd,journal)
    checked=v.inspect(lock_fd=lock_fd,**restore,**args);proof=checked['proof'];p=restore['drain_pin'];sp=p.fence_pin.source_pin
    require(checked['activation'] is checked['edge_opened'] is False and checked['proof_sha256']==j.digest(proof) and _proven(restore,args)==proof,
            'independent new real restore proof differs')
    c._retain(retain,'real-final-restored-source-proof',proof)
    intent=private._canonical({'version':1,'kind':'real-source-final-exposure-intent','scope':m.SCOPE,'cluster_uid':record.cluster_uid,
        'runtime_identity_sha256':j.digest(record.encode()),'operation_id':p.operation_id,'restore_proof_sha256':j.digest(proof),
        'backup_candidate_sha256':restore['candidate_sha256'],'completion_sha256':restore['completion_sha256'],
        'probe_id':args['probe_id'],'challenge_sha256':e._challenge(e.Challenge(**sp.challenge)),'activation':False,'data_rollback':False})
    private._write(root,INTENT,intent);c._retain(retain,'real-final-exposure-intent',intent);_bound(root,restore,args,proof,intent)
    before=_fenced(restore,args);_,uid,rv,spec=e._deployment(args,0)
    require((uid,rv)==(before.edge_uid,before.edge_rv),'final fenced source changed')
    request=e._request(uid,rv,spec,1);created=private._now()
    start=private._canonical({'version':1,'kind':'real-source-final-exposure-start','scope':m.SCOPE,'cluster_uid':record.cluster_uid,
          'intent_sha256':j.digest(intent),'restore_proof_sha256':j.digest(proof),'created_at':created,'request':asdict(request),
          'activation':False,'data_rollback':False})
    private._write(root,START,start);c._retain(retain,'real-final-exposure-start',start)
    # The start has not been issued yet; fail-closed without another CAS if
    # an independent observer or the exact resourceVersion changes.
    latest=_fenced(restore,args);require((latest.edge_uid,latest.edge_rv)==(uid,rv) and e._deployment(args,0)[1:]==(uid,rv,spec),
                                         'final edge changed across independently retained start')
    _bound(root,restore,args,proof,intent,start);q._require_fresh(latest.observed_at,private._now(),'final source fence',code='invalid_real_migration_intent')
    try:
        e._patch(args['cluster'],request,1)
        args['cluster'].kubectl('rollout','status','deployment/haproxy','--timeout=90s',namespace=m.edge.EDGE,capture=True,timeout=100)
        active_before=e._active(args);live=_live(args);inventory,pods=c._inventory(args)
        ch=e.Challenge(**sp.challenge);outside=outside_confirm_accepted()
        require(type(outside) is e.ExternalAcceptance and outside.probe_id==args['probe_id'] and outside.tls_validated is True and
                type(outside.ready_http) is int and outside.ready_http==200 and outside.observed_at>created and
                all(getattr(outside,k)==value for k,value in asdict(ch).items()),'fresh final outside data/TLS observation differs')
        q._require_fresh(outside.observed_at,private._now(),'final real outside accepted data',code='invalid_real_migration_intent')
        ext=private._canonical({'version':1,'kind':'real-source-final-exposure-external-read','scope':m.SCOPE,'cluster_uid':record.cluster_uid,
               'intent_sha256':j.digest(intent),'start_sha256':j.digest(start),'proof':asdict(outside),'activation':False})
        exts=c._retain(retain,'real-final-exposure-external-read',ext)
        reads=c._reads(gateway_reader,pods,ch,outside.observed_at)
        require(c._inventory(args)==(inventory,pods) and e._active(args)==active_before and _live(args)==live,'final exposed source changed during exact reads')
        _bound(root,restore,args,proof,intent,start)
        cand=private._canonical({'version':1,'kind':'real-source-final-exposure-candidate','scope':m.SCOPE,'cluster_uid':record.cluster_uid,
            'runtime_identity_sha256':j.digest(record.encode()),'intent_sha256':j.digest(intent),'start_sha256':j.digest(start),
            'restore_proof_sha256':j.digest(proof),'external_sha256':exts,'gateway_reads':[asdict(r) for r in reads],
            'independent_restore_pair_verified':True,'activation':False,'data_rollback':False})
        digest=c._retain(retain,'real-final-exposure-candidate',cand)
        require(c._inventory(args)==(inventory,pods) and e._active(args)==active_before and _live(args)==live and not os.path.lexists(root/STOP),
                'final exposed source changed before durable candidate')
        _bound(root,restore,args,proof,intent,start)
        now=private._now();q._require_fresh(outside.observed_at,now,'final outside data',code='invalid_real_migration_intent')
        for read in reads:q._require_fresh(read.observed_at,now,'final direct Gateway data',code='invalid_real_migration_intent')
        private._write(root,NAME,cand);require(private._read(root,NAME)==cand,'final candidate differs')
        return {'status':'real-source-final-exposure-candidate','candidate_sha256':digest,'restore_proof_sha256':j.digest(proof),
                'activation':False,'data_rollback':False}
    except Exception:
        contained=False
        try:contained=_contain(root,restore,args,proof,intent,start)
        except Exception:pass
        raise c.CutoverError(contained=contained) from None
