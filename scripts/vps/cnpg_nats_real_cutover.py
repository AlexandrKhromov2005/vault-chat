"""Locked coordinator for the staged real in-place source's HTTPS acceptance.

The independently authenticated recovery and source provider replay precede
this step. A trusted off-host observer retains exact evidence before mutation,
then reads every exact ready Gateway over a separately authenticated direct
TLS transport. Only the exact HAProxy may be contained on failure; never undo
DB or broker data. This does not publish an active marker or ordinary backup
permission. A real post-transition backup/restore and commit remain mandatory.
"""
from dataclasses import asdict
from datetime import datetime
import os
from pathlib import Path

from scripts.vps import (
    cnpg_nats_real_edge as e, cnpg_nats_real_migration as m,
    nats_cutover_locked_target as target, nats_quiesce_read as observe,
)

require=m.require
j, private, pair, q = m.j, m.private, m.pair, m.q
NAME=j.COMBINED_REAL_ACCEPTANCE_NAME
EXTERNAL_KEYS={'version','kind','scope','cluster_uid','intent_sha256','attempt_sha256',
               'proof','activation','restore_verified'}


class CutoverError(q.QuiesceError):
    def __init__(self, *, contained):
        self.contained=contained
        super().__init__('real acceptance failed; exact HTTPS containment verified' if contained else
                         'real acceptance failed; reconcile durable intent without retry',
                         code='real_cutover_acceptance_failed')


def _retain(retain,kind,raw):
    """The trusted independent machine must durably retain bytes, not echo a guess."""
    digest=j.digest(raw)
    require(retain(kind,raw)==digest,'independently retained evidence differs')
    return digest


def _inventory(args):
    root=Path(args['cluster'].ROOT);m.entry.require_lock(root)
    current=observe.collect_inventory(target.TargetTransport(args['record'].cluster_uid),timeout=30)
    states=m.runtime.require_apps_ready(args['journal'],current.snapshot.states)
    gateway=next(st for st in states if st.name=='gateway')
    require(gateway.replicas>=2 and len(gateway.pods)==gateway.replicas,
            'all exact ready Gateway replicas required')
    return current,gateway.pods


def _external(raw, intent_sha, attempt_sha, args, challenge):
    doc=pair._document(raw,j.digest(raw),EXTERNAL_KEYS)
    proof=doc['proof']
    require(type(doc['version']) is int and doc['version']==1 and doc['kind']=='real-source-edge-external-acceptance' and
        doc['scope']==m.SCOPE and doc['cluster_uid']==args['record'].cluster_uid and
        doc['intent_sha256']==intent_sha and doc['attempt_sha256']==attempt_sha and
        doc['activation'] is doc['restore_verified'] is False and type(proof) is dict and
        set(proof)=={'probe_id','observed_at','tls_validated','ready_http',*asdict(challenge)} and
        proof['probe_id']==args['probe_id'] and proof['tls_validated'] is True and
        type(proof['ready_http']) is int and proof['ready_http']==200 and
        all(proof[k]==v for k,v in asdict(challenge).items()), 'exact external acceptance differs')
    try: stamp=datetime.fromisoformat(proof['observed_at'])
    except (ValueError,TypeError) as exc:raise q.QuiesceError('invalid external timestamp',code='invalid_real_migration_intent') from exc
    q._require_fresh(stamp,private._now(),'independent external acceptance',code='invalid_real_migration_intent')
    return stamp


def _reads(reader,pods,challenge,external_at):
    values=tuple(reader(pod) for pod in pods)
    require(len(values)==len(pods) and all(type(v) is pair.GatewayRead and v.pod_uid==p.uid
            for v,p in zip(values,pods,strict=True)), 'each exact Gateway needs its own TLS read')
    now=private._now()
    for value in values:
        q._require_fresh(value.observed_at,now,'independent direct Gateway read',code='invalid_real_migration_intent')
        require(value.observed_at>=external_at and type(value.ready_http) is int and value.ready_http==200 and
                (value.restored_message_sha256,value.restored_attachment_sha256,value.new_message_sha256)==
                (challenge.old_message_sha256,challenge.attachment_sha256,challenge.new_message_sha256),
                'direct Gateway did not return exact externally accepted data')
    return values


def _contain(args,intent_sha,attempt_sha,challenge):
    """Only a pinned attempt may cause containment; never reapply start."""
    e._attempt(args,intent_sha,attempt_sha,challenge)
    obj=m.fresh._get(args['cluster'],'deployment','haproxy',namespace=m.edge.EDGE)
    replicas=obj.get('spec',{}).get('replicas')
    require(type(replicas) is int and replicas in (0,1),'real edge desired state uncertain')
    e._deployment(args,replicas)
    if replicas==1:
        result=e.contain(intent_sha256=intent_sha,attempt_sha256=attempt_sha,challenge=challenge,**args)
        require(result['status']=='real-source-edge-contained' and result['data_rollback'] is False and
                result['activation'] is False,'containment not confirmed')
    else:
        # Failure before or during patch may leave the exact zero replica
        # workload. Prove the existing fence; do not issue another patch.
        e._wait_local_fence(args)
        m._observe(cluster=args['cluster'],journal=args['journal'],edge_identity=args['edge_identity'],
                  probe_id=args['probe_id'],outside_observer=args['outside_observer'])
    return True


def execute(*, challenge, challenge_sha256, retain, outside_acceptance, gateway_reader, **args):
    """Start/accept one exact staged source or contain; retain candidate only.

    ``retain(kind, bytes)`` is a trusted *off-host* durable-store handshake;
    ``gateway_reader(PodIdentity)`` connects to that exact Pod via a separate
    pinned TLS transport, not load-balanced ingress. The coordinator stays
    locked. Neither an untrusted callback nor fixture proof authorizes real IO.
    """
    root=Path(args['cluster'].ROOT);m.entry.require_lock(root)
    require(e._challenge(challenge)==challenge_sha256 and all(callable(v) for v in
            (retain,outside_acceptance,gateway_reader,args.get('outside_observer'))),
            'independent pinned challenge and observers required')
    require(not any(os.path.lexists(root/n) for n in (j.COMBINED_INTENT_NAME,e.START,e.STOP,NAME)),
            'prior real cutover attempt requires reconciliation')
    intent_sha=m.begin(**args)
    intent_raw=private._read(root,j.COMBINED_INTENT_NAME)
    require(j.digest(intent_raw)==intent_sha and _retain(retain,'real-source-intent',intent_raw)==intent_sha,
            'real source intent not independently retained')
    attempt_sha=None
    def retain_attempt(raw):
        nonlocal attempt_sha
        require(attempt_sha is None,'prior start attempt retained')
        attempt_sha=_retain(retain,'real-source-edge-start',raw)
        return attempt_sha
    try:
        started=e.start(intent_sha256=intent_sha,challenge=challenge,retain_attempt=retain_attempt,**args)
        require(attempt_sha is not None and started['attempt_sha256']==attempt_sha and started['activation'] is False,
                'independently retained start attempt differs')
        before,pods=_inventory(args)
        external_raw=e.accept(intent_sha256=intent_sha,attempt_sha256=attempt_sha,challenge=challenge,
                              outside_acceptance=outside_acceptance,**args)
        external_at=_external(external_raw,intent_sha,attempt_sha,args,challenge)
        external_sha=_retain(retain,'real-source-external-acceptance',external_raw)
        reads=_reads(gateway_reader,pods,challenge,external_at)
        require(_inventory(args)==(before,pods) and not os.path.lexists(root/e.STOP),
                'real Gateway inventory changed across direct reads')
        e._active(args)
        e._attempt(args,intent_sha,attempt_sha,challenge)
        candidate=private._canonical({'version':1,'kind':'real-source-cutover-acceptance-candidate',
            'scope':m.SCOPE,'cluster_uid':args['record'].cluster_uid,
            'runtime_identity_sha256':j.digest(args['record'].encode()),'intent_sha256':intent_sha,
            'start_sha256':attempt_sha,'external_sha256':external_sha,'challenge_sha256':challenge_sha256,
            'gateway_reads':[asdict(v) for v in reads],'activation':False,'restore_verified':False,
            'backup_verified':False})
        digest=_retain(retain,'real-source-cutover-candidate',candidate)
        require(not os.path.lexists(root/e.STOP) and _inventory(args)==(before,pods),
                'real Gateway inventory changed before candidate publication')
        e._active(args);e._attempt(args,intent_sha,attempt_sha,challenge)
        for read in reads:q._require_fresh(read.observed_at,private._now(),'direct Gateway read',code='invalid_real_migration_intent')
        m.entry.require_lock(root);private._write(root,NAME,candidate)
        require(private._read(root,NAME)==candidate,'durable real acceptance candidate differs')
        return {'status':'real-source-cutover-accepted-candidate','candidate_sha256':digest,
                'activation':False,'restore_verified':False,'backup_verified':False}
    except Exception:
        if attempt_sha is None:
            # The start implementation cannot patch before independent retention.
            raise
        try: contained=_contain(args,intent_sha,attempt_sha,challenge)
        except Exception:raise CutoverError(contained=False) from None
        raise CutoverError(contained=contained) from None
