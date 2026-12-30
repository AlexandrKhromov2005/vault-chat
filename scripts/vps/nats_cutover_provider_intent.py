"""One-shot, lock-bound provider evidence; never publishes or activates HA.

The trusted coordinator supplies observations from the pinned live cluster
and separately authenticates the permitted recipient and provider. Persist
before allowing the caller to publish: an existing intent (including an
interrupted write) always requires reconciliation, never automatic retry.
"""
from dataclasses import asdict
from datetime import datetime,timezone
import os
from pathlib import Path
import stat
from scripts.vps import (nats_cutover_journal as j,nats_cutover_locked_source as locked,
    nats_cutover_provider_proof as proof,nats_cutover_internal_receipt as internal,
    nats_cutover_source_attestation as source,nats_quiesce as q)

MAX_BYTES=128*1024


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_provider_intent')


def _canonical(value):
    raw=locked.canonical(source._primitive(value))+b'\n'
    require(len(raw)<=MAX_BYTES,'provider evidence exceeds bound')
    return raw


def intent(*,journal,receipt,challenge,before):
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            type(receipt) is internal.InternalReceipt and type(challenge) is proof.Challenge and
            type(before) is proof.Capture and challenge.internal_sha256==receipt.sha256 and
            dict(journal.evidence).get('applications_quiesced')==receipt.checkpoint_sha256,
            'exact staged receipt and challenge required')
    require(proof.validate_apps(journal,before.apps,before.auth)==before.apps and
            tuple(sorted(receipt.states,key=lambda x:x.name))==before.apps and
            before.mark_count==0 and 0<=(challenge.started_at-before.observed_at).total_seconds()<=proof.MAX_PROBE_SECONDS,
            'before capture does not bind freshly observed internal receipt and unused recipient mark')
    return _canonical({'version':1,'journal':j.digest(journal.encode()),'internal':receipt.sha256,
        'internal_intent':receipt.intent_sha256,'challenge':asdict(challenge),'before_sha256':j.digest(_canonical(asdict(before)))})


def accepted(*,journal,receipt,challenge,before,after,puback_signal):
    raw=intent(journal=journal,receipt=receipt,challenge=challenge,before=before)
    observed=proof.accept(challenge,receipt=receipt,before=before,after=after,puback_signal=puback_signal)
    return _canonical({'version':1,'intent_sha256':j.digest(raw),'after_sha256':j.digest(_canonical(asdict(after))),
                       'acceptance':observed})


def _read(root,name,limit=MAX_BYTES):
    fd=os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_gid==0 and
                stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and 0<info.st_size<=limit,
                'unsafe private evidence')
        with os.fdopen(fd,'rb',closefd=False) as stream:raw=stream.read(limit+1)
        require(0<len(raw)<=limit,'invalid private evidence size')
        return raw
    finally:os.close(fd)


def _write(root,name,raw):
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
        try:
            with os.fdopen(fd,'wb',closefd=False) as stream:stream.write(raw);stream.flush();os.fsync(fd)
        finally:os.close(fd)
        os.fsync(d)
    finally:os.close(d)


def _now():
    return datetime.now(timezone.utc)


def _guard(root,lock_fd,journal,receipt):
    locked._guard(root,lock_fd,journal)
    require(not any(os.path.lexists(root/name) for name in (j.ROLLBACK_INTENT_NAME,j.SOURCE_RESTORE_INTENT_NAME,'.env.nats_ha')),
            'rollback or active HA precludes provider probe')
    require(j.digest(_read(root,j.CLIENT_RESUME_INTENT_NAME,internal.MAX_BYTES))==receipt.intent_sha256,
            'durable internal intent differs')


def begin(*,root,lock_fd,journal,receipt,challenge,before):
    """Return exact persisted intent digest; only then may coordinator publish."""
    root=Path(root);raw=intent(journal=journal,receipt=receipt,challenge=challenge,before=before)
    _guard(root,lock_fd,journal,receipt)
    now=_now();q._require_fresh(before.observed_at,now,"provider pre-publish capture",code="invalid_provider_intent")
    q._require_fresh(challenge.started_at,now,"provider challenge",code="invalid_provider_intent")
    require(not any(os.path.lexists(root/name) for name in (j.PROVIDER_INTENT_NAME,j.PROVIDER_PROOF_NAME,j.GATEWAY_INTENT_NAME)),
            'existing provider intent or proof requires reconciliation')
    _write(root,j.PROVIDER_INTENT_NAME,raw)
    require(_read(root,j.PROVIDER_INTENT_NAME)==raw,'persisted provider intent differs')
    return j.digest(raw)


def complete(*,root,lock_fd,journal,receipt,challenge,before,after,puback_signal):
    """Persist proof after actual PubAck and typed captures; no journal advance."""
    root=Path(root);raw=intent(journal=journal,receipt=receipt,challenge=challenge,before=before)
    result=accepted(journal=journal,receipt=receipt,challenge=challenge,before=before,after=after,puback_signal=puback_signal)
    _guard(root,lock_fd,journal,receipt)
    q._require_fresh(after.observed_at,_now(),"provider post-PubAck capture",code="invalid_provider_intent")
    require(_read(root,j.PROVIDER_INTENT_NAME)==raw and not any(os.path.lexists(root/name) for name in (j.PROVIDER_PROOF_NAME,j.GATEWAY_INTENT_NAME)),
            'provider intent differs or already completed; reconcile')
    _write(root,j.PROVIDER_PROOF_NAME,result)
    require(_read(root,j.PROVIDER_PROOF_NAME)==result,'persisted provider proof differs')
    return j.digest(result)
