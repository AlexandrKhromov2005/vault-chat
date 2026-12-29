"""Prepare private real operational backup handoff from independent terminal evidence.

No SSH, source mutation, provider send, or activation. A candidate before clean
source exit is not a terminal completion. Caller retains the independently
observed completion digest outside the evidence directory.
"""
from dataclasses import asdict
import os
from pathlib import Path

from scripts.vps import (cnpg_nats_post_drain_channel as rpc,
                         nats_combined_restore_handoff as handoff)

require=rpc.require
a,j,private=rpc.artifacts,rpc.j,rpc.private


def _read_receipts(parent,pin,base_pin,companion_pin):
    p=Path(parent);fd=a._directory(p,source_side=False)
    try:
        require(set(os.listdir(fd))=={base_pin.dirname,companion_pin.dirname,'base-authentication.json','checkpoint-authentication.json'},
                'exact independent encrypted backup inventory required')
        out=[]
        for name in ('base-authentication.json','checkpoint-authentication.json'):
            item,info=a._file(fd,name,source_side=False)
            try:
                require(0<info.st_size<=a.receipt.MAX_RECEIPT_BYTES,'invalid bounded retained authentication receipt')
                with os.fdopen(item,'rb',closefd=False) as f:raw=f.read(a.receipt.MAX_RECEIPT_BYTES+1)
                require(len(raw)==info.st_size and a.meta._fingerprint(os.fstat(item))==a.meta._fingerprint(info),
                        'retained authentication receipt changed')
                out.append(raw)
            finally:os.close(item)
        text,checkpoint=out
        obj=a.receipt._parse_receipt(p/base_pin.dirname,text.decode('ascii'))
        typed=a.envelope.AuthenticatedCheckpoint(pin['checkpoint_sha256'],pin['ciphertext_sha256'],pin['ciphertext_bytes'],
                                                   pin['manifest_sha256'],pin['journal_sha256'])
        require(j.digest(text)==pin['base_receipt_sha256'] and obj['cnpg_active'] is True and
                obj['manifest_sha256']==pin['manifest_sha256'] and obj['archive_bytes']==pin['archive_bytes'] and
                checkpoint==private._canonical(asdict(typed)),'independent authentication receipts differ from terminal candidate')
        return text.decode('ascii'),checkpoint
    finally:os.close(fd)


def _artifacts(parent,pin,base_pin,companion_pin):
    result=_read_receipts(parent,pin,base_pin,companion_pin)
    for artifact in (base_pin,companion_pin):
        path=Path(parent)/artifact.dirname;fd=a._directory(path,source_side=False)
        try:
            require(set(os.listdir(fd))==set(artifact.names),'encrypted recovery artifact inventory differs')
            for name in artifact.names:
                item,info=a._file(fd,name,source_side=False);os.close(item)
                require(0<info.st_size<=a._limit(artifact,name),'encrypted recovery artifact size differs')
            a._check(path,artifact)
        finally:os.close(fd)
    require(_read_receipts(parent,pin,base_pin,companion_pin)==result,'independent receipt changed during ciphertext check')
    return result


def prepare(*,pin,journal,completion_sha256,prior_directory,fence_directory,evidence_directory,artifact_directory,
            age_identity,destination,age_binary='age',now=None):
    """One exclusive, independently authenticated handoff; restore remains pending."""
    require(type(pin) is rpc.Pin,'exact independently retained source drain pin required')
    pin=rpc.Pin.decode(pin.encode());old=pin.fence_pin;s=old.source_pin
    previous=rpc.prior.prior_store(prior_directory,old)
    fenced=rpc.prior.Store.reopen(fence_directory,pin=old,prior=previous,attempt_sha256=pin.fence_attempt_sha256,
                                 proof_sha256=pin.fence_proof_sha256)
    store=rpc.Store.reopen(evidence_directory,pin=pin,fenced=fenced,journal=journal,completion_sha256=completion_sha256)
    terminal=store.verify_complete();obj=store.docs[rpc.KINDS[1]]
    pins={k:obj[k] for k in a.COMPANION_KEYS};base=a.Pin(pin.operation_id,pins['drain_attempt_sha256'],pins['backup_id'],
                  pins['manifest_sha256'],pins['archive_bytes'],s.code_sha256)
    companion=a.Pin(**{**asdict(base),'checkpoint_ciphertext_sha256':pins['ciphertext_sha256'],
                         'checkpoint_ciphertext_bytes':pins['ciphertext_bytes']})
    parent=Path(artifact_directory);dest=Path(destination);identity=Path(age_identity)
    inputs=(previous.directory,fenced.directory,store.directory,parent)
    require(parent not in inputs[:3] and dest.is_absolute() and dest.parent.resolve()==dest.parent and
            dest.name==base.backup_id and not any(dest.is_relative_to(p) or p.is_relative_to(dest) for p in inputs) and
            identity.is_absolute() and identity.resolve()==identity and not any(identity.is_relative_to(p) for p in (*inputs,dest)),
            'distinct private recovery destination and local age identity required')
    with a.meta._open_private(identity) as key:
        key_info=os.fstat(key.fileno());require(0<key_info.st_size<=1024**2,'invalid independent age identity')
        key_fingerprint=a.meta._fingerprint(key_info)
    text,checkpoint=_artifacts(parent,pins,base,companion)
    result=handoff.prepare(directory=parent/companion.dirname,identity=identity,journal=journal,
                expected_sha256=pins['checkpoint_sha256'],base_directory=parent/base.dirname,base_receipt_text=text,
                destination=dest,age_binary=age_binary,now=now,required_scope=rpc.m.SCOPE)
    require(result==handoff.verify_prepared(dest,pins['checkpoint_sha256'],now=now) and
            result['backup_id']==base.backup_id and result['checkpoint_sha256']==pins['checkpoint_sha256'] and
            result['journal_sha256']==s.journal_sha256 and result['base_manifest_sha256']==base.manifest_sha256 and
            result['source_cluster_uid']==s.cluster_uid and result['activation'] is result['restore_verified'] is False,
            'prepared real backup handoff differs from terminal candidate')
    require(a.meta._fingerprint(os.stat(identity,follow_symlinks=False))==key_fingerprint and
            store.verify_complete()==terminal and _artifacts(parent,pins,base,companion)==(text,checkpoint),
            'independent completion or encrypted recovery artifacts changed during handoff')
    return {**result,'scope':rpc.m.SCOPE,'completion_sha256':completion_sha256,'candidate_sha256':terminal['candidate_sha256']}
