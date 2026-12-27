"""Private durable source checkpoint needed by a future authenticated rollback.

No backup creation or validation, no workload mutation. The coordinator must
have independently authenticated the actual backup/quiesce proof represented
by the checkpoint before initializing the journal and persisting this file.
"""
from __future__ import annotations

from dataclasses import asdict,fields
import os
from pathlib import Path

from scripts.vps import (
    cnpg_activation_entry as entry,nats_cutover_journal as j,
    nats_cutover_locked_source as locked,nats_backup_watermark as watermark,
    nats_quiesce_k3s as k,
)

MAX_BYTES=8192


def _match(journal,checkpoint):
    if (type(checkpoint) is not locked.QuiescedCheckpoint or not isinstance(journal,j.Journal)
        or checkpoint.backup_sha256!=journal.identity.verified_backup_receipt_sha256
        or dict(journal.evidence).get('applications_quiesced')!=checkpoint.digest()):
        locked.fail('durable source checkpoint does not match actual journal')


def encode(journal,checkpoint):
    _match(journal,checkpoint)
    raw=locked.canonical({'version':1,'checkpoint':asdict(checkpoint)})+b'\n'
    if len(raw)>MAX_BYTES:locked.fail('source checkpoint exceeds bound')
    return raw


def decode(raw,journal):
    obj=k.strict_json(raw)
    if type(obj) is not dict or set(obj)!={'version','checkpoint'} or type(obj['version']) is not int or obj['version']!=1:
        locked.fail('invalid source checkpoint schema')
    ck=obj['checkpoint']
    if (type(ck) is not dict or set(ck)!={f.name for f in fields(locked.QuiescedCheckpoint)}
        or type(ck['broker_identity']) is not list or type(ck['watermark']) is not dict
        or set(ck['watermark'])!={f.name for f in fields(watermark.Watermark)}):
        locked.fail('invalid source checkpoint fields')
    result=locked.QuiescedCheckpoint(ck['backup_sha256'],ck['shutdown_sha256'],
                tuple(ck['broker_identity']),watermark.Watermark(**ck['watermark']))
    if encode(journal,result)!=raw:locked.fail('noncanonical source checkpoint')
    return result


def write_once(root:Path,lock_fd:int,journal:j.Journal,checkpoint:locked.QuiescedCheckpoint):
    """Write once after authenticated quiesce/backup, do not overwrite."""
    if journal.phase!='applications_quiesced':locked.fail('source checkpoint requires quiesced journal phase')
    root=Path(root);locked._guard(root,lock_fd,journal);raw=encode(journal,checkpoint)
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fd=os.open(j.SOURCE_CHECKPOINT_NAME,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
        with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.fsync(d)
    finally:os.close(d)


def read(root:Path,lock_fd:int,journal:j.Journal):
    root=Path(root);locked._guard(root,lock_fd,journal)
    return decode(entry.secure_read(root/j.SOURCE_CHECKPOINT_NAME,MAX_BYTES,private=True),journal)
