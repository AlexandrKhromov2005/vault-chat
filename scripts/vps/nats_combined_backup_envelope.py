"""Encrypt and independently authenticate the HA drain checkpoint companion.

This is not a COMPLETE backup, a restore coordinator or an active marker. The
checkpoint must originate from the actual pending cutover lock and live bracket.
The off-host verifier must receive the trusted checkpoint digest separately
from the ciphertext: age recipient encryption does not authenticate a sender.
"""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess

from scripts.vps import (nats_combined_backup_receipt as receipt,
    nats_cutover_locked_source as locked,nats_cutover_journal as j,
    nats_cutover_provider_intent as canonical,siem_bundle_verify as private)

NAME='nats-clean-drain.json.age'
MAX_BYTES=canonical.MAX_BYTES
MAX_CIPHER_BYTES=MAX_BYTES+4096


@dataclass(frozen=True)
class AuthenticatedCheckpoint:
    checkpoint_sha256:str
    ciphertext_sha256:str
    ciphertext_bytes:int
    base_manifest_sha256:str
    journal_sha256:str
    activation:bool=False
    restore_verified:bool=False


def require(value,message):receipt.require(value,message)


def seal(*,root,lock_fd,directory,recipient,age_binary='age',**binding):
    """One-shot private sidecar, no plaintext on disk or activation marker."""
    root=Path(root);directory=Path(directory);journal=binding['journal']
    require(directory.is_absolute() and directory.resolve()==directory and
            directory!=Path(binding['base_directory']).resolve(),'distinct private companion directory required')
    locked._guard(root,lock_fd,journal)
    raw=receipt.bind(**binding)
    require(type(recipient) is str and recipient.startswith('age1') and
            1<=len(recipient)<=128 and not any(c.isspace() for c in recipient),'invalid age recipient')
    d=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        private._owned_private(os.fstat(d),directory=True)
        # Never overwrite/retry an ambiguous partial checkpoint. The root lock
        # and journal remain held by the caller if age or fsync fails.
        fd=os.open(NAME,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=d)
        try:
            with os.fdopen(fd,'wb',closefd=False) as out:
                result=subprocess.run([age_binary,'--recipient',recipient],input=raw,stdout=out,
                    stderr=subprocess.DEVNULL,timeout=60,check=False)
                require(result.returncode==0,'checkpoint encryption failed; reconcile partial sidecar')
                out.flush();os.fsync(fd)
                require(0<os.fstat(fd).st_size<=MAX_CIPHER_BYTES,'invalid checkpoint ciphertext size')
        finally:os.close(fd)
        os.fsync(d)
        locked._guard(root,lock_fd,journal)
        return j.digest(raw)
    finally:os.close(d)


def _check_plaintext(raw,*,journal,expected_sha256,base_directory,base_receipt_text):
    require(j.SHA.fullmatch(expected_sha256) is not None and j.digest(raw)==expected_sha256,
            'checkpoint differs from independently trusted digest')
    obj=json.loads(raw,object_pairs_hook=receipt.base._pairs)
    require(type(obj) is dict and canonical._canonical(obj)==raw and obj.get('version')==1 and
            obj.get('kind')=='cnpg-ha-clean-drain-candidate' and obj.get('activation') is False and
            obj.get('restore_verified') is False,'invalid checkpoint companion')
    i=journal.identity
    require(obj.get('journal')==j.digest(journal.encode()) and obj.get('cluster_uid')==i.cluster_uid and
            obj.get('deployed_commit')==i.deployed_commit and obj.get('cnpg_marker')==i.cnpg_marker_sha256 and
            obj.get('source_render')==i.standalone_render_sha256 and obj.get('target_render')==i.ha_render_sha256,
            'checkpoint companion belongs to another transition')
    base=receipt.base._parse_receipt(base_directory,base_receipt_text)
    require(base['cnpg_active'] is True and obj.get('base_backup_id')==base['backup_id'] and
            obj.get('base_receipt_sha256')==j.digest(base_receipt_text.encode()) and
            obj.get('base_manifest_sha256')==base['manifest_sha256'] and
            obj.get('base_archive_bytes')==base['archive_bytes'],'checkpoint companion belongs to another base backup')
    return base


def _authenticate(*,directory,identity,journal,expected_sha256,base_directory,base_receipt_text,age_binary='age',recovery=False,now=None):
    """Off-host actual age authentication of sidecar and all six base artifacts.

    Return only identity/digests; never return decrypted material, declare a
    restore verified, or authorize changing the live cluster.
    """
    directory=Path(directory);base_directory=Path(base_directory)
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            type(expected_sha256) is str and j.SHA.fullmatch(expected_sha256) is not None,
            'exact staged journal and independent checkpoint digest required')
    d=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        private._owned_private(os.fstat(d),directory=True)
        with private._open_private(NAME,directory_fd=d) as cipher,private._open_private(identity) as key:
            watched=(cipher,key);initial=[private._fingerprint(os.fstat(f.fileno())) for f in watched]
            require(1<=os.fstat(key.fileno()).st_size<=1024*1024,'invalid age identity size')
            size,digest=private._digest(cipher,MAX_CIPHER_BYTES)
            process,timer=private._age(cipher,key,age_binary);success=False
            try:
                raw=process.stdout.read(MAX_BYTES+1)
                require(0<len(raw)<=MAX_BYTES,'invalid authenticated checkpoint size')
                require(not process.stdout.read(1),'checkpoint trailing content exceeds bound');success=True
            finally:private._finish(process,timer,success=success)
            base=_check_plaintext(raw,journal=journal,expected_sha256=expected_sha256,
                base_directory=base_directory,base_receipt_text=base_receipt_text)
            # Independently re-authenticate every base artifact. verified_at
            # necessarily differs between the two independent observations.
            actual=receipt.base.authenticate(base_directory,identity,age=age_binary,allow_historical=recovery,now=now)
            require({k:v for k,v in actual.items() if k!='verified_at'}==
                    {k:v for k,v in base.items() if k!='verified_at'},'base authentication differs from checkpoint')
            require(initial==[private._fingerprint(os.fstat(f.fileno())) for f in watched] and
                    initial[0]==private._fingerprint(os.stat(NAME,dir_fd=d,follow_symlinks=False)) and
                    initial[1]==private._fingerprint(os.stat(identity,follow_symlinks=False)),
                    'checkpoint or identity changed during authentication')
            return AuthenticatedCheckpoint(expected_sha256,digest,size,base['manifest_sha256'],j.digest(journal.encode())),raw
    finally:os.close(d)


def authenticate(*,directory,identity,journal,expected_sha256,base_directory,base_receipt_text,age_binary='age'):
    """Fresh independent receipt suitable only for the pending live bracket."""
    result,_=_authenticate(directory=directory,identity=identity,journal=journal,
        expected_sha256=expected_sha256,base_directory=base_directory,
        base_receipt_text=base_receipt_text,age_binary=age_binary)
    return result


def authenticate_recovery(*,directory,identity,journal,expected_sha256,base_directory,base_receipt_text,age_binary='age',now=None):
    """Historical disaster-recovery input, never a current activation receipt.

    Also return the authenticated checkpoint to construct a private handoff.
    Caller must independently retain the expected digest and original journal.
    """
    return _authenticate(directory=directory,identity=identity,journal=journal,
        expected_sha256=expected_sha256,base_directory=base_directory,
        base_receipt_text=base_receipt_text,age_binary=age_binary,recovery=True,now=now)
