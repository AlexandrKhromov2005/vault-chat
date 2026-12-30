"""Immutable off-host publication of a verified SIEM native snapshot bundle.

This is separate from application backup archive format/retention. Caller
explicitly selects the existing authorized offsite remote root and provides a
trusted transfer backend; this module has no network implementation. No remote
completion marker is written until every encrypted file and receipt has been
read back and matched; a local completion marker is written last.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import ExitStack
import hashlib
import os
import re
import json
from typing import Protocol,BinaryIO

from scripts.vps import siem_backup_receipt as receipt
from scripts.vps import siem_bundle_verify as verify

FILES=(*receipt.BUNDLE_FILES,'receipt.json')
COMPLETE='COMPLETE'


class OffsiteError(ValueError):
    """Sanitized incomplete or unexpected offsite transfer."""


@dataclass(frozen=True)
class Publication:
    backup_id: str
    files: int
    marker_sha256: str


class Transfer(Protocol):
    def list_names(self, destination: str) -> set[str]: ...
    def copy_immutable(self, local: BinaryIO, remote: str) -> None: ...
    def read_digest(self, remote: str, *, max_bytes: int) -> tuple[int,str]: ...
    def write_marker_immutable(self, remote: str, text: bytes) -> None: ...


def _fail(message: str):
    raise OffsiteError(message)


def scoped_destination(remote: str, backup_id: str) -> str:
    receipt.timestamp(backup_id)
    if not isinstance(remote,str) or not re.fullmatch(r'[A-Za-z0-9_-]+:[A-Za-z0-9_./-]{1,512}',remote):
        _fail('invalid explicit offsite remote root')
    root=remote.rstrip('/')
    path=root.partition(':')[2].removeprefix('/')
    if any(part in ('','.','..') for part in path.split('/')):
        _fail('unexpected offsite root path')
    return root+'/siem/'+backup_id


def _metadata(files):
    return {name:verify._digest(file,receipt.MAX_ARTIFACT_BYTES if name in receipt.BUNDLE_FILES else receipt.MAX_RECEIPT_BYTES)
            for name,file in files.items()}


def publish_verified_bundle(directory: str, identity: str, backup_id: str,
                            remote: str, transfer: Transfer, *, age_binary: str='age',
                            now: int | None=None, allow_historical: bool=False) -> Publication:
    destination=scoped_destination(remote,backup_id)
    checked=verify.verify_private_bundle(directory,identity,backup_id,age_binary=age_binary,now=now,
                                         allow_historical=allow_historical)
    try:
        with ExitStack() as stack:
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            stack.callback(os.close,fd);verify._owned_private(os.fstat(fd),directory=True)
            local_names=set(os.listdir(fd))
            if local_names not in (set(FILES),set(FILES)|{COMPLETE}):_fail('unexpected local bundle inventory')
            files={name:stack.enter_context(verify._open_private(name,directory_fd=fd)) for name in FILES}
            stable=[verify._fingerprint(os.fstat(f.fileno())) for f in files.values()]
            metadata=_metadata(files)
            # Bind the second opened file set to the earlier authenticated
            # receipt. Checking only a newly opened directory would allow a
            # concurrent replacement to change the artifact being copied.
            files['receipt.json'].seek(0);text=verify._text(files['receipt.json'],receipt.MAX_RECEIPT_BYTES)
            if receipt.sha256_text(text)!=checked.receipt_sha256:
                _fail('trusted receipt changed after authentication')
            # Verify the exact encrypted bytes against the already authenticated
            # receipt metadata and manifest hash, not merely file names.
            obj=json.loads(text)
            if obj.get('backup_id')!=backup_id or obj.get('manifest_sha256')!=checked.receipt.manifest_sha256:
                _fail('trusted receipt identity changed after authentication')
            for name in receipt.BUNDLE_FILES:
                if obj.get('artifacts',{}).get(name)!={'bytes':metadata[name][0],'sha256':metadata[name][1]}:
                    _fail('encrypted bundle changed after authentication')
            marker=receipt.canonical_json({'version':1,'kind':'vault-siem-offsite-complete','backup_id':backup_id,
                                           'files':{name:{'bytes':size,'sha256':digest} for name,(size,digest) in metadata.items()}}).encode()
            marker_hash=hashlib.sha256(marker).hexdigest(); marker_meta=(len(marker),marker_hash)
            if COMPLETE in local_names:
                with verify._open_private(COMPLETE,directory_fd=fd) as f:
                    if f.read(len(marker)+1)!=marker:_fail('existing local completion marker differs')
            remote_names=transfer.list_names(destination)
            if type(remote_names) is not set or not remote_names<=set(FILES)|{COMPLETE}:
                _fail('unexpected offsite bundle inventory')
            if COMPLETE in remote_names and not set(FILES)<=remote_names:
                _fail('remote completion marker exists without full bundle')
            for name in FILES:
                files[name].seek(0)
                transfer.copy_immutable(files[name],destination+'/'+name)
                if transfer.read_digest(destination+'/'+name,max_bytes=metadata[name][0])!=metadata[name]:
                    _fail('offsite encrypted bytes or receipt do not match')
            if stable!=[verify._fingerprint(os.fstat(f.fileno())) for f in files.values()] or _metadata(files)!=metadata:
                _fail('local encrypted bundle changed during publication')
            transfer.write_marker_immutable(destination+'/'+COMPLETE,marker)
            if transfer.read_digest(destination+'/'+COMPLETE,max_bytes=len(marker))!=marker_meta:
                _fail('offsite completion marker readback differs')
            if transfer.list_names(destination)!=set(FILES)|{COMPLETE}:
                _fail('offsite completion inventory is not exact')
            if COMPLETE not in local_names:
                pending=os.open('.COMPLETE.next',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
                with os.fdopen(pending,'wb') as f:f.write(marker);f.flush();os.fsync(f.fileno())
                os.link('.COMPLETE.next',COMPLETE,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
                os.unlink('.COMPLETE.next',dir_fd=fd);os.fsync(fd)
            return Publication(backup_id,len(FILES),marker_hash)
    except (OSError,ValueError) as exc:
        if isinstance(exc,OffsiteError):raise
        raise OffsiteError('offsite publication failed or local bundle changed') from exc
