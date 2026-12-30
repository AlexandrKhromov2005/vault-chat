"""Off-host preflight for an encrypted native SIEM snapshot bundle.

Only an explicitly supplied private local directory and age identity are
read. This does not connect to Kubernetes/OpenSearch, write a receipt or
extract any plaintext. The receipt must come from trusted operator storage;
a digest is not a signature. Inspect the returned evidence before staging.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import os
import stat
import subprocess
import time
import threading
from typing import BinaryIO

from scripts.vps import siem_backup_receipt as receipt
from scripts.vps import siem_repository_archive as repository


class BundleVerificationError(ValueError):
    """Sanitized off-host preflight failure."""


@dataclass(frozen=True)
class VerifiedBundle:
    receipt: receipt.VerifiedSiemBackup
    archive: repository.ArchiveSummary
    receipt_sha256: str


def _fail(message: str):
    raise BundleVerificationError(message)


def _owned_private(info: os.stat_result, *, directory: bool) -> None:
    test = stat.S_ISDIR if directory else stat.S_ISREG
    if not test(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        _fail('bundle and key material must be private and operator-owned')
    if not directory and info.st_nlink != 1:
        _fail('hard-linked bundle or key material is not accepted')


def _fingerprint(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _open_private(path: str, *, directory_fd: int | None = None) -> BinaryIO:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                 dir_fd=directory_fd)
    try:
        _owned_private(os.fstat(fd), directory=False)
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def _digest(file: BinaryIO, max_bytes: int) -> tuple[int, str]:
    info = os.fstat(file.fileno())
    if not 1 <= info.st_size <= max_bytes:
        _fail('encrypted bundle file is empty or outside its size bound')
    file.seek(0)
    size = 0
    h = hashlib.sha256()
    while True:
        chunk = file.read(1024 * 1024)
        if not chunk:
            break
        size += len(chunk)
        if size > max_bytes:
            _fail('encrypted bundle file exceeds its size bound')
        h.update(chunk)
    if size != info.st_size or _fingerprint(os.fstat(file.fileno())) != _fingerprint(info):
        _fail('encrypted bundle changed during hashing')
    file.seek(0)
    return size, h.hexdigest()


def _text(file: BinaryIO, max_bytes: int) -> str:
    data = file.read(max_bytes + 1)
    if not 1 <= len(data) <= max_bytes:
        _fail('manifest or receipt exceeds its size bound')
    try:
        return data.decode('utf-8', 'strict')
    except UnicodeError:
        _fail('invalid manifest or receipt encoding')


def _age(artifact: BinaryIO, identity: BinaryIO, binary: str):
    artifact.seek(0)
    identity.seek(0)
    fd = identity.fileno()
    proc = subprocess.Popen([binary, '-d', '-i', f'/proc/self/fd/{fd}'],
                            stdin=artifact, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, pass_fds=(fd,), start_new_session=True)
    timer = threading.Timer(receipt.MAX_BACKUP_SECONDS, proc.kill)
    timer.daemon = True
    timer.start()
    return proc, timer


def _finish(proc: subprocess.Popen, timer: threading.Timer, *, success: bool) -> None:
    timer.cancel()
    if not success and proc.poll() is None:
        proc.kill()
    if proc.stdout is not None:
        proc.stdout.close()
    try:
        code = proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        _fail('age did not exit within its completion bound')
    if success and code != 0:
        _fail('age authentication or decryption failed')


def verify_private_bundle(directory: str, identity_path: str, backup_id: str,
                          *, age_binary: str = 'age', now: int | None = None,
                          allow_historical: bool = False) -> VerifiedBundle:
    """Check real ciphertext, trusted receipt and complete decrypted archive.

    All files are opened once with no symlink following and retained until
    the check finishes. Authentication is not inferred from a successfully
    parsed partial stream: both age processes must exit zero.
    """
    receipt.timestamp(backup_id)
    try:
        with ExitStack() as stack:
            root_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            stack.callback(os.close, root_fd)
            _owned_private(os.fstat(root_fd), directory=True)
            key = stack.enter_context(_open_private(identity_path))
            if not 1 <= os.fstat(key.fileno()).st_size <= 1024 * 1024:
                _fail('age identity exceeds its size bound')
            trusted_receipt = stack.enter_context(_open_private('receipt.json', directory_fd=root_fd))
            artifacts = {name: stack.enter_context(_open_private(name, directory_fd=root_fd))
                         for name in receipt.BUNDLE_FILES}
            watched = [key, trusted_receipt, *artifacts.values()]
            fingerprints = [_fingerprint(os.fstat(f.fileno())) for f in watched]
            metadata = {name: _digest(file, receipt.MAX_ARTIFACT_BYTES)
                        for name, file in artifacts.items()}
            trusted_text = _text(trusted_receipt, receipt.MAX_RECEIPT_BYTES)
            p, timer = _age(artifacts['siem-manifest.json.age'], key, age_binary)
            ok = False
            try:
                manifest = _text(p.stdout, receipt.MAX_MANIFEST_BYTES)
                ok = True
            finally:
                _finish(p, timer, success=ok)
            checked = receipt.verify_receipt(manifest, trusted_text, metadata, backup_id,
                                             now=int(time.time()) if now is None else now,
                                             allow_historical=allow_historical)
            p, timer = _age(artifacts['siem-repository.tar.gz.age'], key, age_binary)
            ok = False
            try:
                archive = repository.validate_repository(p.stdout, snapshot_uuid=checked.snapshot_uuid,
                                                         index_count=len(checked.indices))
                ok = True
            finally:
                _finish(p, timer, success=ok)
            if fingerprints != [_fingerprint(os.fstat(f.fileno())) for f in watched]:
                _fail('bundle or key material changed during verification')
            return VerifiedBundle(checked, archive,receipt.sha256_text(trusted_text))
    except (OSError, EOFError, subprocess.SubprocessError) as exc:
        raise BundleVerificationError('could not safely open or authenticate the private bundle') from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', required=True)
    parser.add_argument('--identity', required=True)
    parser.add_argument('--backup-id', required=True)
    parser.add_argument('--historical', action='store_true')
    parser.add_argument('--age-binary', default='age')
    args = parser.parse_args()
    try:
        result = verify_private_bundle(args.directory, args.identity, args.backup_id,
                                       age_binary=args.age_binary, allow_historical=args.historical)
    except (BundleVerificationError, receipt.SiemBackupReceiptError, repository.RepositoryArchiveError) as exc:
        print(f'SIEM bundle verification refused: {exc}', file=__import__('sys').stderr)
        return 1
    print(f'SIEM bundle verified: {result.archive.index_count} indices, '
          f'{result.archive.regular_files} files, {result.archive.data_bytes} bytes')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
