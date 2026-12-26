"""Off-host streaming creation and authentication of a native SIEM bundle.

A caller supplies an already verified SnapshotCapture plus one bounded exporter
for that exact private repository. No Kubernetes discovery, network, production
configuration or archive extraction happens in this module. The age identity
stays on the trusted operator host. An incomplete operation never publishes a
receipt; its encrypted files may be retained for explicit diagnosis.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
import os
import re
import subprocess
import threading
import time
from typing import Callable

MIN_FREE_BYTES = 512 * 1024**2

from scripts.vps import siem_backup_receipt as receipt
from scripts.vps import siem_bundle_verify as verify
from scripts.vps import siem_repository_archive as repository
from scripts.vps import siem_snapshot_api as snapshot


class CaptureError(ValueError):
    """Sanitized encrypted export failure."""


@dataclass(frozen=True)
class CaptureResult:
    backup_id: str
    archive: repository.ArchiveSummary
    receipt_sha256: str


def _fail(message: str):
    raise CaptureError(message)


def _create_file(root_fd: int, name: str):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=root_fd)
    return os.fdopen(fd, 'wb')


def _finish_processes(processes: list[subprocess.Popen], success: bool) -> None:
    if not success:
        for p in processes:
            if p.poll() is None:
                p.kill()
    for p in processes:
        try:
            p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            _fail('encrypted export process did not finish')


def _encrypt_manifest(root_fd: int, text: str, recipient: str, age_binary: str) -> None:
    with _create_file(root_fd, 'siem-manifest.json.age') as output:
        p = subprocess.run([age_binary, '-r', recipient], input=text.encode('utf-8'),
                           stdout=output, stderr=subprocess.DEVNULL, timeout=30,
                           start_new_session=True)
        if p.returncode != 0:
            _fail('manifest encryption failed')
        output.flush()
        os.fsync(output.fileno())


def _encrypt_repository(root_fd: int, capture: snapshot.SnapshotCapture, recipient: str,
                        age_binary: str, exporter: Callable[[str], subprocess.Popen]) -> None:
    # The exporter is a trusted caller-owned fixed command. Only the exact
    # already validated repository location is ever supplied to it.
    processes: list[subprocess.Popen] = []
    timer: threading.Timer | None = None
    success = False
    try:
        with _create_file(root_fd, 'siem-repository.tar.gz.age') as output:
            producer = exporter(capture.repository_location)
            processes.append(producer)
            if producer.stdout is None:
                _fail('repository exporter must provide a bounded stdout stream')
            consumer = subprocess.Popen([age_binary, '-r', recipient], stdin=producer.stdout,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        start_new_session=True)
            processes.append(consumer)
            producer.stdout.close()
            def kill_all():
                for process in processes:
                    if process.poll() is None:
                        process.kill()
            timer = threading.Timer(receipt.MAX_BACKUP_SECONDS, kill_all)
            timer.daemon = True
            timer.start()
            # Bound actual ciphertext before writing it, rather than only
            # discovering oversize after a possibly disk-filling export.
            stat = os.fstatvfs(root_fd)
            bound = min(receipt.MAX_ARTIFACT_BYTES, stat.f_bavail * stat.f_frsize - MIN_FREE_BYTES)
            if bound <= 0:
                _fail('insufficient free space for encrypted repository reserve')
            written = 0
            while True:
                chunk = consumer.stdout.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                stat = os.fstatvfs(root_fd)
                if written > bound or stat.f_bavail * stat.f_frsize < MIN_FREE_BYTES + len(chunk):
                    _fail('encrypted repository exceeds capacity or free-space reserve')
                output.write(chunk)
            consumer.stdout.close()
            if written == 0:
                _fail('empty encrypted repository stream')
            age_status = consumer.wait()
            if age_status != 0:
                _fail('repository encryption failed')
            if producer.wait(timeout=30) != 0:
                _fail('repository export failed even though age exited successfully')
            output.flush()
            os.fsync(output.fileno())
            success = True
    finally:
        if timer is not None:
            timer.cancel()
        for process in processes:
            if process.stdout is not None and not process.stdout.closed:
                process.stdout.close()
        _finish_processes(processes, success)


def _authenticate(root_fd: int, text: str, identity_path: str, age_binary: str,
                  expected_uuid: str, index_count: int):
    with ExitStack() as stack:
        key = stack.enter_context(verify._open_private(identity_path))
        if not 1 <= os.fstat(key.fileno()).st_size <= 1024 * 1024:
            _fail('age identity exceeds its size bound')
        manifest = stack.enter_context(verify._open_private('siem-manifest.json.age', directory_fd=root_fd))
        archive = stack.enter_context(verify._open_private('siem-repository.tar.gz.age', directory_fd=root_fd))
        files = [key, manifest, archive]
        fingerprints = [verify._fingerprint(os.fstat(f.fileno())) for f in files]
        meta = {name: verify._digest(f, receipt.MAX_ARTIFACT_BYTES)
                for name, f in zip(receipt.BUNDLE_FILES, (manifest, archive), strict=True)}
        p, timer = verify._age(manifest, key, age_binary)
        ok = False
        try:
            observed = verify._text(p.stdout, receipt.MAX_MANIFEST_BYTES)
            if observed != text:
                _fail('decrypted manifest differs from the verified native API receipt')
            ok = True
        finally:
            verify._finish(p, timer, success=ok)
        p, timer = verify._age(archive, key, age_binary)
        ok = False
        try:
            summary = repository.validate_repository(p.stdout, snapshot_uuid=expected_uuid,
                                                     index_count=index_count)
            ok = True
        finally:
            verify._finish(p, timer, success=ok)
        if fingerprints != [verify._fingerprint(os.fstat(f.fileno())) for f in files]:
            _fail('private bundle changed during authentication')
        return meta, summary


def export_verified_bundle(capture: snapshot.SnapshotCapture, backup_id: str,
                           directory: str, recipient: str, identity_path: str,
                           exporter: Callable[[str], subprocess.Popen], *,
                           age_binary: str = 'age', now: int | None = None,
                           verify_source: Callable[[], None] | None = None) -> CaptureResult:
    """Create a fresh bundle, authenticate real ciphertext and publish receipt.

    ``directory`` is the already-existing private operator backup root. A new
    exact backup-ID subdirectory is created; reusing an existing ID is refused.
    Receipt is written last with exclusive creation, after both age exits and
    strict archive validation. This is local off-host evidence; immutable
    copying to the configured remote and verified readback remain separate.
    """
    if not isinstance(recipient, str) or not re.fullmatch(r'age1[0-9a-z]{58}', recipient):
        _fail('expected one explicit X25519 age recipient')
    m = receipt.validate_manifest(capture.manifest, expected_backup_id=backup_id)
    if capture.index_count != len(m['snapshot']['indices']) or capture.repository_location != m['repository']['location']:
        _fail('capture evidence does not match manifest')
    try:
        with ExitStack() as stack:
            parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            stack.callback(os.close, parent)
            verify._owned_private(os.fstat(parent), directory=True)
            # Validate operator identity before creating output or exporting.
            key = stack.enter_context(verify._open_private(identity_path))
            if not 1 <= os.fstat(key.fileno()).st_size <= 1024 * 1024:
                _fail('age identity exceeds its size bound')
            os.mkdir(backup_id, mode=0o700, dir_fd=parent)
            root = os.open(backup_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                           dir_fd=parent)
            stack.callback(os.close, root)
            verify._owned_private(os.fstat(root), directory=True)
            _encrypt_manifest(root, capture.manifest, recipient, age_binary)
            _encrypt_repository(root, capture, recipient, age_binary, exporter)
            meta, summary = _authenticate(root, capture.manifest, identity_path, age_binary,
                                          m['snapshot']['uuid'], capture.index_count)
            if verify_source is not None:
                verify_source()
            checked_at = int(time.time()) if now is None else now
            text = receipt.build_receipt(capture.manifest, meta, checked_at)
            receipt.verify_receipt(capture.manifest, text, meta, backup_id, now=checked_at)
            # Receipt publication is atomic within this freshly created private
            # directory. Never expose a partially written receipt.json.
            with _create_file(root, 'receipt.pending') as output:
                output.write(text.encode('utf-8'))
                output.flush()
                os.fsync(output.fileno())
            os.link('receipt.pending', 'receipt.json', src_dir_fd=root, dst_dir_fd=root,
                    follow_symlinks=False)
            os.unlink('receipt.pending', dir_fd=root)
            os.fsync(root)
            os.fsync(parent)
            return CaptureResult(backup_id, summary, receipt.sha256_text(text))
    except (OSError, EOFError, subprocess.SubprocessError) as exc:
        raise CaptureError('could not safely create or authenticate private SIEM bundle') from exc
