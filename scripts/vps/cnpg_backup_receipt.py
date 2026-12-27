"""Off-host authentication of a complete encrypted backup for CNPG activation.

Run authenticate on the trusted off-host computer with its existing age identity.
Only a sanitized receipt (not the identity or decrypted content) crosses back
to the VPS. The VPS checks the exact ciphertext, manifest and freshness before
activation. This is a trusted-operator receipt, not a stand-alone cryptographic
signature. It never writes plaintext or restores any records.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import time
from datetime import datetime, timezone

from scripts.vps import archive
from scripts.vps.cnpg_activation import BackupReceipt

FILES = tuple(sorted(('auth.dump.age', 'chat.dump.age', 'media.dump.age', 'calls.dump.age',
                      'config.tar.gz.age', 'media-objects.tar.gz.age')))
MANIFEST_FILES = frozenset((*FILES, 'images.txt'))
KEYS = frozenset(('version', 'backup_id', 'verified_at', 'manifest_sha256', 'archive_bytes',
                  'authenticated_files', 'cnpg_active', 'plaintext_sha256'))
PLAINTEXT_FILES = frozenset({name.removesuffix('.age') for name in FILES} | {'images.txt'})
MAX_RECEIPT_BYTES = 4096
MAX_FRESH_AGE = 3600
MAX_CLOCK_SKEW = 120
SHA = re.compile(r'[0-9a-f]{64}\Z')
STAMP = re.compile(r'[0-9]{8}T[0-9]{6}Z\Z')
TAG = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z')
MAX_ENV_BYTES = 65536
APPLICATION_IMAGES = ('auth', 'chat', 'media', 'calls', 'gateway', 'minio')


class BackupReceiptError(RuntimeError):
    """Sanitized backup authentication error."""


def fail(message):
    raise BackupReceiptError(message)


def timestamp(backup_id):
    if not isinstance(backup_id, str) or not STAMP.fullmatch(backup_id):
        fail('invalid backup directory identity')
    try:
        return int(datetime.strptime(backup_id, '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        fail('invalid backup directory timestamp')


def regular(path: Path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        fail('backup artifact is not a single-link regular file')
    return info


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def ciphertext_manifest(root):
    root = Path(root)
    timestamp(root.name)
    mode = root.lstat().st_mode
    if not stat.S_ISDIR(mode) or mode & 0o022:
        fail('backup directory is not safely owned')
    complete = root/'COMPLETE'
    if regular(complete).st_size > 16 or complete.read_text().strip() != '2':
        fail('backup must be complete encrypted format 2')
    sums = root/'SHA256SUMS'
    if regular(sums).st_size > 8192:
        fail('backup checksum manifest exceeds safe bound')
    entries = {}
    for line in sums.read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([a-z.-]+)', line)
        if not match or match[2] not in MANIFEST_FILES or match[2] in entries:
            fail('invalid encrypted backup checksum manifest')
        entries[match[2]] = match[1]
    if set(entries) != MANIFEST_FILES:
        fail('all four databases, attachments, configuration and images are required')
    sizes = 0
    for name, expected in entries.items():
        path = root/name
        info = regular(path)
        if info.st_size <= 0 or digest(path) != expected:
            fail('encrypted backup artifact does not match checksum manifest')
        if name in FILES:
            sizes += info.st_size
    return digest(sums), sizes


def _safe_members(src, config=False):
    """Validate tar member types/paths and inspect only the non-secret marker."""
    seen = set(); marker = None; app_tag = None
    with tarfile.open(fileobj=src, mode='r|gz') as tar:
        for member in tar:
            p = PurePosixPath(member.name)
            if p.is_absolute() or '..' in p.parts or not (member.isfile() or member.isdir()):
                fail('unsafe encrypted tar archive member')
            key = p.as_posix()
            if key in seen:
                fail('duplicate encrypted tar archive member')
            seen.add(key)
            if config:
                if key not in archive.CONFIG_FILES and p.parts[:1] != ('secrets',):
                    fail('unexpected configuration archive path')
                if key in archive.CONFIG_FILES and not member.isfile():
                    fail('configuration member is not a regular file')
                if key == '.env.vps' and member.size <= MAX_ENV_BYTES:
                    with tar.extractfile(member) as content:
                        # Read only a bounded configuration member in memory;
                        # retain the public image selector, not credentials.
                        text = content.read(MAX_ENV_BYTES+1).decode('utf-8')
                        tags = [line.partition('=')[2] for line in text.splitlines()
                                if line.startswith('VAULT_IMAGE_TAG=')]
                        if len(tags) == 1 and TAG.fullmatch(tags[0]):
                            app_tag = tags[0]
                if key == '.env.nats_ha':
                    fail('NATS HA backup requires verified JetStream backup/restore support')
                if key == '.env.cnpg':
                    if (member.uid != 0 or member.gid != 0 or stat.S_IMODE(member.mode) != 0o600
                            or member.size > archive.MAX_CNPG_MARKER_BYTES):
                        fail('invalid active CNPG marker archive metadata')
                    with tar.extractfile(member) as content:
                        marker = archive.parse_cnpg_marker(content.read(archive.MAX_CNPG_MARKER_BYTES+1).decode())
    # The existing format intentionally does not archive .env.cluster: a fresh
    # installation selects its own runtime. The live K3s marker is separately
    # verified on the activation host.
    if config and not {'.env.vps', 'secrets', 'deployments/docker-compose.vps.yml'}.issubset(seen):
        fail('configuration archive is missing required deployment files')
    if config:
        preview = archive.PREVIEW_MEMBERS & seen
        if preview and preview != archive.PREVIEW_MEMBERS:
            fail('incomplete preview backup configuration')
    if marker and app_tag is None:
        fail('active CNPG backup has no unique valid application image selector')
    return marker, app_tag


def require_cnpg_images(marker, app_tag, image_inventory):
    if not marker:
        return
    if not isinstance(app_tag, str) or not TAG.fullmatch(app_tag):
        fail('active CNPG backup has no valid application image selector')
    images = {line.removeprefix('docker.io/') for line in image_inventory.splitlines()}
    if not set(marker).issubset(images):
        fail('active CNPG backup image references are missing')
    if not {f'vault-chat/{app}:{app_tag}' for app in APPLICATION_IMAGES}.issubset(images):
        fail('active CNPG backup application image references are incomplete')


def authenticate(root, identity, *, age='age', now=None, allow_historical=False):
    """Fully authenticate all six age objects, then inspect formats in memory."""
    root, identity = Path(root), Path(identity)
    fresh = int(time.time() if now is None else now)
    if type(allow_historical) is not bool or timestamp(root.name) - fresh > MAX_CLOCK_SKEW:
        fail('invalid backup authentication time')
    if not allow_historical and fresh - timestamp(root.name) > MAX_FRESH_AGE:
        fail('backup timestamp is not fresh')
    manifest, sizes = ciphertext_manifest(root)
    if not stat.S_ISREG(identity.lstat().st_mode) or identity.stat().st_mode & 0o077:
        fail('age identity must be a private regular local file')
    marker = None; app_tag = None
    plaintext = {'images.txt': digest(root/'images.txt')}
    try:
        for name in FILES:
            args = [age, '--decrypt', '--identity', str(identity), str(root/name)]
            # Verify the full ciphertext, even if a format reader stops early.
            # Hash authenticated plaintext without persisting it. The fresh
            # recovery target can verify its private decrypted copy against
            # this same trusted off-host receipt.
            h=hashlib.sha256()
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as src:
                try:
                    for part in iter(lambda: src.stdout.read(1024*1024), b''):
                        h.update(part)
                    if src.wait(timeout=60):
                        fail('full age authentication failed')
                finally:
                    src.stdout.close()
                    if src.poll() is None:src.kill();src.wait()
            plaintext[name.removesuffix('.age')]=h.hexdigest()
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as src:
                try:
                    if name.endswith('.dump.age'):
                        if src.stdout.read(5) != b'PGDMP':
                            fail('database backup is not PostgreSQL custom format')
                    else:
                        result = _safe_members(src.stdout, config=name == 'config.tar.gz.age')
                        if name == 'config.tar.gz.age':
                            marker, app_tag = result
                    # Drain without ever materializing the rest of the plaintext.
                    for _ in iter(lambda: src.stdout.read(1024*1024), b''):
                        pass
                    if src.wait(timeout=60):
                        fail('encrypted archive stream failed')
                finally:
                    src.stdout.close()
                    if src.poll() is None:
                        src.kill(); src.wait()
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError, tarfile.TarError):
        fail('backup authentication or format verification failed')
    require_cnpg_images(marker, app_tag, (root/'images.txt').read_text())
    if ciphertext_manifest(root) != (manifest, sizes):
        fail('encrypted backup changed during authentication')
    return {'version': 1, 'backup_id': root.name, 'verified_at': fresh,
            'manifest_sha256': manifest, 'archive_bytes': sizes,
            'authenticated_files': list(FILES), 'cnpg_active': bool(marker),
            'plaintext_sha256': plaintext}


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            fail('duplicate receipt key')
        out[key] = value
    return out


def _parse_receipt(root, receipt_text):
    """Validate the common schema and the exact set of authenticated files."""
    try:
        if not isinstance(receipt_text, str) or len(receipt_text.encode()) > MAX_RECEIPT_BYTES:
            fail('invalid backup receipt length')
        obj = json.loads(receipt_text, object_pairs_hook=_pairs)
    except (ValueError, UnicodeError):
        fail('invalid backup receipt')
    if not isinstance(obj, dict) or set(obj) != KEYS or type(obj['version']) is not int or obj['version'] != 1:
        fail('invalid backup receipt schema')
    root = Path(root)
    if obj['backup_id'] != root.name or not isinstance(obj['manifest_sha256'], str) or not SHA.fullmatch(obj['manifest_sha256']):
        fail('receipt does not match backup identity')
    if obj['authenticated_files'] != list(FILES) or type(obj['archive_bytes']) is not int or obj['archive_bytes'] <= 0:
        fail('receipt does not authenticate all six encrypted artifacts')
    plaintext=obj['plaintext_sha256']
    if (not isinstance(plaintext,dict) or set(plaintext)!=PLAINTEXT_FILES
            or any(not isinstance(value,str) or not SHA.fullmatch(value) for value in plaintext.values())):
        fail('receipt does not bind all authenticated plaintext file hashes')
    if type(obj['cnpg_active']) is not bool:
        fail('invalid backup profile kind')
    return obj


def verify_receipt(root, receipt_text, operation_id, *, now=None, require_legacy=True):
    """Revalidate ciphertext and exact trusted off-host proof before cutover."""
    root=Path(root)
    obj=_parse_receipt(root,receipt_text)
    if require_legacy and obj['cnpg_active']:
        fail('expected pre-activation legacy K3s source backup')
    current = int(time.time() if now is None else now)
    verified = obj['verified_at']; begun = timestamp(root.name)
    if (type(verified) is not int or verified < begun-MAX_CLOCK_SKEW or current-verified > MAX_FRESH_AGE
            or verified-current > MAX_CLOCK_SKEW or current-begun > MAX_FRESH_AGE or begun-current > MAX_CLOCK_SKEW):
        fail('backup and authentication receipt must both be fresh')
    if ciphertext_manifest(root) != (obj['manifest_sha256'], obj['archive_bytes']):
        fail('actual ciphertext no longer matches authenticated off-host receipt')
    return BackupReceipt(operation_id=operation_id, archive_sha256=obj['manifest_sha256'],
                         archive_bytes=obj['archive_bytes'])


def verify_plaintext_receipt(root,receipt_text,*,now=None):
    """Bind an already decrypted fresh-host copy to a trusted age authentication.

    Disaster recovery intentionally allows an older backup, but never a future
    or malformed authentication record. Activation retains its stricter age.
    """
    root=Path(root)
    obj=_parse_receipt(root,receipt_text)
    current=int(time.time() if now is None else now)
    verified=obj['verified_at'];begun=timestamp(root.name)
    if (not obj['cnpg_active'] or type(verified) is not int or verified<begun-MAX_CLOCK_SKEW
            or verified-current>MAX_CLOCK_SKEW or begun-current>MAX_CLOCK_SKEW):
        fail('expected authenticated CNPG active recovery receipt')
    for name,value in obj['plaintext_sha256'].items():
        if digest(root/name)!=value:
            fail('decrypted recovery file does not match authenticated off-host plaintext hash')
    return obj


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('backup_directory', type=Path)
    parser.add_argument('identity', type=Path)
    parser.add_argument('--recovery',action='store_true',help='authenticate a historical backup for disaster recovery, not activation')
    args = parser.parse_args()
    print(json.dumps(authenticate(args.backup_directory,args.identity,allow_historical=args.recovery),sort_keys=True))


if __name__ == '__main__':
    main()
