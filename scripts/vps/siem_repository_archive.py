"""Bounded, streaming validation/canonicalization of native SIEM fs archives.

The archive is data, never an executable or a trust source.  This accepts only
regular files and explicit directories under the single repository root, and
only the layout of a fresh one-snapshot, one-primary-per-index OpenSearch fs
repository.  The snapshot UUID and index count must come from the already
verified manifest.  No archive is extracted here; optional canonical output is
for a fresh private staging directory only.  The caller must wait for this
validator *and* age authentication to finish before registering the repo.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import re
import tarfile
import zlib
from typing import BinaryIO

BLOCK = 512
MAX_FILES = 100_000
MAX_BYTES = 64 * 1024**3
MAX_PADDING = 1024 * 1024
UUID = re.compile(r'[A-Za-z0-9_-]{22}\Z')
GENERATION = re.compile(r'index-(0|[1-9][0-9]{0,9})\Z')
BLOB = re.compile(r'[A-Za-z0-9_-]{1,128}\Z')


class RepositoryArchiveError(ValueError):
    """Sanitized archive validation failure."""


@dataclass(frozen=True)
class ArchiveSummary:
    members: int
    regular_files: int
    data_bytes: int
    index_count: int


def _fail(message: str):
    raise RepositoryArchiveError(message)


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        piece = stream.read(size - len(chunks))
        if not piece:
            _fail('truncated repository tar stream')
        chunks.extend(piece)
    return bytes(chunks)


def _path(info: tarfile.TarInfo) -> tuple[str, ...]:
    name = info.name.removesuffix('/') if info.isdir() else info.name
    if not name or len(name) > 512 or name.startswith('/') or '\\' in name:
        _fail('invalid repository member path')
    parts = tuple(name.split('/'))
    if parts[0] != 'repository' or any(
            not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', p) or p in ('.', '..')
            for p in parts):
        _fail('repository member escapes its scope')
    return parts


def _allowed(parts: tuple[str, ...], directory: bool, uuid: str) -> bool:
    if parts == ('repository',):
        return directory
    if len(parts) == 2:
        name = parts[1]
        if directory:
            return name in ('indices', 'snapshot_shard_paths')
        return (name in ('index.latest', f'meta-{uuid}.dat', f'snap-{uuid}.dat')
                or GENERATION.fullmatch(name) is not None)
    if parts[1] == 'snapshot_shard_paths':
        # The pinned OpenSearch fs repository produces this empty directory.
        # Fail closed on any alternate layout until a fixture is reviewed.
        return False
    if parts[1] != 'indices' or not UUID.fullmatch(parts[2]):
        return False
    if len(parts) == 3:
        return directory
    if len(parts) == 4:
        return (parts[3] == '0') if directory else bool(
            re.fullmatch(r'meta-(?:[A-Za-z0-9_-]{20}|[A-Za-z0-9_-]{22})\.dat', parts[3]))
    if len(parts) == 5 and not directory and parts[3] == '0':
        name = parts[4]
        return (name == f'snap-{uuid}.dat' or
                re.fullmatch(r'index-[A-Za-z0-9_-]{22}', name) is not None or
                (name.startswith('__') and BLOB.fullmatch(name[2:]) is not None))
    return False


def _canonical_header(parts: tuple[str, ...], directory: bool, size: int) -> bytes:
    info = tarfile.TarInfo('/'.join(parts))
    info.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
    info.size = size
    info.mode = 0o700 if directory else 0o600
    info.uid = info.gid = 1000
    info.mtime = 0
    return info.tobuf(format=tarfile.USTAR_FORMAT, encoding='ascii', errors='strict')


def validate_repository(source: BinaryIO, *, snapshot_uuid: str, index_count: int,
                        canonical: BinaryIO | None = None,
                        max_bytes: int = MAX_BYTES) -> ArchiveSummary:
    """Validate complete gzip/tar, optionally stream a clean uncompressed tar.

    ``max_bytes`` bounds cumulative file payload, not compressed source size.
    Caller must independently check the ciphertext size/digest and age exit.
    Output is provisional until the function returns successfully. No input
    ownership/mode/pax header or links are copied into the canonical archive.
    """
    if not isinstance(snapshot_uuid, str) or not UUID.fullmatch(snapshot_uuid):
        _fail('invalid expected snapshot UUID')
    if type(index_count) is not int or not 1 <= index_count <= 40:
        _fail('invalid expected index count')
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_BYTES:
        _fail('invalid repository byte bound')
    seen: dict[tuple[str, ...], bool] = {}
    count = files = total = 0
    try:
        with gzip.GzipFile(fileobj=source, mode='rb') as stream:
            while True:
                header = _read_exact(stream, BLOCK)
                if header == bytes(BLOCK):
                    if _read_exact(stream, BLOCK) != bytes(BLOCK):
                        _fail('invalid repository tar end marker')
                    break
                # Reject GNU/PAX sparse, extended names and special entries;
                # frombuf parses only this one header, not extension streams.
                if header[257:265] not in (b'ustar\x0000', b'ustar  \x00'):
                    _fail('unsupported repository tar header')
                info = tarfile.TarInfo.frombuf(header, 'ascii', 'strict')
                if info.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
                    _fail('unsupported repository member type')
                directory = info.isdir()
                if info.linkname or info.size < 0 or (directory and info.size != 0):
                    _fail('invalid repository member metadata')
                parts = _path(info)
                if parts in seen or (len(parts) > 1 and seen.get(parts[:-1]) is not True):
                    _fail('duplicate or orphan repository member')
                if not _allowed(parts, directory, snapshot_uuid):
                    _fail('repository member is outside the reviewed layout')
                count += 1
                if count > MAX_FILES:
                    _fail('repository member count exceeds bound')
                seen[parts] = directory
                if not directory:
                    files += 1
                    total += info.size
                    if total > max_bytes:
                        _fail('repository payload exceeds byte bound')
                if canonical is not None:
                    canonical.write(_canonical_header(parts, directory, info.size))
                remaining = info.size
                while remaining:
                    data = _read_exact(stream, min(1024 * 1024, remaining))
                    if canonical is not None:
                        canonical.write(data)
                    remaining -= len(data)
                pad = (-info.size) % BLOCK
                if pad and _read_exact(stream, pad) != bytes(pad):
                    _fail('nonzero repository tar member padding')
                if canonical is not None and pad:
                    canonical.write(bytes(pad))
            # Read through gzip EOF to validate CRC/length and reject hidden
            # concatenated tar entries or an excessive all-zero suffix.
            suffix = 0
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                suffix += len(chunk)
                if suffix > MAX_PADDING or any(chunk):
                    _fail('unexpected data after repository tar end')
    except RepositoryArchiveError:
        raise
    except (OSError, EOFError, ValueError, UnicodeError, tarfile.TarError, zlib.error) as exc:
        raise RepositoryArchiveError('invalid or corrupted repository archive') from exc
    root = ('repository',)
    indices = root + ('indices',)
    required = (root, indices, root + ('index.latest',),
                root + (f'meta-{snapshot_uuid}.dat',), root + (f'snap-{snapshot_uuid}.dat',))
    if any(p not in seen for p in required):
        _fail('repository is missing required native metadata')
    if sum(1 for p in seen if len(p) == 2 and GENERATION.fullmatch(p[1])) != 1:
        _fail('repository must contain one index generation')
    members = [p for p, is_dir in seen.items() if is_dir and len(p) == 3 and p[:2] == indices]
    if len(members) != index_count:
        _fail('repository index count does not match verified manifest')
    for index in members:
        if (index + ('0',) not in seen or index + ('0', f'snap-{snapshot_uuid}.dat') not in seen
                or not any(p[:3] == index and len(p) == 4 and p[-1].startswith('meta-') for p in seen)
                or not any(p[:4] == index + ('0',) and len(p) == 5 and p[-1].startswith('index-') for p in seen)):
            _fail('repository index is missing reviewed shard metadata')
    if canonical is not None:
        canonical.write(bytes(BLOCK * 2))
    return ArchiveSummary(count, files, total, len(members))
