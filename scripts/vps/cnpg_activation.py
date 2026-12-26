"""Source-only guarded activation coordinator for the four CNPG clusters.

This module is the narrow orchestrator behind the reviewed CNPG profiles.  It
does not install anything, call Kubernetes, run SQL, execute a shell, read
credentials or perform live activation by itself.  A caller that already holds
the exclusive VPS operation lock injects typed verification callbacks; each
callback must either raise on failure or return the exact sanitized receipt
class below.  Plain ``True`` or dict success values are rejected.

The durable boundary is the root-owned ``.env.cnpg-transition`` journal:

* created with ``O_CREAT|O_EXCL|O_NOFOLLOW`` at mode 0600, fsynced with its
  directory, and updated by phase at the same verified inode identity;
* contains only the schema version, operation ID, phase and the five fixed
  stage-only profile pins, never credentials or callback output;
* any existing, stale, malformed or unsafe pending journal blocks legacy boot
  through :func:`require_legacy_boot_allowed`.

Before the marker boundary a failure is compensated only by the explicit
verified ``rollback`` callback proving the old PVCs are retained and the old
application is ready; only then is the exact owned pending journal removed by
identity.  Once the durable ``marker-pending`` boundary is reached, or the
active ``.env.cnpg`` marker is present or ambiguous, no automatic rollback,
fallback or active/pending removal is ever performed.  The active marker is
published atomically without overwrite and the journal is removed only after
post-marker application, edge and monitoring verification succeeds.

Caller integration (future, not changed here): invoke this coordinator under
the existing exclusive operation lock, and call
:func:`require_legacy_boot_allowed` at the start of ordinary legacy
``up``/``restart`` so any pending or active state fails closed.  There is no
automatic replay of an interrupted journal.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Callable

_REPO_ROOT = Path(__file__).resolve().parents[2]
if __package__ in (None, '') and str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.vps import cnpg_active_profile as active
from scripts.vps import cnpg_four_profile as profiles

ROOT = active.ROOT
JOURNAL_NAME = '.env.cnpg-transition'
MARKER_TEMP_PREFIX = '.env.cnpg-transition-marker.'
SCHEMA_VERSION = 1
JOURNAL_MODE = 0o600
JOURNAL_UID = 0
MAX_JOURNAL_BYTES = 4096
MAX_MARKER_BYTES = active.MAX_MARKER_BYTES
MAX_ROOT_BYTES = 4096
DOMAINS = profiles.DOMAINS
CLUSTER_NAMES = tuple(profile.base for profile in profiles.domain_profiles())
OPERATOR_NAMESPACE = 'cnpg-system'
INSTANCE_COUNT = profiles.INSTANCES

PHASES = (
    'preflight',
    'operator',
    'backup',
    'freeze-gateway',
    'freeze-writers',
    'capture',
    'restore',
    'fence',
    'marker-pending',
    'active',
    'postmarker-failed',
)
EXACT_JOURNAL_KEYS = frozenset({
    'version',
    'operation_id',
    'phase',
    'postgres_image',
    'operator_image',
    'storage_profile',
    'nats_profile',
})
ACTIVATION_PERFORMED = False
STATUS = 'source-only guarded CNPG activation coordinator; callbacks required'
LIMITATIONS = (
    'no live Kubernetes, SSH, SQL, network or credential execution is bundled',
    'callbacks must run under the existing exclusive VPS operation lock',
    'cluster.py legacy up/restart integration remains future reviewed work',
    'no automatic replay, fallback or post-marker rollback is implemented',
    'SIEM remains unchanged and NATS remains standalone',
)
INTEGRATION_POINTS = (
    'call activate_cnpg under the existing exclusive operation lock',
    'call require_legacy_boot_allowed before ordinary legacy up/restart',
    'supply explicit callbacks returning the typed receipt objects below',
)

_OPERATION_ID_RE = re.compile(r'[a-f0-9]{32}\Z')
_SHA256_RE = re.compile(r'[0-9a-f]{64}\Z')
_TOKEN_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z')
_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)


class CnpgActivationError(RuntimeError):
    """Activation, callback proof or durable state is unsafe or invalid."""


CNPGActivationError = CnpgActivationError


def _fail(message: str) -> None:
    raise CnpgActivationError(message)


def _require_operation_id(value: Any, label: str = 'operation_id') -> str:
    if not isinstance(value, str) or not _OPERATION_ID_RE.fullmatch(value):
        _fail(f'{label} must be 32 lowercase hexadecimal characters')
    return value


def _require_text(value: Any, label: str, limit: int = 256) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > limit
        or value != value.strip()
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        _fail(f'{label} must be a bounded non-empty string')
    return value


def _require_token(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _TOKEN_RE.fullmatch(value):
        _fail(f'{label} must be a bounded sanitized identifier')
    return value


def _require_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        _fail(f'{label} must be 64 lowercase hexadecimal characters')
    return value


def _require_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        _fail(f'{label} must be an integer >= {minimum}')
    return value


def _require_domains(value: Any, label: str) -> tuple[str, ...]:
    if not isinstance(value, tuple) or value != DOMAINS:
        _fail(f'{label} must cover all four fixed domains exactly')
    return value


def _require_domain(value: Any, label: str) -> str:
    if not isinstance(value, str) or value not in DOMAINS:
        _fail(f'{label} must be one fixed CNPG domain')
    return value


def _require_domain_sequence(value: Any, item_cls: type, label: str) -> tuple[Any, ...]:
    if not isinstance(value, tuple) or len(value) != len(DOMAINS):
        _fail(f'{label} must contain exactly four fixed domain proofs')
    if any(not isinstance(item, item_cls) for item in value):
        _fail(f'{label} contains an invalid domain proof')
    if tuple(item.domain for item in value) != DOMAINS:
        _fail(f'{label} must cover all four fixed domains in order')
    return value


def _validated_profile(profile: Any) -> active.CnpgActiveProfile:
    if not isinstance(profile, active.CnpgActiveProfile):
        _fail('an explicit validated stage-only CNPG profile is required')
    try:
        validated = active.CnpgActiveProfile(
            version=profile.version,
            postgres_image=profile.postgres_image,
            operator_image=profile.operator_image,
            storage_profile=profile.storage_profile,
            nats_profile=profile.nats_profile,
            domains=profile.domains,
            active_marker=profile.active_marker,
            source=profile.source,
        )
        parsed = active.parse_stage_only_profile(
            postgres_image=validated.postgres_image,
            operator_image=validated.operator_image,
            storage_profile=validated.storage_profile,
            nats_profile=validated.nats_profile,
        )
    except (active.CnpgActiveProfileError, AttributeError, TypeError, ValueError):
        _fail('CNPG stage-only profile is invalid')
    if (
        not validated.stage_only
        or validated.active_marker
        or validated.source != 'stage-only'
        or validated.version != active.SCHEMA_VERSION
        or validated.domains != DOMAINS
        or parsed.as_dict() != validated.as_dict()
    ):
        _fail('activation requires an explicit validated stage-only CNPG profile')
    return validated


@dataclass(frozen=True)
class PreflightReceipt:
    operation_id: str
    root: str
    target: str = 'pristine'
    domains: tuple[str, ...] = DOMAINS
    serving_app: str = 'untouched'

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        _require_text(self.root, 'preflight root', MAX_ROOT_BYTES)
        if self.target != 'pristine':
            _fail('preflight proof must confirm a pristine target')
        _require_domains(self.domains, 'preflight domains')
        if self.serving_app != 'untouched':
            _fail('preflight proof must confirm the serving app is untouched')


@dataclass(frozen=True)
class OperatorReceipt:
    operation_id: str
    postgres_image: str
    operator_image: str
    operator_namespace: str = OPERATOR_NAMESPACE
    clusters: tuple[str, ...] = CLUSTER_NAMES
    serving_app: str = 'untouched'
    strict_sync: str = 'verified'
    instances: int = INSTANCE_COUNT

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        try:
            active.parse_stage_only_profile(
                postgres_image=self.postgres_image,
                operator_image=self.operator_image,
            )
        except active.CnpgActiveProfileError:
            _fail('operator proof contains an invalid pinned image')
        if self.operator_namespace != OPERATOR_NAMESPACE:
            _fail('operator proof must match the fixed operator namespace')
        if not isinstance(self.clusters, tuple) or self.clusters != CLUSTER_NAMES:
            _fail('operator proof must cover the four exact CNPG clusters')
        if self.serving_app != 'untouched':
            _fail('operator staging must not touch the existing serving app')
        if self.strict_sync != 'verified':
            _fail('operator proof must verify strict synchronous setup')
        if type(self.instances) is not int or self.instances != INSTANCE_COUNT:
            _fail('operator proof must verify three instances per cluster')


@dataclass(frozen=True)
class BackupReceipt:
    operation_id: str
    archive_sha256: str
    archive_bytes: int
    domains: tuple[str, ...] = DOMAINS
    authentication: str = 'verified'
    completeness: str = 'full'

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        _require_sha256(self.archive_sha256, 'backup archive_sha256')
        _require_int(self.archive_bytes, 'backup archive_bytes', minimum=1)
        _require_domains(self.domains, 'backup domains')
        if self.authentication != 'verified':
            _fail('backup proof must confirm authenticated archive')
        if self.completeness != 'full':
            _fail('backup proof must confirm a full archive')


@dataclass(frozen=True)
class GatewayFrozenReceipt:
    operation_id: str
    target: str = 'gateway'
    state: str = 'verified'

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        if self.target != 'gateway':
            _fail('gateway freeze proof must target the gateway')
        if self.state != 'verified':
            _fail('gateway freeze proof must confirm the gateway is frozen')


@dataclass(frozen=True)
class WritersFrozenReceipt:
    operation_id: str
    domains: tuple[str, ...] = DOMAINS
    active_writers: int = 0
    state: str = 'verified'

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        _require_domains(self.domains, 'frozen writer domains')
        if type(self.active_writers) is not int or self.active_writers != 0:
            _fail('writer freeze proof must confirm zero active writers')
        if self.state != 'verified':
            _fail('writer freeze proof must be verified')


@dataclass(frozen=True)
class DomainCapture:
    domain: str
    old_pvc_uid: str
    dump_sha256: str
    fingerprint: str
    sequence: str
    old_pvc_state: str = 'retained'

    def __post_init__(self) -> None:
        _require_domain(self.domain, 'capture domain')
        _require_token(self.old_pvc_uid, 'captured old PVC UID')
        _require_sha256(self.dump_sha256, 'captured dump_sha256')
        _require_sha256(self.fingerprint, 'captured database fingerprint')
        _require_sha256(self.sequence, 'captured database sequence fingerprint')
        if self.old_pvc_state != 'retained':
            _fail('capture proof must confirm the old PVC is retained')


@dataclass(frozen=True)
class CaptureReceipt:
    operation_id: str
    domains: tuple[DomainCapture, ...]

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        _require_domain_sequence(self.domains, DomainCapture, 'capture proofs')
        if len({item.old_pvc_uid for item in self.domains}) != len(DOMAINS):
            _fail('captured old PVC UIDs must be distinct per domain')


@dataclass(frozen=True)
class MemberRestoreProof:
    member: str
    uid: str
    role: str
    fingerprint: str
    sequence: str
    state: str = 'ready'

    def __post_init__(self) -> None:
        _require_token(self.member, 'restored member name')
        _require_token(self.uid, 'restored member UID')
        if self.role not in ('primary', 'replica'):
            _fail('restored member role must be primary or replica')
        _require_sha256(self.fingerprint, 'restored member fingerprint')
        _require_sha256(self.sequence, 'restored member sequence fingerprint')
        if self.state != 'ready':
            _fail('restored member proof must confirm readiness')


@dataclass(frozen=True)
class RestoredDomain:
    domain: str
    postgres_image: str
    members: tuple[MemberRestoreProof, ...]

    def __post_init__(self) -> None:
        _require_domain(self.domain, 'restored domain')
        _require_text(self.postgres_image, 'restored postgres image')
        if not isinstance(self.members, tuple) or len(self.members) != INSTANCE_COUNT:
            _fail('restored domain proof must cover three new members')
        if any(not isinstance(item, MemberRestoreProof) for item in self.members):
            _fail('restored domain proof contains an invalid member')
        if len({item.member for item in self.members}) != INSTANCE_COUNT:
            _fail('restored member names must be distinct')
        if len({item.uid for item in self.members}) != INSTANCE_COUNT:
            _fail('restored member UIDs must be distinct')
        roles = sorted(item.role for item in self.members)
        if roles != ['primary', 'replica', 'replica']:
            _fail('restored domain proof must have one primary and two replicas')


@dataclass(frozen=True)
class RestoreReceipt:
    operation_id: str
    domains: tuple[RestoredDomain, ...]

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        _require_domain_sequence(self.domains, RestoredDomain, 'restore proofs')


@dataclass(frozen=True)
class DomainFenceProof:
    domain: str
    old_pvc_uid: str
    pvc_state: str = 'retained'
    singleton_state: str = 'stopped'
    fenced: str = 'verified'

    def __post_init__(self) -> None:
        _require_domain(self.domain, 'fence domain')
        _require_token(self.old_pvc_uid, 'fence old PVC UID')
        if self.pvc_state != 'retained':
            _fail('fence proof must confirm the old PVC is retained')
        if self.singleton_state != 'stopped':
            _fail('fence proof must confirm the old singleton is stopped')
        if self.fenced != 'verified':
            _fail('fence proof must confirm fencing is verified')


@dataclass(frozen=True)
class FenceReceipt:
    operation_id: str
    domains: tuple[DomainFenceProof, ...]

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        _require_domain_sequence(self.domains, DomainFenceProof, 'fence proofs')


@dataclass(frozen=True)
class ServeReceipt:
    operation_id: str
    domains: tuple[str, ...] = DOMAINS
    authoritative_writes: str = 'started'
    exposed: str = 'verified'

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        _require_domains(self.domains, 'serving domains')
        if self.authoritative_writes != 'started':
            _fail('serve proof must confirm authoritative writes started')
        if self.exposed != 'verified':
            _fail('serve proof must confirm external exposure')


@dataclass(frozen=True)
class VerifyReceipt:
    operation_id: str
    internal: str = 'verified'
    edge: str = 'verified'
    monitoring: str = 'verified'
    domains: tuple[str, ...] = DOMAINS

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        if self.internal != 'verified':
            _fail('application verification must confirm internal readiness')
        if self.edge != 'verified':
            _fail('application verification must confirm edge readiness')
        if self.monitoring != 'verified':
            _fail('application verification must confirm monitoring readiness')
        _require_domains(self.domains, 'verified domains')


@dataclass(frozen=True)
class RollbackDomainProof:
    domain: str
    old_pvc_uid: str
    pvc_state: str = 'retained'
    app_state: str = 'ready'

    def __post_init__(self) -> None:
        _require_domain(self.domain, 'rollback domain')
        _require_token(self.old_pvc_uid, 'rollback old PVC UID')
        if self.pvc_state != 'retained':
            _fail('rollback proof must confirm the old PVC is retained')
        if self.app_state != 'ready':
            _fail('rollback proof must confirm the old app is ready')


@dataclass(frozen=True)
class RollbackReceipt:
    operation_id: str
    domains: tuple[RollbackDomainProof, ...]

    def __post_init__(self) -> None:
        _require_operation_id(self.operation_id)
        _require_domain_sequence(self.domains, RollbackDomainProof, 'rollback proofs')


@dataclass(frozen=True)
class TransitionJournal:
    operation_id: str
    phase: str
    postgres_image: str
    operator_image: str
    storage_profile: str
    nats_profile: str
    version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version != SCHEMA_VERSION:
            _fail('CNPG transition journal version must be 1')
        _require_operation_id(self.operation_id)
        if not isinstance(self.phase, str) or self.phase not in PHASES:
            _fail('CNPG transition journal phase is invalid')
        try:
            active.parse_stage_only_profile(
                postgres_image=self.postgres_image,
                operator_image=self.operator_image,
                storage_profile=self.storage_profile,
                nats_profile=self.nats_profile,
            )
        except active.CnpgActiveProfileError:
            _fail('CNPG transition journal pins are invalid')

    def as_dict(self) -> dict[str, Any]:
        return {
            'version': self.version,
            'operation_id': self.operation_id,
            'phase': self.phase,
            'postgres_image': self.postgres_image,
            'operator_image': self.operator_image,
            'storage_profile': self.storage_profile,
            'nats_profile': self.nats_profile,
        }


def _decode_bounded(raw: Any, label: str, max_bytes: int) -> str:
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            _fail(f'{label} exceeds the size bound')
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            _fail(f'{label} is not valid UTF-8')
    elif isinstance(raw, str):
        try:
            encoded = raw.encode('utf-8')
        except UnicodeEncodeError:
            _fail(f'{label} is not valid text')
        if len(encoded) > max_bytes:
            _fail(f'{label} exceeds the size bound')
        text = raw
    else:
        _fail(f'{label} must be text or bytes')
    if not text.strip():
        _fail(f'{label} is empty')
    if '\x00' in text or '\r' in text:
        _fail(f'{label} contains control characters')
    return text


def _without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail('CNPG transition journal contains a duplicate JSON key')
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    _fail('CNPG transition journal contains a non-finite number')


def parse_transition_journal(raw: Any) -> TransitionJournal:
    """Strictly parse and validate pending journal text or bytes."""
    text = _decode_bounded(raw, 'CNPG transition journal', MAX_JOURNAL_BYTES)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_without_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except CnpgActivationError:
        raise
    except (json.JSONDecodeError, RecursionError, UnicodeError):
        _fail('CNPG transition journal is not valid JSON')
    if not isinstance(parsed, Mapping) or set(parsed) != EXACT_JOURNAL_KEYS:
        _fail('CNPG transition journal must match the exact schema')
    return TransitionJournal(
        version=parsed['version'],
        operation_id=parsed['operation_id'],
        phase=parsed['phase'],
        postgres_image=parsed['postgres_image'],
        operator_image=parsed['operator_image'],
        storage_profile=parsed['storage_profile'],
        nats_profile=parsed['nats_profile'],
    )


def _encode_journal(
    operation_id: str,
    profile: active.CnpgActiveProfile,
    phase: str,
) -> bytes:
    journal = TransitionJournal(
        operation_id=operation_id,
        phase=phase,
        **profile.as_dict(),
    )
    text = json.dumps(
        journal.as_dict(), sort_keys=True, ensure_ascii=False, separators=(',', ':'),
    )
    data = (text + '\n').encode('utf-8')
    if len(data) > MAX_JOURNAL_BYTES:
        _fail('CNPG transition journal exceeds the size bound')
    return data


@dataclass(frozen=True)
class _FileIdentity:
    dev: int
    ino: int


def _lstat(path: Path) -> os.stat_result:
    return os.lstat(path)


def _fstat(fd: int) -> os.stat_result:
    return os.fstat(fd)


def _identity(info: Any, label: str) -> _FileIdentity:
    try:
        dev = info.st_dev
        ino = info.st_ino
    except AttributeError:
        _fail(f'{label} identity is unavailable')
    if type(dev) is not int or type(ino) is not int:
        _fail(f'{label} identity is invalid')
    return _FileIdentity(dev=dev, ino=ino)


def _check_owned_file(
    info: Any,
    label: str,
    max_bytes: int,
    *,
    nlink: int = 1,
) -> None:
    try:
        mode = info.st_mode
        uid = info.st_uid
        gid = info.st_gid
        links = info.st_nlink
        size = info.st_size
    except AttributeError:
        _fail(f'{label} metadata is unavailable')
    if type(mode) is not int or type(links) is not int or type(size) is not int:
        _fail(f'{label} metadata is invalid')
    if stat.S_ISLNK(mode):
        _fail(f'{label} must not be a symlink')
    if not stat.S_ISREG(mode):
        _fail(f'{label} must be a regular file')
    if uid != JOURNAL_UID or gid != 0:
        _fail(f'{label} must be owned by root')
    if links != nlink:
        _fail(f'{label} has an unexpected hard-link count')
    if stat.S_IMODE(mode) != JOURNAL_MODE:
        _fail(f'{label} must have mode 0600')
    if size < 0 or size > max_bytes:
        _fail(f'{label} exceeds the size bound')


def _validated_root(root: Any) -> Path:
    if not isinstance(root, (str, Path)):
        _fail('activation root must be a path')
    try:
        text = os.fspath(root)
    except TypeError:
        _fail('activation root must be a path')
    if not isinstance(text, str) or not text or '\x00' in text:
        _fail('activation root is invalid')
    path = Path(text)
    if not path.is_absolute() or '..' in path.parts:
        _fail('activation root must be an absolute normalized path')
    try:
        info = _lstat(path)
    except FileNotFoundError:
        _fail('activation root directory is absent')
    except OSError:
        _fail('activation root directory is unavailable')
    try:
        mode = info.st_mode
    except AttributeError:
        _fail('activation root metadata is unavailable')
    if type(mode) is not int or stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
        _fail('activation root must be a real directory, not a symlink')
    if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(mode) & 0o022:
        _fail('activation root must be root-owned and not group/world writable')
    return path


def journal_path(root: Any = ROOT) -> Path:
    return Path(root) / JOURNAL_NAME


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError('short write')
        view = view[written:]


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | _NOFOLLOW | _CLOEXEC
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _create_journal(
    root: Path,
    operation_id: str,
    profile: active.CnpgActiveProfile,
    phase: str,
) -> _FileIdentity:
    path = journal_path(root)
    data = _encode_journal(operation_id, profile, phase)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC
    try:
        fd = os.open(path, flags, JOURNAL_MODE)
    except FileExistsError:
        _fail('a CNPG transition journal already exists; refusing automatic replay')
    except OSError:
        _fail('CNPG transition journal could not be created safely')
    try:
        os.fchmod(fd, JOURNAL_MODE)
        before = _fstat(fd)
        _check_owned_file(before, 'CNPG transition journal', MAX_JOURNAL_BYTES)
        identity = _identity(before, 'CNPG transition journal')
        _write_all(fd, data)
        os.fsync(fd)
        after = _fstat(fd)
        _check_owned_file(after, 'CNPG transition journal', MAX_JOURNAL_BYTES)
        if _identity(after, 'CNPG transition journal') != identity:
            _fail('CNPG transition journal changed while being written')
    except OSError:
        _fail('CNPG transition journal could not be written and synced')
    finally:
        os.close(fd)
    try:
        inspected = _lstat(path)
    except OSError:
        _fail('CNPG transition journal is unavailable after creation')
    _check_owned_file(inspected, 'CNPG transition journal', MAX_JOURNAL_BYTES)
    if _identity(inspected, 'CNPG transition journal') != identity:
        _fail('CNPG transition journal identity changed after creation')
    try:
        _fsync_directory(root)
    except OSError:
        _fail('CNPG transition journal directory could not be synced')
    return identity


def _update_journal_phase(
    root: Path,
    identity: _FileIdentity,
    operation_id: str,
    profile: active.CnpgActiveProfile,
    phase: str,
) -> None:
    path = journal_path(root)
    data = _encode_journal(operation_id, profile, phase)
    try:
        inspected = _lstat(path)
    except OSError:
        _fail('CNPG transition journal is unavailable')
    _check_owned_file(inspected, 'CNPG transition journal', MAX_JOURNAL_BYTES)
    if _identity(inspected, 'CNPG transition journal') != identity:
        _fail('CNPG transition journal identity changed')
    flags = os.O_WRONLY | _NOFOLLOW | _CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        _fail('CNPG transition journal could not be opened safely')
    try:
        opened = _fstat(fd)
        _check_owned_file(opened, 'CNPG transition journal', MAX_JOURNAL_BYTES)
        if _identity(opened, 'CNPG transition journal') != identity:
            _fail('CNPG transition journal changed while being updated')
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        _write_all(fd, data)
        os.fsync(fd)
        after = _fstat(fd)
        _check_owned_file(after, 'CNPG transition journal', MAX_JOURNAL_BYTES)
        if _identity(after, 'CNPG transition journal') != identity:
            _fail('CNPG transition journal identity changed while updated')
    except OSError:
        _fail('CNPG transition journal phase could not be synced')
    finally:
        os.close(fd)
    try:
        _fsync_directory(root)
    except OSError:
        _fail('CNPG transition journal directory could not be synced')


def read_transition_journal(root: Any = ROOT) -> TransitionJournal | None:
    """Safely read the optional pending journal; malformed input fails closed."""
    root_path = _validated_root(root)
    path = journal_path(root_path)
    try:
        inspected = _lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        _fail('CNPG transition journal is unavailable')
    _check_owned_file(inspected, 'CNPG transition journal', MAX_JOURNAL_BYTES)
    try:
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW | _CLOEXEC)
    except FileNotFoundError:
        _fail('CNPG transition journal changed while being opened')
    except OSError:
        _fail('CNPG transition journal could not be opened safely')
    try:
        opened = _fstat(fd)
        _check_owned_file(opened, 'CNPG transition journal', MAX_JOURNAL_BYTES)
        if _identity(opened, 'CNPG transition journal') != _identity(
            inspected, 'CNPG transition journal',
        ):
            _fail('CNPG transition journal changed while being read')
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_JOURNAL_BYTES:
            chunk = os.read(fd, MAX_JOURNAL_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_JOURNAL_BYTES:
            _fail('CNPG transition journal exceeds the size bound')
    except OSError:
        _fail('CNPG transition journal could not be read')
    finally:
        os.close(fd)
    return parse_transition_journal(b''.join(chunks))


def _remove_journal(
    root: Path,
    identity: _FileIdentity,
    operation_id: str,
) -> None:
    path = journal_path(root)
    journal = read_transition_journal(root)
    if journal is None or journal.operation_id != operation_id:
        _fail('CNPG transition journal identity or operation does not match')
    try:
        inspected = _lstat(path)
    except OSError:
        _fail('CNPG transition journal is unavailable before removal')
    _check_owned_file(inspected, 'CNPG transition journal', MAX_JOURNAL_BYTES)
    if _identity(inspected, 'CNPG transition journal') != identity:
        _fail('CNPG transition journal identity changed before removal')
    try:
        os.unlink(path)
    except OSError:
        _fail('CNPG transition journal could not be removed safely')
    try:
        _fsync_directory(root)
    except OSError:
        _fail('CNPG transition journal directory could not be synced after removal')


def _ensure_marker_absent(root: Path) -> None:
    path = active.marker_path(root)
    try:
        _lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        _fail('CNPG active profile marker is unavailable')
    _fail('CNPG active profile marker already exists or is ambiguous; refusing overwrite')


def _validated_active_marker(root: Path, profile: active.CnpgActiveProfile) -> None:
    try:
        marker = active.read_active_profile(root)
    except active.CnpgActiveProfileError:
        _fail('CNPG active profile marker is invalid or unsafe')
    if marker is None:
        _fail('CNPG active profile marker is absent')
    if (
        not marker.active_marker
        or marker.stage_only
        or marker.source != 'active-marker'
        or marker.as_dict() != profile.as_dict()
    ):
        _fail('CNPG active profile marker does not match the activation profile')


def _link_no_replace(source: Path, target: Path) -> None:
    os.link(source, target, follow_symlinks=False)


def _write_active_marker(
    root: Path,
    profile: active.CnpgActiveProfile,
    operation_id: str,
) -> None:
    temp = root / f'{MARKER_TEMP_PREFIX}{operation_id}'
    marker = active.marker_path(root)
    data = json.dumps(
        profile.as_dict(), sort_keys=True, ensure_ascii=False, separators=(',', ':'),
    ).encode('utf-8')
    if not data or len(data) > MAX_MARKER_BYTES:
        _fail('CNPG active marker content exceeds the size bound')
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC
    try:
        fd = os.open(temp, flags, JOURNAL_MODE)
    except FileExistsError:
        _fail('CNPG active marker temporary path already exists; marker write is ambiguous')
    except OSError:
        _fail('CNPG active marker temporary file could not be created safely')
    try:
        os.fchmod(fd, JOURNAL_MODE)
        before = _fstat(fd)
        _check_owned_file(before, 'CNPG active marker temporary file', MAX_MARKER_BYTES)
        temp_identity = _identity(before, 'CNPG active marker temporary file')
        _write_all(fd, data)
        os.fsync(fd)
        after = _fstat(fd)
        _check_owned_file(after, 'CNPG active marker temporary file', MAX_MARKER_BYTES)
        if _identity(after, 'CNPG active marker temporary file') != temp_identity:
            _fail('CNPG active marker temporary file changed while written')
    except OSError:
        _fail('CNPG active marker temporary file could not be written and synced')
    finally:
        os.close(fd)
    try:
        inspected = _lstat(temp)
    except OSError:
        _fail('CNPG active marker temporary file is unavailable')
    _check_owned_file(inspected, 'CNPG active marker temporary file', MAX_MARKER_BYTES)
    if _identity(inspected, 'CNPG active marker temporary file') != temp_identity:
        _fail('CNPG active marker temporary file identity changed')
    try:
        _link_no_replace(temp, marker)
    except FileExistsError:
        _fail('CNPG active marker already exists; marker write is ambiguous and not overwritten')
    except OSError:
        _fail('CNPG active marker could not be linked atomically; marker write is ambiguous')
    try:
        _fsync_directory(root)
    except OSError:
        _fail('CNPG active marker directory sync is ambiguous')
    try:
        linked_marker = _lstat(marker)
    except OSError:
        _fail('CNPG active marker is unavailable after linking')
    _check_owned_file(
        linked_marker, 'CNPG active marker', MAX_MARKER_BYTES, nlink=2,
    )
    if _identity(linked_marker, 'CNPG active marker') != temp_identity:
        _fail('CNPG active marker identity does not match the staged marker')
    try:
        linked_temp = _lstat(temp)
    except OSError:
        _fail('CNPG active marker temporary file is unavailable after linking')
    _check_owned_file(
        linked_temp, 'CNPG active marker temporary file', MAX_MARKER_BYTES, nlink=2,
    )
    if _identity(linked_temp, 'CNPG active marker temporary file') != temp_identity:
        _fail('CNPG active marker temporary identity changed after linking')
    try:
        os.unlink(temp)
        _fsync_directory(root)
    except OSError:
        _fail('CNPG active marker temporary link cleanup is ambiguous')
    try:
        final_marker = _lstat(marker)
    except OSError:
        _fail('CNPG active marker is unavailable after finalization')
    _check_owned_file(final_marker, 'CNPG active marker', MAX_MARKER_BYTES)
    if _identity(final_marker, 'CNPG active marker') != temp_identity:
        _fail('CNPG active marker identity changed after finalization')
    _validated_active_marker(root, profile)


def require_legacy_boot_allowed(root: Any = ROOT) -> None:
    """Fail closed for legacy up/restart when pending or active CNPG state exists."""
    root_path = _validated_root(root)
    journal = read_transition_journal(root_path)
    if journal is not None:
        _fail(
            f'CNPG transition journal is present at phase {journal.phase}; '
            'legacy boot is blocked'
        )
    try:
        marker = active.read_active_profile(root_path)
    except active.CnpgActiveProfileError:
        _fail('CNPG active profile marker is unstable or malformed; legacy boot is blocked')
    if marker is not None:
        _fail('CNPG active profile marker exists; legacy boot is blocked')


def legacy_boot_allowed(root: Any = ROOT) -> bool:
    try:
        require_legacy_boot_allowed(root)
    except CnpgActivationError:
        return False
    return True


def _invoke(
    name: str,
    callback: Callable[..., Any],
    expected: type,
    **kwargs: Any,
) -> Any:
    try:
        receipt = callback(**kwargs)
    except Exception:
        _fail(f'{name} callback failed')
    if not isinstance(receipt, expected):
        _fail(f'{name} callback did not return an explicit {expected.__name__} proof')
    if getattr(receipt, 'operation_id', None) != kwargs.get('operation_id'):
        _fail(f'{name} callback proof does not match this operation')
    return receipt


def _validate_restore(
    receipt: RestoreReceipt,
    capture: CaptureReceipt,
    profile: active.CnpgActiveProfile,
) -> None:
    captures = {item.domain: item for item in capture.domains}
    member_uids = [member.uid for restored in receipt.domains for member in restored.members]
    if len(set(member_uids)) != len(DOMAINS) * INSTANCE_COUNT:
        _fail('restored CNPG member UIDs must be distinct across all four domains')
    for restored in receipt.domains:
        captured = captures[restored.domain]
        if restored.postgres_image != profile.postgres_image:
            _fail('restored CNPG domain image differs from the pinned profile')
        base = next(item.base for item in profiles.domain_profiles() if item.domain == restored.domain)
        for member in restored.members:
            if not re.fullmatch(re.escape(base) + r'-[1-9][0-9]*', member.member):
                _fail('restored CNPG member name does not belong to its domain')
            if (
                member.fingerprint != captured.fingerprint
                or member.sequence != captured.sequence
            ):
                _fail('restored CNPG member fingerprint or sequence differs from source')


def _validate_fence(receipt: FenceReceipt, capture: CaptureReceipt) -> None:
    captures = {item.domain: item for item in capture.domains}
    for proof in receipt.domains:
        if proof.old_pvc_uid != captures[proof.domain].old_pvc_uid:
            _fail('fenced old singleton PVC UID differs from captured PVC')


def _validate_rollback(
    receipt: RollbackReceipt,
    capture: CaptureReceipt | None,
) -> None:
    if capture is None:
        return None
    captures = {item.domain: item for item in capture.domains}
    for proof in receipt.domains:
        if proof.old_pvc_uid != captures[proof.domain].old_pvc_uid:
            _fail('rollback old PVC UID differs from captured PVC')


def activate_cnpg(
    root: Any = ROOT,
    *,
    profile: Any,
    operation_id: str,
    preflight: Callable[..., Any],
    stage_operator: Callable[..., Any],
    backup: Callable[..., Any],
    freeze_gateway: Callable[..., Any],
    freeze_writers: Callable[..., Any],
    capture_sources: Callable[..., Any],
    restore: Callable[..., Any],
    fence_old: Callable[..., Any],
    start_application: Callable[..., Any],
    verify_application: Callable[..., Any],
    rollback: Callable[..., Any],
) -> dict[str, Any]:
    """Run the guarded activation state machine under the caller's lock.

    Every callback receives only sanitized arguments and must return the exact
    typed receipt proof or raise.  No callback is retried and no interrupted
    journal is replayed.  The active ``.env.cnpg`` marker is published only
    after fencing and before ``start_application``.
    """
    root_path = _validated_root(root)
    validated = _validated_profile(profile)
    op_id = _require_operation_id(operation_id)
    callbacks = {
        'preflight': preflight,
        'stage_operator': stage_operator,
        'backup': backup,
        'freeze_gateway': freeze_gateway,
        'freeze_writers': freeze_writers,
        'capture_sources': capture_sources,
        'restore': restore,
        'fence_old': fence_old,
        'start_application': start_application,
        'verify_application': verify_application,
        'rollback': rollback,
    }
    for name, callback in callbacks.items():
        if not callable(callback):
            _fail(f'{name} callback must be callable')
    _ensure_marker_absent(root_path)
    identity = _create_journal(root_path, op_id, validated, 'preflight')

    current_stage = 'preflight'
    marker_boundary = False
    capture_receipt: CaptureReceipt | None = None
    backup_receipt: BackupReceipt | None = None
    try:
        preflight_receipt = _invoke(
            'preflight', preflight, PreflightReceipt,
            operation_id=op_id, profile=validated, root=str(root_path),
        )
        if (
            preflight_receipt.operation_id != op_id
            or preflight_receipt.root != str(root_path)
        ):
            _fail('preflight proof does not match this operation or root')

        current_stage = 'operator'
        _update_journal_phase(root_path, identity, op_id, validated, current_stage)
        operator_receipt = _invoke(
            'stage_operator', stage_operator, OperatorReceipt,
            operation_id=op_id, profile=validated,
        )
        if (
            operator_receipt.postgres_image != validated.postgres_image
            or operator_receipt.operator_image != validated.operator_image
        ):
            _fail('operator proof images differ from the stage-only profile')

        current_stage = 'backup'
        _update_journal_phase(root_path, identity, op_id, validated, current_stage)
        backup_receipt = _invoke(
            'backup', backup, BackupReceipt,
            operation_id=op_id, profile=validated,
        )

        current_stage = 'freeze-gateway'
        _update_journal_phase(root_path, identity, op_id, validated, current_stage)
        _invoke(
            'freeze_gateway', freeze_gateway, GatewayFrozenReceipt,
            operation_id=op_id,
        )

        current_stage = 'freeze-writers'
        _update_journal_phase(root_path, identity, op_id, validated, current_stage)
        _invoke(
            'freeze_writers', freeze_writers, WritersFrozenReceipt,
            operation_id=op_id,
        )

        current_stage = 'capture'
        _update_journal_phase(root_path, identity, op_id, validated, current_stage)
        capture_receipt = _invoke(
            'capture_sources', capture_sources, CaptureReceipt,
            operation_id=op_id,
        )

        current_stage = 'restore'
        _update_journal_phase(root_path, identity, op_id, validated, current_stage)
        restore_receipt = _invoke(
            'restore', restore, RestoreReceipt,
            operation_id=op_id,
            profile=validated,
            backup=backup_receipt,
            capture=capture_receipt,
        )
        _validate_restore(restore_receipt, capture_receipt, validated)

        current_stage = 'fence'
        _update_journal_phase(root_path, identity, op_id, validated, current_stage)
        fence_receipt = _invoke(
            'fence_old', fence_old, FenceReceipt,
            operation_id=op_id, capture=capture_receipt,
        )
        _validate_fence(fence_receipt, capture_receipt)

        current_stage = 'marker-pending'
        marker_boundary = True
        _update_journal_phase(root_path, identity, op_id, validated, current_stage)
        _write_active_marker(root_path, validated, op_id)
        _update_journal_phase(root_path, identity, op_id, validated, 'active')

        current_stage = 'start-application'
        _invoke(
            'start_application', start_application, ServeReceipt,
            operation_id=op_id, profile=validated,
        )

        current_stage = 'verify-application'
        _invoke(
            'verify_application', verify_application, VerifyReceipt,
            operation_id=op_id, profile=validated,
        )
        _validated_active_marker(root_path, validated)
        _remove_journal(root_path, identity, op_id)
    except Exception as error:
        if not marker_boundary:
            safe_error = (
                str(error)
                if isinstance(error, CnpgActivationError)
                else f'{current_stage} failed'
            )
            try:
                # A competing or ambiguous marker, or a replaced/corrupt
                # journal, must never authorize the legacy rollback callback.
                _ensure_marker_absent(root_path)
                journal = read_transition_journal(root_path)
                inspected = _lstat(journal_path(root_path))
                if (journal is None or journal.operation_id != op_id
                        or _identity(inspected, 'CNPG transition journal') != identity):
                    _fail('CNPG transition journal changed before rollback')
                rollback_receipt = _invoke(
                    'rollback', rollback, RollbackReceipt,
                    operation_id=op_id,
                    profile=validated,
                    capture=capture_receipt,
                )
                _validate_rollback(rollback_receipt, capture_receipt)
                _ensure_marker_absent(root_path)
                _remove_journal(root_path, identity, op_id)
            except Exception:
                raise CnpgActivationError(
                    f'{safe_error}; verified rollback failed, '
                    'pending journal retained and legacy boot blocked'
                ) from None
            raise CnpgActivationError(
                f'{safe_error}; verified rollback completed and pending journal removed'
            ) from None
        try:
            _update_journal_phase(
                root_path, identity, op_id, validated, 'postmarker-failed',
            )
        except Exception:
            pass
        raise CnpgActivationError(
            f'{current_stage} failed after the active-marker boundary; '
            'no automatic rollback or journal removal; fail closed'
        ) from None

    assert backup_receipt is not None
    return {
        'status': STATUS,
        'operation_id': op_id,
        'profile': validated.as_dict(),
        'domains': list(DOMAINS),
        'clusters': list(CLUSTER_NAMES),
        'marker_written': True,
        'activation_performed': True,
        'rollback_performed': False,
        'pending_removed': True,
        'journal_phase': 'active',
        'backup_sha256': backup_receipt.archive_sha256,
        'nats_profile': validated.nats_profile,
        'siem_changed': False,
        'limitations': list(LIMITATIONS),
    }


__all__ = [
    'ACTIVATION_PERFORMED',
    'BackupReceipt',
    'CNPGActivationError',
    'CLUSTER_NAMES',
    'CaptureReceipt',
    'CnpgActivationError',
    'DOMAINS',
    'DomainCapture',
    'DomainFenceProof',
    'EXACT_JOURNAL_KEYS',
    'FenceReceipt',
    'GatewayFrozenReceipt',
    'INSTANCE_COUNT',
    'INTEGRATION_POINTS',
    'JOURNAL_MODE',
    'JOURNAL_NAME',
    'JOURNAL_UID',
    'LIMITATIONS',
    'MAX_JOURNAL_BYTES',
    'MAX_MARKER_BYTES',
    'MemberRestoreProof',
    'OPERATOR_NAMESPACE',
    'OperatorReceipt',
    'PHASES',
    'PreflightReceipt',
    'ROOT',
    'RestoreReceipt',
    'RestoredDomain',
    'RollbackDomainProof',
    'RollbackReceipt',
    'SCHEMA_VERSION',
    'STATUS',
    'ServeReceipt',
    'TransitionJournal',
    'VerifyReceipt',
    'WritersFrozenReceipt',
    'activate_cnpg',
    'journal_path',
    'legacy_boot_allowed',
    'parse_transition_journal',
    'read_transition_journal',
    'require_legacy_boot_allowed',
]
