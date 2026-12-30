"""Pure validation of a separate encrypted SIEM snapshot bundle and receipt.

This is a source-only helper and is deliberately not connected to
``backup.sh``, ``restore.sh`` or profile staging.  It has no filesystem,
network, subprocess or clock dependencies when ``now`` is supplied, and it
never prints or returns credentials.  Callers must hash artifacts separately
(``hash_artifact`` only hashes caller-held bytes) and perform age
authentication with the existing archive/encrypted-backup tooling.

The receipt is a trusted-operator, digest-bound attestation of one complete
OpenSearch ``fs`` repository snapshot.  It is not a stand-alone cryptographic
signature: its integrity depends on trusted off-host generation and delivery,
the age-authenticated bundle it describes, and exact re-verification before
activation or restore.

Only exact daily ``vault-siem-YYYY.MM.DD`` data indices are representable.
The OpenSearch security index, alerting configuration/state/history, ISM
state and global snapshot state are explicitly excluded and must never be
restored from this bundle.  Restore requires reviewed configuration and
operator material with verified security-index reinitialization.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, timezone
import hashlib
import json
import re
import time
from typing import Any

VERSION = 1
MANIFEST_KIND = 'vault-siem-snapshot-manifest'
RECEIPT_KIND = 'vault-siem-backup-receipt'

REPOSITORY_TYPE = 'fs'
REPOSITORY_ROOT = '/var/backups/vault-chat/siem'
REPOSITORY_NAME_PREFIX = 'vault-siem-repo-'
SNAPSHOT_NAME_PREFIX = 'vault-siem-'

BUNDLE_FILES = (
    'siem-manifest.json.age',
    'siem-repository.tar.gz.age',
)
BUNDLE_FILE_SET = frozenset(BUNDLE_FILES)

# Explicit, ordered review boundary.  Never weaken or reorder this list.
EXCLUSIONS = (
    'alerting-configuration',
    'alerting-state-and-history',
    'ism-policy-state',
    'security-configuration',
    'security-index',
    'snapshot-global-state',
    'system-indices',
)

MAX_MANIFEST_BYTES = 8192
MAX_RECEIPT_BYTES = 8192
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024 * 1024
MAX_BUNDLE_BYTES = 100 * 1024 * 1024 * 1024
MAX_INDICES = 40

MAX_FRESH_AGE = 3600
MAX_VERIFY_DELAY = 4 * 3600
MAX_SNAPSHOT_SECONDS = 4 * 3600
MAX_BACKUP_SECONDS = 4 * 3600
MAX_CLOCK_SKEW = 120
MIN_EPOCH = 946684800
MAX_EPOCH = 4102444800

_SHA256_RE = re.compile(r'[0-9a-f]{64}\Z')
_STAMP_RE = re.compile(r'[0-9]{8}T[0-9]{6}Z\Z')
_INDEX_RE = re.compile(r'vault-siem-([0-9]{4}\.[0-9]{2}\.[0-9]{2})\Z')
_UUID_RE = re.compile(r'[A-Za-z0-9_-]{22}\Z')
_REPOSITORY_NAME_RE = re.compile(r'vault-siem-repo-[0-9]{8}t[0-9]{6}z\Z')
_SNAPSHOT_NAME_RE = re.compile(r'vault-siem-[0-9]{8}t[0-9]{6}z\Z')

_MANIFEST_KEYS = frozenset({
    'version', 'kind', 'backup_id', 'repository', 'snapshot', 'excluded',
})
_REPOSITORY_KEYS = frozenset({'name', 'type', 'location'})
_SNAPSHOT_KEYS = frozenset({
    'name', 'uuid', 'state', 'include_global_state', 'indices', 'shards',
    'failures', 'started_at', 'completed_at',
})
_SHARDS_KEYS = frozenset({'total', 'successful', 'failed'})
_RECEIPT_KEYS = frozenset({
    'version', 'kind', 'backup_id', 'verified_at', 'manifest_sha256',
    'repository', 'snapshot', 'excluded', 'artifacts',
})
_ARTIFACT_KEYS = frozenset({'bytes', 'sha256'})


class SiemBackupReceiptError(ValueError):
    """A sanitized SIEM backup receipt or manifest validation failure."""


@dataclass(frozen=True)
class VerifiedSiemBackup:
    """Sanitized identity returned only after full receipt verification."""

    backup_id: str
    snapshot_name: str
    snapshot_uuid: str
    indices: tuple[str, ...]
    manifest_sha256: str
    verified_at: int


def fail(message: str) -> None:
    raise SiemBackupReceiptError(message)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail('duplicate JSON key')
        result[key] = value
    return result


def _constant(_value):
    fail('non-finite JSON number')


def canonical_json(obj: Any) -> str:
    """Return the exact canonical UTF-8 JSON representation used in digests."""
    try:
        text = json.dumps(
            obj,
            sort_keys=True,
            separators=(',', ':'),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError, RecursionError):
        fail('manifest or receipt is not serializable as strict JSON')
    return text


def _load_json(text: Any, label: str, max_bytes: int) -> dict[str, Any]:
    if type(text) is not str or not text:
        fail(f'{label} must be non-empty text')
    try:
        encoded = text.encode('utf-8')
    except UnicodeEncodeError:
        fail(f'{label} is not valid UTF-8')
    if len(encoded) > max_bytes:
        fail(f'{label} exceeds the size bound')
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_constant=_constant,
        )
    except SiemBackupReceiptError:
        raise
    except (ValueError, RecursionError, UnicodeError):
        fail(f'{label} is not valid strict JSON')
    if type(parsed) is not dict:
        fail(f'{label} must be a JSON object')
    if text != canonical_json(parsed):
        fail(f'{label} is not canonical JSON')
    return parsed


def _int(value: Any, label: str) -> int:
    if type(value) is not int:
        fail(f'{label} must be an integer')
    return value


def _text(value: Any, label: str) -> str:
    if type(value) is not str or not value or len(value) > 256:
        fail(f'{label} must be a bounded non-empty string')
    if any(character.isspace() or ord(character) < 32 or ord(character) > 126 for character in value):
        fail(f'{label} contains unexpected characters')
    return value


def _timestamp(value: Any, label: str) -> int:
    value = _int(value, label)
    if not MIN_EPOCH <= value <= MAX_EPOCH:
        fail(f'{label} is outside the supported timestamp range')
    return value


def timestamp(backup_id: Any) -> int:
    """Parse the strict UTC backup identity timestamp."""
    if type(backup_id) is not str or not _STAMP_RE.fullmatch(backup_id):
        fail('invalid backup directory identity')
    try:
        parsed = datetime.strptime(backup_id, '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
    except ValueError:
        fail('invalid backup directory timestamp')
    return int(parsed.timestamp())


def _validate_repository(repository: Any, backup_id: str) -> dict[str, Any]:
    if type(repository) is not dict or set(repository) != _REPOSITORY_KEYS:
        fail('invalid repository state schema')
    name = _text(repository['name'], 'repository name')
    repo_type = _text(repository['type'], 'repository type')
    location = _text(repository['location'], 'repository location')
    expected_name = REPOSITORY_NAME_PREFIX + backup_id.lower()
    expected_location = f'{REPOSITORY_ROOT}/{backup_id}/repository'
    if repo_type != REPOSITORY_TYPE:
        fail('only the reviewed fs snapshot repository type is allowed')
    if not _REPOSITORY_NAME_RE.fullmatch(name) or name != expected_name:
        fail('repository name does not match the backup identity')
    if location != expected_location:
        fail('repository location does not match the private per-backup path')
    return {'name': name, 'type': repo_type, 'location': location}


def _index_date(name: str) -> None:
    match = _INDEX_RE.fullmatch(name)
    if not match:
        fail('snapshot index is outside the strict vault-siem daily data scope')
    raw = match.group(1)
    try:
        parsed = datetime.strptime(raw, '%Y.%m.%d').date()
    except ValueError:
        fail('snapshot index date is invalid')
    if parsed != date(int(raw[0:4]), int(raw[5:7]), int(raw[8:10])):
        fail('snapshot index date is not canonical')


def _validate_indices(indices: Any) -> list[str]:
    if type(indices) is not list or not 1 <= len(indices) <= MAX_INDICES:
        fail('snapshot must contain a bounded non-empty exact index list')
    seen = set()
    result = []
    for item in indices:
        if type(item) is not str:
            fail('snapshot index name must be a string')
        _index_date(item)
        if item in seen:
            fail('snapshot index list contains a duplicate')
        seen.add(item)
        result.append(item)
    if result != sorted(result):
        fail('snapshot index list must be sorted')
    return result


def _validate_shards(shards: Any, index_count: int) -> dict[str, int]:
    if type(shards) is not dict or set(shards) != _SHARDS_KEYS:
        fail('invalid snapshot shard summary schema')
    total = _int(shards['total'], 'shards.total')
    successful = _int(shards['successful'], 'shards.successful')
    failed = _int(shards['failed'], 'shards.failed')
    if total != index_count:
        fail('snapshot shard total does not match the single-shard index set')
    if successful != total:
        fail('snapshot shards were not all successful')
    if failed != 0:
        fail('snapshot contains failed shards')
    return {'total': total, 'successful': successful, 'failed': failed}


def _validate_snapshot(snapshot: Any, backup_id: str, backup_ts: int) -> dict[str, Any]:
    if type(snapshot) is not dict or set(snapshot) != _SNAPSHOT_KEYS:
        fail('invalid snapshot state schema')
    name = _text(snapshot['name'], 'snapshot name')
    uuid = _text(snapshot['uuid'], 'snapshot uuid')
    state = _text(snapshot['state'], 'snapshot state')
    expected_name = SNAPSHOT_NAME_PREFIX + backup_id.lower()
    if not _SNAPSHOT_NAME_RE.fullmatch(name) or name != expected_name:
        fail('snapshot name does not match the backup identity')
    if not _UUID_RE.fullmatch(uuid):
        fail('snapshot uuid is not a bounded OpenSearch snapshot UUID')
    if state != 'SUCCESS':
        fail('snapshot state must be SUCCESS')
    if snapshot['include_global_state'] is not False:
        fail('snapshot must exclude global state')
    indices = _validate_indices(snapshot['indices'])
    shards = _validate_shards(snapshot['shards'], len(indices))
    if type(snapshot['failures']) is not list or snapshot['failures']:
        fail('snapshot must contain no shard failures')
    started_at = _timestamp(snapshot['started_at'], 'snapshot started_at')
    completed_at = _timestamp(snapshot['completed_at'], 'snapshot completed_at')
    if started_at < backup_ts - MAX_CLOCK_SKEW:
        fail('snapshot started before the backup identity timestamp')
    if started_at > backup_ts + MAX_BACKUP_SECONDS:
        fail('snapshot started too long after the backup identity timestamp')
    if completed_at < started_at:
        fail('snapshot completion precedes its start')
    if completed_at - started_at > MAX_SNAPSHOT_SECONDS:
        fail('snapshot duration exceeds the bounded window')
    if completed_at > backup_ts + MAX_BACKUP_SECONDS:
        fail('snapshot completed too long after the backup identity timestamp')
    return {
        'name': name,
        'uuid': uuid,
        'state': state,
        'include_global_state': False,
        'indices': indices,
        'shards': shards,
        'failures': [],
        'started_at': started_at,
        'completed_at': completed_at,
    }


def _validate_exclusions(value: Any) -> list[str]:
    if type(value) is not list or value != list(EXCLUSIONS):
        fail('explicit reviewed exclusions are missing, extra or reordered')
    return list(EXCLUSIONS)


def validate_manifest(manifest_text: Any, *, expected_backup_id: Any = None) -> dict[str, Any]:
    """Strictly validate a canonical snapshot manifest without any I/O."""
    obj = _load_json(manifest_text, 'manifest', MAX_MANIFEST_BYTES)
    if set(obj) != _MANIFEST_KEYS:
        fail('manifest has an unexpected schema')
    if _int(obj['version'], 'manifest version') != VERSION:
        fail('unsupported manifest version')
    if obj['kind'] != MANIFEST_KIND:
        fail('unexpected manifest kind')
    backup_id = obj['backup_id']
    backup_ts = timestamp(backup_id)
    if expected_backup_id is not None:
        expected = _text(expected_backup_id, 'expected backup id')
        if timestamp(expected) != backup_ts or backup_id != expected:
            fail('manifest backup identity does not match the expected backup')
    repository = _validate_repository(obj['repository'], backup_id)
    snapshot = _validate_snapshot(obj['snapshot'], backup_id, backup_ts)
    excluded = _validate_exclusions(obj['excluded'])
    return {
        'version': VERSION,
        'kind': MANIFEST_KIND,
        'backup_id': backup_id,
        'repository': repository,
        'snapshot': snapshot,
        'excluded': excluded,
    }


def sha256_text(text: str) -> str:
    if type(text) is not str:
        fail('expected text for digest calculation')
    try:
        encoded = text.encode('utf-8')
    except UnicodeEncodeError:
        fail('text for digest calculation is not valid UTF-8')
    return hashlib.sha256(encoded).hexdigest()


def hash_artifact(data: bytes) -> tuple[int, str]:
    """Return ``(bytes, sha256)`` for caller-held bytes; never persists them."""
    if type(data) is not bytes:
        fail('artifact input must be explicit bytes')
    return len(data), hashlib.sha256(data).hexdigest()


def _artifact_entry(entry: Any, label: str) -> dict[str, Any]:
    if type(entry) is not dict or set(entry) != _ARTIFACT_KEYS:
        fail(f'{label} has an invalid artifact descriptor')
    size = _int(entry['bytes'], f'{label} bytes')
    digest = entry['sha256']
    if not 0 < size <= MAX_ARTIFACT_BYTES:
        fail(f'{label} size is outside the bounded range')
    if type(digest) is not str or not _SHA256_RE.fullmatch(digest):
        fail(f'{label} digest is not a lowercase SHA-256')
    return {'bytes': size, 'sha256': digest}


def _validate_artifacts_obj(artifacts: Any) -> dict[str, dict[str, Any]]:
    if type(artifacts) is not dict or set(artifacts) != BUNDLE_FILE_SET:
        fail('bundle artifacts have an unexpected file set')
    result = {}
    total = 0
    for name in BUNDLE_FILES:
        entry = _artifact_entry(artifacts[name], name)
        result[name] = entry
        total += entry['bytes']
    if total > MAX_BUNDLE_BYTES:
        fail('encrypted bundle exceeds the total size bound')
    return result


def _normalize_artifact_info(artifacts: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(artifacts, Mapping):
        fail('artifact metadata must be a mapping')
    if set(artifacts) != BUNDLE_FILE_SET:
        fail('artifact metadata has an unexpected file set')
    result = {}
    total = 0
    for name in BUNDLE_FILES:
        value = artifacts[name]
        if type(value) is not tuple or len(value) != 2:
            fail(f'{name} metadata must be a (bytes, sha256) tuple')
        size, digest = value
        entry = _artifact_entry({'bytes': size, 'sha256': digest}, name)
        result[name] = entry
        total += entry['bytes']
    if total > MAX_BUNDLE_BYTES:
        fail('encrypted bundle exceeds the total size bound')
    return result


def _snapshot_digest_reference(manifest: dict[str, Any]) -> dict[str, Any]:
    return {
        'repository': manifest['repository'],
        'snapshot': manifest['snapshot'],
        'excluded': manifest['excluded'],
    }


def build_receipt(
    manifest_text: Any,
    artifacts: Any,
    verified_at: Any,
) -> str:
    """Build a canonical trusted-operator receipt from a valid manifest.

    ``artifacts`` maps each exact bundle filename to ``(ciphertext_bytes,
    ciphertext_sha256)``; obtain a digest with ``hash_artifact`` or an
    equivalent bounded streaming hash.  This function does not perform age
    authentication itself.
    """
    manifest = validate_manifest(manifest_text)
    artifact_obj = _normalize_artifact_info(artifacts)
    verified_at = _timestamp(verified_at, 'verified_at')
    completed_at = manifest['snapshot']['completed_at']
    if verified_at < completed_at - MAX_CLOCK_SKEW:
        fail('verification timestamp precedes snapshot completion')
    if verified_at - completed_at > MAX_VERIFY_DELAY:
        fail('verification timestamp is too far after snapshot completion')
    receipt = {
        'version': VERSION,
        'kind': RECEIPT_KIND,
        'backup_id': manifest['backup_id'],
        'verified_at': verified_at,
        'manifest_sha256': sha256_text(manifest_text),
        'repository': manifest['repository'],
        'snapshot': manifest['snapshot'],
        'excluded': manifest['excluded'],
        'artifacts': artifact_obj,
    }
    text = canonical_json(receipt)
    if len(text.encode('utf-8')) > MAX_RECEIPT_BYTES:
        fail('receipt exceeds the size bound')
    return text


def _parse_receipt(receipt_text: Any) -> dict[str, Any]:
    obj = _load_json(receipt_text, 'receipt', MAX_RECEIPT_BYTES)
    if set(obj) != _RECEIPT_KEYS:
        fail('receipt has an unexpected schema')
    if _int(obj['version'], 'receipt version') != VERSION:
        fail('unsupported receipt version')
    if obj['kind'] != RECEIPT_KIND:
        fail('unexpected receipt kind')
    backup_id = obj['backup_id']
    backup_ts = timestamp(backup_id)
    verified_at = _timestamp(obj['verified_at'], 'verified_at')
    manifest_sha = obj['manifest_sha256']
    if type(manifest_sha) is not str or not _SHA256_RE.fullmatch(manifest_sha):
        fail('receipt manifest digest is not a lowercase SHA-256')
    repository = _validate_repository(obj['repository'], backup_id)
    snapshot = _validate_snapshot(obj['snapshot'], backup_id, backup_ts)
    excluded = _validate_exclusions(obj['excluded'])
    artifacts = _validate_artifacts_obj(obj['artifacts'])
    return {
        'version': VERSION,
        'kind': RECEIPT_KIND,
        'backup_id': backup_id,
        'verified_at': verified_at,
        'manifest_sha256': manifest_sha,
        'repository': repository,
        'snapshot': snapshot,
        'excluded': excluded,
        'artifacts': artifacts,
    }


def verify_receipt(
    manifest_text: Any,
    receipt_text: Any,
    artifacts: Any,
    expected_backup_id: Any,
    *,
    now: Any = None,
    allow_historical: bool = False,
) -> VerifiedSiemBackup:
    """Fail closed unless manifest, receipt and artifact metadata all agree.

    The caller must supply real bounded artifact metadata ``name ->
    (ciphertext_bytes, ciphertext_sha256)``.  Fresh activation requires a
    recent backup and receipt; ``allow_historical=True`` is only for an
    explicit disaster-recovery restore path, still rejecting future or
    malformed records and any digest, identity or schema mismatch.
    """
    if type(allow_historical) is not bool:
        fail('allow_historical must be a boolean')
    expected = _text(expected_backup_id, 'expected backup id')
    expected_ts = timestamp(expected)
    manifest = validate_manifest(manifest_text, expected_backup_id=expected)
    receipt = _parse_receipt(receipt_text)
    if receipt['backup_id'] != expected:
        fail('receipt backup identity does not match the expected backup')
    if receipt['manifest_sha256'] != sha256_text(manifest_text):
        fail('receipt does not bind the exact manifest digest')
    reference = _snapshot_digest_reference(manifest)
    if (
        receipt['repository'] != reference['repository']
        or receipt['snapshot'] != reference['snapshot']
        or receipt['excluded'] != reference['excluded']
    ):
        fail('receipt snapshot identity does not match the manifest')
    supplied = _normalize_artifact_info(artifacts)
    if receipt['artifacts'] != supplied:
        fail('receipt artifact digests or sizes do not match supplied ciphertext')

    verified_at = receipt['verified_at']
    completed_at = manifest['snapshot']['completed_at']
    if verified_at < completed_at - MAX_CLOCK_SKEW:
        fail('receipt verification precedes snapshot completion')
    if verified_at - completed_at > MAX_VERIFY_DELAY:
        fail('receipt was verified too long after snapshot completion')
    if now is None:
        current = int(time.time())
    else:
        current = _timestamp(now, 'now')
    if verified_at - current > MAX_CLOCK_SKEW:
        fail('receipt verification timestamp is in the future')
    if completed_at - current > MAX_CLOCK_SKEW:
        fail('snapshot completion timestamp is in the future')
    if expected_ts - current > MAX_CLOCK_SKEW:
        fail('backup timestamp is in the future')
    if not allow_historical:
        if current - verified_at > MAX_FRESH_AGE:
            fail('backup receipt is stale')
        if current < completed_at - MAX_CLOCK_SKEW:
            fail('snapshot completion is in the future')

    snapshot = manifest['snapshot']
    return VerifiedSiemBackup(
        backup_id=manifest['backup_id'],
        snapshot_name=snapshot['name'],
        snapshot_uuid=snapshot['uuid'],
        indices=tuple(snapshot['indices']),
        manifest_sha256=receipt['manifest_sha256'],
        verified_at=verified_at,
    )
