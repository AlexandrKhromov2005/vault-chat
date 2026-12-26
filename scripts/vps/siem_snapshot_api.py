"""Bounded native snapshot orchestration using a caller-owned verified transport.

This module does not open a connection, discover a target, run kubectl, access
operator credentials, or write a file. The caller must provide an authenticated
HTTPS transport bound to the reviewed SIEM instance and a private empty repo
preparation callback. No production activation is implied.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from scripts.vps import siem_backup_receipt as receipt


class SnapshotError(ValueError):
    """Sanitized native snapshot validation failure."""


class Transport(Protocol):
    def request(self, method: str, path: str, body: dict | None = None,
                *, timeout: int = 30) -> tuple[int, Any]: ...
    def prepare_empty_repository(self, location: str) -> None: ...


@dataclass(frozen=True)
class SnapshotCapture:
    manifest: str
    index_count: int
    repository_location: str


def _fail(message: str):
    raise SnapshotError(message)


def _indices(raw: Any, *, allow_empty: bool = False) -> list[str]:
    if type(raw) is not list or len(raw) > receipt.MAX_INDICES:
        _fail('unexpected native daily index inventory')
    if not raw and allow_empty:
        return []
    names = []
    for item in raw:
        if type(item) is not dict or set(item) != {'index', 'pri'} or item['pri'] != '1':
            _fail('unexpected daily index shard inventory')
        if type(item['index']) is not str:
            _fail('invalid daily index name')
        names.append(item['index'])
    try:
        return receipt._validate_indices(sorted(names))
    except receipt.SiemBackupReceiptError as exc:
        raise SnapshotError('daily index inventory is not exact and valid') from exc


def _request(transport: Transport, method: str, path: str, body: dict | None = None,
             *, allowed: tuple[int, ...] = (200,), timeout: int = 30) -> Any:
    status, result = transport.request(method, path, body, timeout=timeout)
    if type(status) is not int or status not in allowed:
        _fail('native snapshot API returned unexpected status')
    return result


def _ack(raw: Any) -> None:
    if type(raw) is not dict or raw.get('acknowledged') is not True:
        _fail('native snapshot configuration change was not acknowledged')


def _milliseconds(value: Any) -> int:
    if type(value) is not int or value < 0:
        _fail('invalid native snapshot timestamp')
    return value // 1000


def _manifest(backup_id: str, names: list[str], observed: Any) -> str:
    if type(observed) is not dict or type(observed.get('snapshots')) is not list or len(observed['snapshots']) != 1:
        _fail('native repo must contain exactly one snapshot')
    snap = observed['snapshots'][0]
    if type(snap) is not dict:
        _fail('invalid native snapshot object')
    snapname = receipt.SNAPSHOT_NAME_PREFIX + backup_id.lower()
    if snap.get('snapshot') != snapname or type(snap.get('indices')) is not list:
        _fail('unexpected native snapshot identity')
    try:
        actual = receipt._validate_indices(sorted(snap['indices']))
    except (receipt.SiemBackupReceiptError, TypeError) as exc:
        raise SnapshotError('native snapshot index inventory is invalid') from exc
    if actual != names:
        _fail('native snapshot index set differs from requested set')
    repository = {'name': receipt.REPOSITORY_NAME_PREFIX + backup_id.lower(),
                  'type': receipt.REPOSITORY_TYPE,
                  'location': f'{receipt.REPOSITORY_ROOT}/{backup_id}/repository'}
    obj = {'version': receipt.VERSION, 'kind': receipt.MANIFEST_KIND, 'backup_id': backup_id,
           'repository': repository,
           'snapshot': {'name': snapname, 'uuid': snap.get('uuid'), 'state': snap.get('state'),
                        'include_global_state': snap.get('include_global_state'),
                        'indices': names, 'shards': snap.get('shards'), 'failures': snap.get('failures'),
                        'started_at': _milliseconds(snap.get('start_time_in_millis')),
                        'completed_at': _milliseconds(snap.get('end_time_in_millis'))},
           'excluded': list(receipt.EXCLUSIONS)}
    text = receipt.canonical_json(obj)
    receipt.validate_manifest(text, expected_backup_id=backup_id)
    return text


def capture_snapshot(transport: Transport, backup_id: str) -> SnapshotCapture:
    """Capture one verified native snapshot and unregister its private repo.

    If any operation fails after registration, do not delete, overwrite or
    automatically retry the ambiguous repository: leave the fresh per-run
    directory in place for explicit recovery and fail without a success marker.
    Caller must encrypt the returned manifest and exactly that repository,
    authenticate both streams off-host, then create the separate receipt.
    """
    receipt.timestamp(backup_id)
    repo = receipt.REPOSITORY_NAME_PREFIX + backup_id.lower()
    snap = receipt.SNAPSHOT_NAME_PREFIX + backup_id.lower()
    location = f'{receipt.REPOSITORY_ROOT}/{backup_id}/repository'
    index_path = '/_cat/indices/vault-siem-*?format=json&h=index,pri'
    names = _indices(_request(transport, 'GET', index_path))
    status, _ = transport.request('GET', f'/_snapshot/{repo}', timeout=30)
    if type(status) is not int or status != 404:
        _fail('fresh native snapshot repository name is not absent')
    transport.prepare_empty_repository(location)
    _ack(_request(transport, 'PUT', f'/_snapshot/{repo}',
                  {'type': 'fs', 'settings': {'location': location}}, allowed=(200,201)))
    raw = _request(transport, 'GET', f'/_snapshot/{repo}')
    if (type(raw) is not dict or set(raw) != {repo} or type(raw[repo]) is not dict
            or raw[repo].get('type') != 'fs' or raw[repo].get('settings') != {'location': location}):
        _fail('registered repository settings differ from requested scope')
    body = {'indices': ','.join(names), 'ignore_unavailable': False,
            'include_global_state': False, 'partial': False}
    _request(transport, 'PUT', f'/_snapshot/{repo}/{snap}?wait_for_completion=true', body,
             allowed=(200,201), timeout=600)
    observed = _request(transport, 'GET', f'/_snapshot/{repo}/_all')
    manifest = _manifest(backup_id, names, observed)
    if _indices(_request(transport, 'GET', index_path)) != names:
        _fail('daily index inventory changed during native snapshot')
    _ack(_request(transport, 'DELETE', f'/_snapshot/{repo}'))
    return SnapshotCapture(manifest, len(names), location)


def restore_request(manifest: str, backup_id: str, observed: Any, target_inventory: Any) -> tuple[str, dict]:
    """Construct only the exact restore request after validated fresh evidence.

    This is not permission to restore or a proof of security initialization:
    the caller must separately prove the destination is fresh and configured,
    the collector withheld, and the archive fully authenticated and staged.
    """
    m = receipt.validate_manifest(manifest, expected_backup_id=backup_id)
    names = m['snapshot']['indices']
    if _indices(target_inventory, allow_empty=True):
        _fail('restore would overwrite existing daily indices')
    current = _manifest(backup_id, names, observed)
    if current != manifest:
        _fail('native snapshot no longer matches authenticated manifest')
    path = f"/_snapshot/{m['repository']['name']}/{m['snapshot']['name']}/_restore?wait_for_completion=true"
    return path, {'indices': ','.join(names), 'include_global_state': False,
                  'ignore_unavailable': False, 'partial': False}
