"""Pure source-only stop/resume proof helpers for NATS quiescence.

This module performs no I/O, executes no command, contacts no cluster, applies
no patch and writes no marker.  ``build_scale_patch`` returns the exact RFC 6902
JSON Patch for one reviewed producer Deployment only; ``auth`` is never stopped.
``verify_cri_exit`` validates already-captured, bounded CRI inspect JSON for one
trusted container identity and requires a clean EXITED state after the requested
stop.  A zero exit code is not proof of application drain: separately collected
structured Chat/Gateway/Media/Calls shutdown evidence remains mandatory, and no
``ShutdownReceipt`` is produced here.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
import re

from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_inventory as inv
from scripts.vps import nats_quiesce_read as read


MAX_CRI_BYTES = 1 << 20
MAX_JSON_DEPTH = 32
MAX_OBJECT_KEYS = 512
MAX_ARRAY_ITEMS = 4096
MAX_STRING_LENGTH = 64 * 1024
MAX_RUNTIME_ID_LENGTH = 512
MAX_EXIT_PROOF_AGE_SECONDS = q.MAX_OBSERVATION_AGE_SECONDS
MAX_STOP_WINDOW_SECONDS = q.MAX_TRANSITION_TIMEOUT_SECONDS
MIN_SANE_YEAR = 2000

_CONTAINERD_PREFIX = 'containerd://'
_CRI_EXITED_STATES = frozenset({'CONTAINER_EXITED', 'EXITED'})
_MAX_UINT32 = (1 << 32) - 1
_TIMESTAMP_RE = re.compile(
    r'(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})'
    r'(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})\Z'
)


@dataclass(frozen=True)
class CriExitEvidence:
    """Verified runtime exit metadata; never an application drain receipt."""

    identity: inv.ContainerIdentity
    runtime_container_id: str
    created_at: datetime
    started_at: datetime
    finished_at: datetime
    exit_code: int
    reason: str


def _fail(message: str, code: str = 'invalid_evidence') -> None:
    raise q.QuiesceError(message, code=code)


def _token(value, label: str, *, max_length: int = q.MAX_ID_LENGTH,
           code: str = 'invalid_evidence') -> str:
    if (not isinstance(value, str) or not value
            or len(value) > max_length
            or any(ord(char) < 32 or ord(char) == 127 or char.isspace()
                   for char in value)):
        _fail(f'{label} must be a bounded token', code)
    return value


def _validate_target(target, *, auth_only: bool = False) -> int:
    if not isinstance(target, q.DeploymentTarget):
        _fail('scale target must be a typed DeploymentTarget', 'invalid_inventory')
    if target.namespace != q.NAMESPACE:
        _fail('scale target is outside the fixed namespace', 'unauthorized_workload')
    if not isinstance(target.name, str) or target.name not in ((q.AUTH_DEPLOYMENT,) if auth_only else q.STOP_ORDER):
        _fail('scale target is not a reviewed producer Deployment',
              'unauthorized_workload')
    _token(target.uid, 'target Deployment UID', code='invalid_inventory')
    expected = inv.EXPECTED_REPLICAS[target.name]
    if type(target.replicas) is not int or target.replicas != expected:
        _fail('scale target replicas differ from the reviewed original count',
              'invalid_inventory')
    raw_pods = target.original_pods
    if (isinstance(raw_pods, (str, bytes, bytearray, Mapping))
            or not isinstance(raw_pods, Sequence)
            or len(raw_pods) != expected):
        _fail('scale target original Pods do not match replicas',
              'invalid_inventory')
    names: set[str] = set()
    uids: set[str] = set()
    for pod in raw_pods:
        if not isinstance(pod, q.PodIdentity):
            _fail('scale target contains an invalid Pod identity',
                  'invalid_inventory')
        name = _token(pod.name, 'target Pod name', code='invalid_inventory')
        uid = _token(pod.uid, 'target Pod UID', code='invalid_inventory')
        if name in names or uid in uids:
            _fail('scale target contains a duplicate Pod identity',
                  'invalid_inventory')
        names.add(name)
        uids.add(uid)
    return expected


def _validate_version(version, target: q.DeploymentTarget) -> str:
    if not isinstance(version, read.DeploymentVersion):
        _fail('scale version must be a typed DeploymentVersion',
              'invalid_inventory')
    if version.name != target.name:
        _fail('scale version names a different Deployment',
              'unexpected_replacement')
    _token(version.uid, 'version Deployment UID', code='invalid_inventory')
    if version.uid != target.uid:
        _fail('scale version UID differs from the trusted target',
              'unexpected_replacement')
    resource_version = _token(
        version.resource_version, 'Deployment resourceVersion',
        max_length=128, code='invalid_inventory',
    )
    if (type(version.replicas) is not int or version.replicas < 0
            or version.replicas > q.MAX_REPLICAS):
        _fail('scale version replicas are malformed', 'invalid_inventory')
    if version.replicas not in (0, target.replicas):
        _fail('Deployment is neither at its original count nor quiesced',
              'producer_changed')
    return resource_version


def build_scale_patch(target: q.DeploymentTarget,
                      version: read.DeploymentVersion, *, action: str) -> list[dict[str, object]]:
    """Return the exact four-operation scale patch for one trusted producer.

    Direction is explicit: a repeated stop must never toggle into a resume.
    """
    return _scale_patch(target,version,action=action,auth_only=False)


def build_final_auth_scale_patch(target: q.DeploymentTarget, version: read.DeploymentVersion, *, action: str):
    """Only final Auth stage, never used by generic producer scaling."""
    return _scale_patch(target,version,action=action,auth_only=True)


def _scale_patch(target,version,*,action,auth_only):
    expected = _validate_target(target,auth_only=auth_only)
    resource_version = _validate_version(version, target)
    current = version.replicas
    if action not in ('stop', 'resume'):
        _fail('scale direction must be explicit', 'invalid_inventory')
    if action == 'stop' and current == expected:
        replacement = 0
    elif action == 'resume' and current == 0:
        replacement = expected
    else:
        _fail('scale direction does not match observed replica count', 'producer_changed')
    return [
        {'op': 'test', 'path': '/metadata/uid', 'value': target.uid},
        {'op': 'test', 'path': '/metadata/resourceVersion',
         'value': resource_version},
        {'op': 'test', 'path': '/spec/replicas', 'value': current},
        {'op': 'replace', 'path': '/spec/replicas', 'value': replacement},
    ]


def _parse_timestamp(raw, label: str) -> tuple[datetime, int]:
    if not isinstance(raw, str):
        _fail(f'{label} must be a strict RFC3339 timestamp')
    match = _TIMESTAMP_RE.fullmatch(raw)
    if match is None:
        _fail(f'{label} must be a strict RFC3339 timestamp')
    year, month, day, hour, minute, second = (
        int(match.group(index)) for index in range(1, 7)
    )
    fraction = match.group(7) or ''
    microsecond = int(fraction.ljust(6, '0')[:6]) if fraction else 0
    nanosecond_remainder = (
        int(fraction[6:9].ljust(3, '0')) if len(fraction) > 6 else 0
    )
    zone_text = match.group(8)
    if zone_text == 'Z':
        tzinfo = timezone.utc
    else:
        offset_hours = int(zone_text[1:3])
        offset_minutes = int(zone_text[4:6])
        if offset_hours > 23 or offset_minutes > 59:
            _fail(f'{label} timezone offset is invalid')
        sign = 1 if zone_text[0] == '+' else -1
        tzinfo = timezone(timedelta(
            hours=sign * offset_hours, minutes=sign * offset_minutes,
        ))
    try:
        stamp = datetime(
            year, month, day, hour, minute, second,
            microsecond, tzinfo=tzinfo,
        )
    except ValueError:
        _fail(f'{label} is not a valid timestamp')
    if stamp.year < MIN_SANE_YEAR:
        _fail(f'{label} is outside sane timestamp bounds')
    return stamp, nanosecond_remainder


def _require_aware(value, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        _fail(f'{label} must be timezone aware')
    try:
        offset = value.utcoffset()
    except Exception:
        _fail(f'{label} is invalid')
    if offset is None or value.year < MIN_SANE_YEAR:
        _fail(f'{label} is outside sane timestamp bounds')
    return value


def _bounded_shape(value, *, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        _fail('CRI inspect JSON exceeds the nesting bound')
    if isinstance(value, Mapping):
        if len(value) > MAX_OBJECT_KEYS:
            _fail('CRI inspect JSON object exceeds the field bound')
        for key, item in value.items():
            if (not isinstance(key, str) or not key
                    or len(key) > MAX_STRING_LENGTH):
                _fail('CRI inspect JSON has an invalid object key')
            _bounded_shape(item, depth=depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_ARRAY_ITEMS:
            _fail('CRI inspect JSON array exceeds the item bound')
        for item in value:
            _bounded_shape(item, depth=depth + 1)
    elif isinstance(value, str):
        if len(value) > MAX_STRING_LENGTH:
            _fail('CRI inspect JSON string exceeds the length bound')
    elif isinstance(value, float):
        if not math.isfinite(value):
            _fail('CRI inspect JSON contains a non-finite number')
    elif value is None or type(value) in (bool, int):
        return
    else:
        _fail('CRI inspect JSON contains an unsupported value')


def _reject_json_constant(_token: str) -> None:
    _fail('CRI inspect JSON contains a non-finite number')


def _json_object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail('CRI inspect JSON contains a duplicate field')
        result[key] = value
    return result


def _parse_cri_json(raw):
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_CRI_BYTES:
            _fail('CRI inspect JSON exceeds the byte bound')
        try:
            text = bytes(raw).decode('utf-8')
        except UnicodeDecodeError:
            _fail('CRI inspect JSON is not valid UTF-8')
    elif isinstance(raw, str):
        try:
            size = len(raw.encode('utf-8'))
        except UnicodeEncodeError:
            _fail('CRI inspect JSON is not valid UTF-8 text')
        if size > MAX_CRI_BYTES:
            _fail('CRI inspect JSON exceeds the byte bound')
        text = raw
    else:
        _fail('CRI inspect input must be bounded JSON text or bytes')
    if not text.strip():
        _fail('CRI inspect JSON is empty')
    try:
        parsed = json.loads(
            text, object_pairs_hook=_json_object_pairs,
            parse_constant=_reject_json_constant,
        )
    except q.QuiesceError:
        raise
    except (json.JSONDecodeError, RecursionError, UnicodeError, ValueError):
        _fail('CRI inspect JSON is malformed')
    _bounded_shape(parsed)
    return parsed


def _validate_identity(identity, *, auth_only: bool = False) -> tuple[inv.ContainerIdentity, str, tuple[datetime, int]]:
    if not isinstance(identity, inv.ContainerIdentity):
        _fail('CRI proof requires a typed ContainerIdentity')
    if identity.namespace != q.NAMESPACE:
        _fail('container identity is outside the fixed namespace',
              'unauthorized_workload')
    if (not isinstance(identity.deployment_name, str)
            or identity.deployment_name not in ((q.AUTH_DEPLOYMENT,) if auth_only else q.STOP_ORDER)):
        _fail('container identity is not a reviewed producer Deployment',
              'unauthorized_workload')
    _token(identity.deployment_uid, 'container Deployment UID')
    _token(identity.pod_name, 'container Pod name')
    _token(identity.pod_uid, 'container Pod UID')
    _token(identity.container_name, 'container name')
    if (not isinstance(identity.container_id, str)
            or not identity.container_id.startswith(_CONTAINERD_PREFIX)):
        _fail('container ID must use the reviewed containerd runtime')
    runtime_id = _token(
        identity.container_id[len(_CONTAINERD_PREFIX):],
        'runtime container ID', max_length=MAX_RUNTIME_ID_LENGTH,
    )
    if (type(identity.restart_count) is not int
            or identity.restart_count < 0
            or identity.restart_count > _MAX_UINT32):
        _fail('container restart count is malformed')
    if identity.image_id is not None:
        _token(identity.image_id, 'container image ID', max_length=512)
    started = _parse_timestamp(identity.started_at, 'container startedAt')
    return identity, runtime_id, started


def verify_cri_exit(
    identity: inv.ContainerIdentity,
    raw,
    *,
    stop_requested_at: datetime,
    now: datetime,
) -> CriExitEvidence:
    """Verify one captured CRI inspect document for a clean post-stop exit."""
    return _verify_exit(identity,raw,stop_requested_at=stop_requested_at,now=now,auth_only=False)


def verify_final_auth_cri_exit(identity: inv.ContainerIdentity, raw, *, stop_requested_at: datetime, now: datetime) -> CriExitEvidence:
    """Only final Auth stage; exact original runtime, clean Completed exit."""
    if not isinstance(identity,inv.ContainerIdentity) or identity.container_name!=q.AUTH_DEPLOYMENT:
        _fail('unexpected final Auth container','unauthorized_workload')
    return _verify_exit(identity,raw,stop_requested_at=stop_requested_at,now=now,auth_only=True)


def _verify_exit(identity,raw,*,stop_requested_at,now,auth_only):
    trusted, runtime_id, identity_started = _validate_identity(identity,auth_only=auth_only)
    stop = _require_aware(stop_requested_at, 'requested stop time')
    current = _require_aware(now, 'current time')
    if stop > current:
        _fail('requested stop time is in the future', 'invalid_evidence')
    if (current - stop).total_seconds() > MAX_STOP_WINDOW_SECONDS:
        _fail('stop proof is outside the bounded window', 'stale_evidence')

    document = _parse_cri_json(raw)
    if not isinstance(document, Mapping):
        _fail('CRI inspect JSON must be one container object')
    if set(document) - {'status', 'info'}:
        _fail('CRI inspect JSON has unexpected top-level fields')
    if 'info' in document and not isinstance(document['info'], Mapping):
        _fail('CRI inspect container information is malformed')
    status = document.get('status')
    if not isinstance(status, Mapping):
        _fail('CRI inspect JSON must contain exactly one container status')

    observed_id = _token(
        status.get('id'), 'CRI status id', max_length=MAX_RUNTIME_ID_LENGTH,
    )
    if observed_id != runtime_id:
        _fail('CRI container ID differs from the trusted identity',
              'unexpected_replacement')
    metadata = status.get('metadata')
    if not isinstance(metadata, Mapping):
        _fail('CRI container metadata is missing')
    if metadata.get('name') != trusted.container_name:
        _fail('CRI container name differs from the trusted identity',
              'unexpected_replacement')
    attempt = metadata.get('attempt')
    if type(attempt) is not int or attempt != trusted.restart_count:
        _fail('CRI restart attempt differs from the current container identity',
              'unexpected_replacement')

    labels = status.get('labels')
    if not isinstance(labels, Mapping):
        _fail('CRI container labels are missing')
    expected_labels = {
        'io.kubernetes.pod.uid': trusted.pod_uid,
        'io.kubernetes.pod.name': trusted.pod_name,
        'io.kubernetes.pod.namespace': trusted.namespace,
        'io.kubernetes.container.name': trusted.container_name,
    }
    for key, expected in expected_labels.items():
        if key not in labels:
            _fail(f'CRI label {key} is missing')
        if labels[key] != expected:
            _fail(f'CRI label {key} differs from the trusted identity',
                  'unexpected_replacement')

    state = status.get('state')
    if not isinstance(state, str) or state not in _CRI_EXITED_STATES:
        _fail('CRI container state is not EXITED')
    exit_code = status.get('exitCode')
    if type(exit_code) is not int:
        _fail('CRI container exit code is missing or malformed')
    if exit_code != 0:
        _fail('CRI container did not exit cleanly with code zero',
              'forced_exit')
    if status.get('reason') != 'Completed':
        _fail('CRI container exit reason is forced, unknown or ambiguous',
              'forced_exit')
    if 'message' in status:
        message = status['message']
        if not isinstance(message, str):
            _fail('CRI container exit message is malformed')
        if message:
            _fail('CRI container exit message indicates forced or ambiguous exit',
                  'forced_exit')

    created_at, _created_ns = _parse_timestamp(
        status.get('createdAt'), 'CRI container createdAt',
    )
    started_at, started_ns = _parse_timestamp(
        status.get('startedAt'), 'CRI container startedAt',
    )
    finished_at, finished_ns = _parse_timestamp(
        status.get('finishedAt'), 'CRI container finishedAt',
    )
    # Kubernetes Pod startedAt can be truncated to seconds while CRI
    # retains nanoseconds. Compare at the exact precision of the observed
    # timestamp, still requiring the same runtime ID, Pod UID, and attempt.
    identity_stamp, identity_ns = identity_started
    identity_fraction = _TIMESTAMP_RE.fullmatch(trusted.started_at).group(7) or ''
    precision_ns = 10 ** (9 - len(identity_fraction))
    delta = started_at - identity_stamp
    delta_ns = ((delta.days * 86400 + delta.seconds) * 1_000_000_000 +
                delta.microseconds * 1000 + started_ns - identity_ns)
    if ((created_at, _created_ns) > (started_at, started_ns)
            or not 0 <= delta_ns < precision_ns):
        _fail('CRI container timestamps do not match the current restart',
              'unexpected_replacement')
    stop_key = (stop, 0)
    finished_key = (finished_at, finished_ns)
    if (started_at, started_ns) > stop_key:
        _fail('container started after the stop request',
              'unexpected_replacement')
    if finished_key <= stop_key:
        _fail('container exit was not after the requested stop',
              'stale_evidence')
    if (finished_at - stop).total_seconds() > MAX_STOP_WINDOW_SECONDS:
        _fail('container exit exceeds the bounded stop window', 'stale_evidence')
    if (finished_at - current).total_seconds() > q.MAX_FUTURE_SKEW_SECONDS:
        _fail('container finishedAt is in the future', 'invalid_evidence')
    if (current - finished_at).total_seconds() > MAX_EXIT_PROOF_AGE_SECONDS:
        _fail('CRI exit proof is stale', 'stale_evidence')
    return CriExitEvidence(
        identity=trusted,
        runtime_container_id=runtime_id,
        created_at=created_at,
        started_at=started_at,
        finished_at=finished_at,
        exit_code=0,
        reason='Completed',
    )


__all__ = [
    'CriExitEvidence',
    'MAX_ARRAY_ITEMS',
    'MAX_CRI_BYTES',
    'MAX_EXIT_PROOF_AGE_SECONDS',
    'MAX_JSON_DEPTH',
    'MAX_OBJECT_KEYS',
    'MAX_RUNTIME_ID_LENGTH',
    'MAX_STOP_WINDOW_SECONDS',
    'MAX_STRING_LENGTH',
    'build_scale_patch',
    'verify_cri_exit',
]
