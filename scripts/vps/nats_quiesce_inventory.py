"""Pure source-only Kubernetes inventory parser for the NATS quiesce backend.

The parser consumes three already-collected, bounded Kubernetes JSON ``List``
documents (Deployments, ReplicaSets and Pods) for the fixed ``vault-chat``
workload set.  It performs no I/O, executes no command, contacts no cluster,
reads no credentials, writes no marker and performs no stop or resume action.
It returns the exact fixed ``nats_quiesce.DeploymentState`` list for the five
reviewed Deployments, plus optional container-ID metadata for later receipts.

Identity is bound only through Kubernetes object metadata and the controller
``ownerReferences`` UID chain: Pod -> ReplicaSet UID -> Deployment UID.  Pod,
ReplicaSet or container names are never parsed or guessed to infer ownership.
The reviewed Deployment names and replica counts come from the checked-in
``deployments/k8s/app`` and ``deployments/k8s/vps/app`` kustomization sources:
``gateway=3`` and ``media=calls=chat=auth=1``; a Deployment is also accepted at
zero replicas only when it has an owned zero-replica ReplicaSet and no Pods.

Readiness is strict: Deployment generation must equal observedGeneration, the
desired/reported/updated/ready/available counts must agree, and every Pod must
be non-terminating, Running, Ready, owned by its exact controller chain, and
have a ready running container status with a container ID for every required
container.  Duplicate JSON fields, duplicate object identities or UIDs, UID
spoofing, foreign namespaces or workloads, extra workloads, overlapping or
inconsistent selectors, partial rollout/scale-down state, terminated or
waiting containers, malformed input and oversized input are rejected with
``nats_quiesce.QuiesceError``.

Limits (explicit): this parser validates only the supplied snapshots.  The
three lists are collected separately, so it cannot prove they were taken
atomically, nor prevent a change between collection, parsing and later
mutation.  The backend must still hold the operation/precondition lock, verify
resourceVersions or re-read exact Deployment UIDs, and perform its own final
checks immediately before any mutation.  It does not prove that no objects
outside the supplied namespace/type lists exist, that selectors cannot match a
future object, that container images match the reviewed source, that the
process is functionally healthy, or that any shutdown/resume receipt is valid.
Container IDs are metadata only, never proof of a kill or graceful stop.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
import json
import math

from scripts.vps import nats_quiesce as q


NAMESPACE = q.NAMESPACE

EXPECTED_REPLICAS = {
    'gateway': 3,
    'media': 1,
    'calls': 1,
    'chat': 1,
    'auth': 1,
}

MAX_DEPLOYMENTS_BYTES = 1 << 20
MAX_REPLICASETS_BYTES = 4 << 20
MAX_PODS_BYTES = 8 << 20
MAX_DEPLOYMENTS_ITEMS = 64
MAX_REPLICASETS_ITEMS = 1024
MAX_PODS_ITEMS = 4096
MAX_JSON_DEPTH = 32
MAX_OBJECT_KEYS = 512
MAX_ARRAY_ITEMS = 4096
MAX_STRING_LENGTH = 64 * 1024
MAX_LABEL_LENGTH = 253
MAX_CONTAINERS = 64
MAX_CONDITIONS = 64
MAX_CONTAINER_ID_LENGTH = 512
MAX_IMAGE_ID_LENGTH = 512
MAX_GENERATION = (1 << 63) - 1

_OWNER_REFERENCES_MAX = 8
_SELECTOR_OPERATORS = frozenset({'In', 'NotIn', 'Exists', 'DoesNotExist'})
_SELECTOR_KEYS = frozenset({'matchLabels', 'matchExpressions'})


@dataclass(frozen=True)
class ContainerIdentity:
    """Trusted container binding from the exact object/owner UID chain."""

    namespace: str
    deployment_name: str
    deployment_uid: str
    pod_name: str
    pod_uid: str
    container_name: str
    container_id: str
    image_id: str | None = None
    restart_count: int = 0
    started_at: str | None = None


TrustedContainerIdentity = ContainerIdentity


@dataclass(frozen=True)
class InventorySnapshot:
    """Validated fixed Deployment states plus trusted container metadata."""

    deployments: tuple[q.DeploymentState, ...]
    containers: tuple[ContainerIdentity, ...]

    @property
    def states(self) -> tuple[q.DeploymentState, ...]:
        return self.deployments

    def __iter__(self):
        return iter(self.deployments)

    def __len__(self) -> int:
        return len(self.deployments)

    def __getitem__(self, index):
        return self.deployments[index]


@dataclass(frozen=True)
class _Selector:
    match_labels: tuple[tuple[str, str], ...] = ()
    expressions: tuple[tuple[str, str, tuple[str, ...]], ...] = ()

    def requirements(self) -> tuple[tuple[str, str, tuple[str, ...]], ...]:
        labels = tuple((key, 'In', (value,)) for key, value in self.match_labels)
        return labels + self.expressions


@dataclass(frozen=True)
class _Deployment:
    name: str
    uid: str
    replicas: int
    selector: _Selector
    container_names: tuple[str, ...] | None


@dataclass(frozen=True)
class _ReplicaSet:
    name: str
    uid: str
    deployment_name: str
    selector: _Selector
    replicas: int
    container_names: tuple[str, ...] | None
    status_counts: tuple[tuple[str, int], ...]


def _fail(message: str, code: str = 'invalid_inventory') -> None:
    raise q.QuiesceError(message, code=code)


def _require_text(value, label: str, *, allow_empty: bool = False,
                  max_length: int = q.MAX_ID_LENGTH) -> str:
    if (not isinstance(value, str)
            or (not value and not allow_empty)
            or len(value) > max_length
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        _fail(f'{label} must be a bounded non-empty string')
    return value


def _require_token(value, label: str, *, max_length: int) -> str:
    text = _require_text(value, label, max_length=max_length)
    if any(char.isspace() for char in text):
        _fail(f'{label} must not contain whitespace')
    return text


def _require_mapping(value, label: str) -> Mapping:
    if not isinstance(value, Mapping):
        _fail(f'{label} must be a JSON object')
    return value


def _require_list(value, label: str, *, max_items: int = MAX_ARRAY_ITEMS) -> list:
    if not isinstance(value, list):
        _fail(f'{label} must be a JSON array')
    if len(value) > max_items:
        _fail(f'{label} exceeds the item bound')
    return value


def _strict_nonnegative(value, label: str,
                        *, maximum: int = q.MAX_REPLICAS) -> int:
    if type(value) is not int or value < 0 or value > maximum:
        _fail(f'{label} must be a bounded non-negative integer')
    return value


def _reject_json_constant(_token: str) -> None:
    _fail('inventory JSON contains a non-finite number')


def _json_object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail('inventory JSON contains a duplicate object field')
        result[key] = value
    return result


def _bounded_json_shape(value, label: str, *, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        _fail(f'{label} exceeds the JSON nesting bound')
    if isinstance(value, Mapping):
        if len(value) > MAX_OBJECT_KEYS:
            _fail(f'{label} object exceeds the field bound')
        for key, item in value.items():
            if (not isinstance(key, str) or not key or len(key) > MAX_STRING_LENGTH):
                _fail(f'{label} has an invalid object key')
            _bounded_json_shape(item, label, depth=depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_ARRAY_ITEMS:
            _fail(f'{label} array exceeds the item bound')
        for item in value:
            _bounded_json_shape(item, label, depth=depth + 1)
    elif isinstance(value, str):
        if len(value) > MAX_STRING_LENGTH:
            _fail(f'{label} string exceeds the length bound')
    elif isinstance(value, float):
        if not math.isfinite(value):
            _fail(f'{label} contains a non-finite number')
    elif value is None or isinstance(value, (bool, int)):
        return
    else:
        _fail(f'{label} contains an unsupported JSON value')


def _parse_json_document(raw, *, max_bytes: int, label: str):
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            _fail(f'{label} exceeds the size bound')
        try:
            text = bytes(raw).decode('utf-8')
        except UnicodeDecodeError:
            _fail(f'{label} is not valid UTF-8')
    elif isinstance(raw, str):
        try:
            encoded_length = len(raw.encode('utf-8'))
        except UnicodeEncodeError:
            _fail(f'{label} is not valid UTF-8 text')
        if encoded_length > max_bytes:
            _fail(f'{label} exceeds the size bound')
        text = raw
    elif isinstance(raw, (Mapping, list)):
        _bounded_json_shape(raw, label)
        return raw
    else:
        _fail(f'{label} must be bounded JSON text or bytes')
    if not text.strip():
        _fail(f'{label} is empty')
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_json_object_pairs,
            parse_constant=_reject_json_constant,
        )
    except q.QuiesceError:
        raise
    except (json.JSONDecodeError, RecursionError, UnicodeError, ValueError):
        _fail(f'{label} is not valid JSON')
    _bounded_json_shape(parsed, label)
    return parsed


def _extract_list_items(raw, *, max_bytes: int, max_items: int,
                        allowed_headers: tuple[tuple[str, str], ...],
                        label: str) -> list:
    document = _parse_json_document(raw, max_bytes=max_bytes, label=label)
    if not isinstance(document, Mapping):
        _fail(f'{label} must be a Kubernetes List object')
    header = (document.get('apiVersion'), document.get('kind'))
    if header not in allowed_headers:
        _fail(f'{label} is not the expected Kubernetes List')
    items = _require_list(document.get('items'), f'{label} items',
                          max_items=max_items)
    for item in items:
        if not isinstance(item, Mapping):
            _fail(f'{label} contains a non-object item')
    return items


def _typed_object(item, *, api_version: str, kind: str, label: str):
    obj = _require_mapping(item, label)
    if obj.get('apiVersion') != api_version or obj.get('kind') != kind:
        _fail(f'{label} must be {api_version} {kind}')
    metadata = _require_mapping(obj.get('metadata'), f'{label} metadata')
    return obj, metadata


def _common_metadata(metadata, label: str, seen_uids: set[str]) -> tuple[str, str]:
    name = _require_text(metadata.get('name'), f'{label} name')
    namespace = metadata.get('namespace')
    if not isinstance(namespace, str) or not namespace:
        _fail(f'{label} has no namespace')
    if namespace != NAMESPACE:
        _fail(f'{label} is outside the fixed namespace', code='unauthorized_workload')
    uid = _require_text(metadata.get('uid'), f'{label} UID')
    if uid in seen_uids:
        _fail(f'{label} has a duplicate UID')
    seen_uids.add(uid)
    if metadata.get('deletionTimestamp') is not None:
        _fail(f'{label} is terminating')
    return name, uid


def _controller_owner(metadata, *, kind: str, api_version: str,
                      label: str) -> tuple[str, str]:
    owners = _require_list(
        metadata.get('ownerReferences'), f'{label} ownerReferences',
        max_items=_OWNER_REFERENCES_MAX,
    )
    if len(owners) != 1:
        _fail(f'{label} must have exactly one controller ownerReference')
    owner = _require_mapping(owners[0], f'{label} ownerReference')
    if owner.get('controller') is not True:
        _fail(f'{label} ownerReference controller must be true')
    if owner.get('kind') != kind:
        _fail(f'{label} ownerReference kind is not {kind}',
              code='unauthorized_workload')
    if 'apiVersion' in owner and owner.get('apiVersion') != api_version:
        _fail(f'{label} ownerReference apiVersion is invalid')
    name = _require_text(owner.get('name'), f'{label} ownerReference name')
    uid = _require_text(owner.get('uid'), f'{label} ownerReference UID')
    return name, uid


def _parse_labels(value, label: str) -> dict[str, str]:
    labels = _require_mapping(value, label)
    if len(labels) > 128:
        _fail(f'{label} exceeds the label bound')
    result = {}
    for key, item in labels.items():
        key_text = _require_text(key, f'{label} key',
                                 max_length=MAX_LABEL_LENGTH)
        if not isinstance(item, str):
            _fail(f'{label} value for {key_text} must be a string')
        _require_text(item, f'{label} value for {key_text}',
                      allow_empty=True, max_length=MAX_LABEL_LENGTH)
        result[key_text] = item
    return result


def _parse_selector(value, label: str) -> _Selector:
    selector = _require_mapping(value, label)
    unknown = set(selector) - _SELECTOR_KEYS
    if unknown:
        _fail(f'{label} has an unsupported selector field')
    match_labels: list[tuple[str, str]] = []
    if 'matchLabels' in selector:
        raw_labels = _require_mapping(selector['matchLabels'],
                                      f'{label} matchLabels')
        for key, item in raw_labels.items():
            key_text = _require_text(key, f'{label} matchLabels key',
                                     max_length=MAX_LABEL_LENGTH)
            if not isinstance(item, str):
                _fail(f'{label} matchLabels value must be a string')
            _require_text(item, f'{label} matchLabels value',
                          allow_empty=True, max_length=MAX_LABEL_LENGTH)
            match_labels.append((key_text, item))
    expressions: list[tuple[str, str, tuple[str, ...]]] = []
    if 'matchExpressions' in selector:
        raw_expressions = _require_list(
            selector['matchExpressions'], f'{label} matchExpressions',
            max_items=64,
        )
        for raw in raw_expressions:
            entry = _require_mapping(raw, f'{label} matchExpression')
            if set(entry) - {'key', 'operator', 'values'}:
                _fail(f'{label} matchExpression has an unsupported field')
            key = _require_text(entry.get('key'), f'{label} matchExpression key',
                                max_length=MAX_LABEL_LENGTH)
            operator = entry.get('operator')
            if not isinstance(operator, str) or operator not in _SELECTOR_OPERATORS:
                _fail(f'{label} matchExpression operator is invalid')
            values_raw = entry.get('values')
            values: list[str] = []
            if operator in ('In', 'NotIn'):
                if not isinstance(values_raw, list) or not values_raw:
                    _fail(f'{label} matchExpression {operator} needs values')
                if len(values_raw) > 64:
                    _fail(f'{label} matchExpression values exceed the bound')
                for raw_value in values_raw:
                    if not isinstance(raw_value, str):
                        _fail(f'{label} matchExpression value must be a string')
                    _require_text(raw_value, f'{label} matchExpression value',
                                  allow_empty=True, max_length=MAX_LABEL_LENGTH)
                    if raw_value in values:
                        _fail(f'{label} matchExpression has duplicate values')
                    values.append(raw_value)
            elif values_raw not in (None, []):
                _fail(f'{label} matchExpression {operator} forbids values')
            expressions.append((key, operator, tuple(values)))
    parsed = _Selector(tuple(match_labels), tuple(expressions))
    if not parsed.match_labels and not parsed.expressions:
        _fail(f'{label} must not be an empty selector')
    if not _selector_satisfiable(parsed):
        _fail(f'{label} is contradictory')
    return parsed


def _selector_keys(selector: _Selector) -> set[str]:
    keys = {key for key, _value in selector.match_labels}
    keys.update(key for key, _operator, _values in selector.expressions)
    return keys


def _selector_key_values(selector: _Selector, key: str) -> set[str]:
    values = {value for k, value in selector.match_labels if k == key}
    for k, operator, raw_values in selector.expressions:
        if k == key and operator in ('In', 'NotIn'):
            values.update(raw_values)
    return values


def _fresh_probe_value(excluded: set[str]) -> str:
    candidate = 'vault-inventory-selector-probe'
    while candidate in excluded:
        candidate += '-x'
    return candidate


def _selector_key_ok(selector: _Selector, key: str,
                     present: bool, value: str | None) -> bool:
    for k, required in selector.match_labels:
        if k == key and (not present or value != required):
            return False
    for k, operator, values in selector.expressions:
        if k != key:
            continue
        if operator == 'In':
            if not present or value not in values:
                return False
        elif operator == 'NotIn':
            if present and value in values:
                return False
        elif operator == 'Exists':
            if not present:
                return False
        elif operator == 'DoesNotExist':
            if present:
                return False
    return True


def _requirement_ok(operator: str, values: tuple[str, ...],
                    present: bool, value: str | None) -> bool:
    if operator == 'In':
        return present and value in values
    if operator == 'NotIn':
        return not present or value not in values
    if operator == 'Exists':
        return present
    if operator == 'DoesNotExist':
        return not present
    return False


def _assignments_for_keys(values: set[str]) -> tuple[tuple[bool, str | None], ...]:
    probe = _fresh_probe_value(values)
    ordered = [(False, None)]
    ordered.extend((True, item) for item in sorted(values))
    ordered.append((True, probe))
    return tuple(ordered)


def _selector_satisfiable(selector: _Selector) -> bool:
    for key in _selector_keys(selector):
        values = _selector_key_values(selector, key)
        if not any(
            _selector_key_ok(selector, key, present, value)
            for present, value in _assignments_for_keys(values)
        ):
            return False
    return True


def _selectors_overlap(left: _Selector, right: _Selector) -> bool:
    for key in _selector_keys(left) | _selector_keys(right):
        values = _selector_key_values(left, key) | _selector_key_values(right, key)
        if not any(
            _selector_key_ok(left, key, present, value)
            and _selector_key_ok(right, key, present, value)
            for present, value in _assignments_for_keys(values)
        ):
            return False
    return True


def _selector_matches(selector: _Selector, labels: Mapping[str, str]) -> bool:
    for key, required in selector.match_labels:
        if labels.get(key) != required:
            return False
    for key, operator, values in selector.expressions:
        present = key in labels
        if not _requirement_ok(operator, values, present, labels.get(key)):
            return False
    return True


def _selector_implies(narrow: _Selector, broad: _Selector) -> bool:
    for key, operator, values in broad.requirements():
        candidates = _selector_key_values(narrow, key) | set(values)
        for present, value in _assignments_for_keys(candidates):
            if (_selector_key_ok(narrow, key, present, value)
                    and not _requirement_ok(operator, values, present, value)):
                return False
    return True


def _templates_container_names(template, selector: _Selector,
                               label: str) -> tuple[str, ...] | None:
    if template is None:
        return None
    template_map = _require_mapping(template, label)
    metadata = template_map.get('metadata')
    if metadata is not None:
        metadata_map = _require_mapping(metadata, f'{label} metadata')
        labels = metadata_map.get('labels')
        if labels is not None:
            parsed_labels = _parse_labels(labels, f'{label} labels')
            if not _selector_matches(selector, parsed_labels):
                _fail(f'{label} labels do not match the selector')
    spec = template_map.get('spec')
    if spec is None:
        return None
    spec_map = _require_mapping(spec, f'{label} spec')
    containers = spec_map.get('containers')
    if containers is None:
        return None
    return _container_spec_names(containers, f'{label} containers')


def _container_spec_names(containers, label: str) -> tuple[str, ...]:
    raw = _require_list(containers, label, max_items=MAX_CONTAINERS)
    if not raw:
        _fail(f'{label} must not be empty')
    names: list[str] = []
    for raw_container in raw:
        container = _require_mapping(raw_container, label)
        name = _require_text(container.get('name'), f'{label} name')
        if name in names:
            _fail(f'{label} has a duplicate container name')
        names.append(name)
    return tuple(names)


def _parse_pod_containers(spec, label: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    names = _container_spec_names(spec.get('containers'), f'{label} containers')
    init_names: list[str] = []
    init_raw = spec.get('initContainers')
    if init_raw is not None:
        init_list = _require_list(init_raw, f'{label} initContainers',
                                  max_items=MAX_CONTAINERS)
        for raw_container in init_list:
            container = _require_mapping(raw_container, f'{label} initContainer')
            name = _require_text(container.get('name'),
                                 f'{label} initContainer name')
            if name in init_names or name in names:
                _fail(f'{label} has a duplicate initContainer name')
            init_names.append(name)
    ephemeral = spec.get('ephemeralContainers')
    if ephemeral not in (None, []):
        if not isinstance(ephemeral, list) or len(ephemeral) > MAX_CONTAINERS:
            _fail(f'{label} ephemeralContainers are malformed')
        if ephemeral:
            _fail(f'{label} ephemeralContainers are not supported')
    return names, tuple(init_names)


def _parse_conditions(status, label: str) -> None:
    conditions = _require_list(status.get('conditions'),
                               f'{label} conditions', max_items=MAX_CONDITIONS)
    if not conditions:
        _fail(f'{label} has no conditions')
    seen: set[str] = set()
    ready = False
    for raw in conditions:
        condition = _require_mapping(raw, f'{label} condition')
        condition_type = _require_text(condition.get('type'),
                                       f'{label} condition type')
        condition_status = condition.get('status')
        if condition_status not in ('True', 'False', 'Unknown'):
            _fail(f'{label} condition status is invalid')
        if condition_type in seen:
            _fail(f'{label} has a duplicate condition type')
        seen.add(condition_type)
        if condition_type == 'Ready':
            ready = True
            if condition_status != 'True':
                _fail(f'{label} is not Ready', code='producer_not_ready')
        elif condition_type in ('Initialized', 'ContainersReady', 'PodScheduled'):
            if condition_status != 'True':
                _fail(f'{label} condition {condition_type} is not True',
                      code='producer_not_ready')
    if not ready:
        _fail(f'{label} has no Ready condition')



def _parse_container_time(raw, label: str) -> datetime:
    value = _require_text(raw, label, max_length=128)
    try:
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        _fail(f'{label} must be a timezone-aware timestamp')
    if stamp.tzinfo is None or stamp.utcoffset() is None:
        _fail(f'{label} must be a timezone-aware timestamp')
    return stamp


def _parse_container_statuses(status, required_names: tuple[str, ...],
                              label: str,
                              seen_container_ids: set[str]) -> dict[str, tuple[str, str | None, int, str]]:
    raw_statuses = _require_list(
        status.get('containerStatuses'), f'{label} containerStatuses',
        max_items=MAX_CONTAINERS,
    )
    if len(raw_statuses) != len(required_names):
        _fail(f'{label} containerStatuses do not match required containers')
    parsed: dict[str, tuple[str, str | None, int, str]] = {}
    for raw in raw_statuses:
        container_status = _require_mapping(raw, f'{label} containerStatus')
        name = _require_text(container_status.get('name'),
                             f'{label} containerStatus name')
        if name in parsed or name not in required_names:
            _fail(f'{label} has an unknown or duplicate container status')
        ready = container_status.get('ready')
        if type(ready) is not bool:
            _fail(f'{label} container {name} ready field is malformed')
        if ready is not True:
            _fail(f'{label} container {name} is not ready',
                  code='producer_not_ready')
        state = _require_mapping(container_status.get('state'),
                                 f'{label} container {name} state')
        if set(state) - {'running', 'waiting', 'terminated'}:
            _fail(f'{label} container {name} has an unknown state')
        if 'waiting' in state or 'terminated' in state:
            _fail(f'{label} container {name} is not running')
        running = state.get('running')
        if not isinstance(running, Mapping):
            _fail(f'{label} container {name} has no running state')
        started_raw = running.get('startedAt')
        started = _parse_container_time(started_raw, f'{label} container {name} startedAt')
        restart_count = _strict_nonnegative(container_status.get('restartCount'),
            f'{label} container {name} restartCount', maximum=(1 << 31) - 1)
        container_id = _require_token(
            container_status.get('containerID'),
            f'{label} container {name} containerID',
            max_length=MAX_CONTAINER_ID_LENGTH,
        )
        last_state = container_status.get('lastState', {})
        previous = _require_mapping(last_state, f'{label} container {name} lastState')
        if previous:
            # A normal prior restart is not the current container. Bind the
            # baseline to the actual running container ID AND restart count.
            if set(previous) != {'terminated'} or restart_count == 0:
                _fail(f'{label} container {name} has inconsistent restart history')
            old = _require_mapping(previous['terminated'], f'{label} previous termination')
            old_id = _require_token(old.get('containerID'), f'{label} previous container ID',
                                    max_length=MAX_CONTAINER_ID_LENGTH)
            old_started = _parse_container_time(old.get('startedAt'), f'{label} previous startedAt')
            old_finished = _parse_container_time(old.get('finishedAt'), f'{label} previous finishedAt')
            _strict_nonnegative(old.get('exitCode'), f'{label} previous exitCode', maximum=(1 << 31) - 1)
            if old_id == container_id or old_started > old_finished or old_finished > started:
                _fail(f'{label} container {name} restart identity or order is inconsistent')
        elif restart_count != 0:
            _fail(f'{label} container {name} restart history is unavailable')
        if container_id in seen_container_ids:
            _fail(f'{label} has a duplicate container ID')
        seen_container_ids.add(container_id)
        image_id = container_status.get('imageID')
        parsed_image_id = None
        if image_id is not None:
            parsed_image_id = _require_token(
                image_id, f'{label} container {name} imageID',
                max_length=MAX_IMAGE_ID_LENGTH,
            )
        if container_status.get('image') is not None:
            _require_text(container_status.get('image'),
                          f'{label} container {name} image',
                          max_length=1024)
        parsed[name] = (container_id, parsed_image_id, restart_count, started_raw)
    if set(parsed) != set(required_names):
        _fail(f'{label} is missing a required container status')
    return parsed


def _validate_init_statuses(status, init_names: tuple[str, ...], label: str) -> None:
    raw_statuses = status.get('initContainerStatuses')
    if not init_names:
        if raw_statuses not in (None, []):
            _fail(f'{label} has unexpected initContainerStatuses')
        return
    statuses = _require_list(raw_statuses, f'{label} initContainerStatuses',
                             max_items=MAX_CONTAINERS)
    if len(statuses) != len(init_names):
        _fail(f'{label} initContainerStatuses do not match initContainers')
    seen: set[str] = set()
    for raw in statuses:
        init_status = _require_mapping(raw, f'{label} initContainerStatus')
        name = _require_text(init_status.get('name'),
                             f'{label} initContainerStatus name')
        if name in seen or name not in init_names:
            _fail(f'{label} has an unknown or duplicate initContainerStatus')
        seen.add(name)
        state = _require_mapping(init_status.get('state'),
                                 f'{label} init container {name} state')
        terminated = state.get('terminated')
        if not isinstance(terminated, Mapping):
            _fail(f'{label} init container {name} did not terminate')
        exit_code = terminated.get('exitCode')
        if type(exit_code) is not int or exit_code != 0:
            _fail(f'{label} init container {name} did not exit cleanly')


def _validate_deployment_counts(status, replicas: int, label: str) -> None:
    keys = ('replicas', 'updatedReplicas', 'readyReplicas', 'availableReplicas')
    if replicas > 0:
        for key in keys:
            if key not in status:
                _fail(f'{label} status is missing {key}')
            value = _strict_nonnegative(status[key], f'{label} {key}')
            if value != replicas:
                _fail(f'{label} {key} is inconsistent with desired replicas')
    else:
        for key in keys:
            if key in status:
                value = _strict_nonnegative(status[key], f'{label} {key}')
                if value != 0:
                    _fail(f'{label} is scaled to zero but {key} is non-zero')
    if 'unavailableReplicas' in status:
        value = _strict_nonnegative(status['unavailableReplicas'],
                                    f'{label} unavailableReplicas')
        if value != 0:
            _fail(f'{label} reports unavailable replicas')


def _validate_deployment_conditions(status, replicas: int, label: str) -> None:
    if 'conditions' not in status or status.get('conditions') is None:
        return
    conditions = _require_list(status.get('conditions'),
                               f'{label} conditions', max_items=MAX_CONDITIONS)
    seen: set[str] = set()
    for raw in conditions:
        condition = _require_mapping(raw, f'{label} condition')
        condition_type = _require_text(condition.get('type'),
                                       f'{label} condition type')
        condition_status = condition.get('status')
        if condition_status not in ('True', 'False', 'Unknown'):
            _fail(f'{label} condition status is invalid')
        if condition_type in seen:
            _fail(f'{label} has a duplicate condition type')
        seen.add(condition_type)
        if condition_type == 'ReplicaFailure' and condition_status == 'True':
            _fail(f'{label} reports ReplicaFailure')
        if replicas > 0 and condition_type in ('Available', 'Progressing'):
            if condition_status != 'True':
                _fail(f'{label} condition {condition_type} is not True',
                      code='producer_not_ready')


def _normalize_expected_uids(expected_uids, expected_deployment_uids) -> dict[str, str]:
    if expected_uids is not None and expected_deployment_uids is not None:
        _fail('provide only one expected Deployment UID mapping')
    raw = expected_uids if expected_uids is not None else expected_deployment_uids
    if raw is None:
        return {}
    if isinstance(raw, (str, bytes, bytearray)) or not isinstance(raw, Mapping):
        _fail('expected Deployment UIDs must be a mapping')
    result = {}
    for name, uid in raw.items():
        if not isinstance(name, str) or name not in q.FIXED_DEPLOYMENTS:
            _fail('expected UID mapping names an unauthorized workload',
                  code='unauthorized_workload')
        result[name] = _require_text(uid, f'expected UID for {name}')
    return result


def parse_inventory_snapshot(
    deployments_raw,
    replicasets_raw,
    pods_raw,
    *,
    expected_uids: Mapping[str, str] | None = None,
    expected_deployment_uids: Mapping[str, str] | None = None,
) -> InventorySnapshot:
    """Parse the three bounded lists into exact states and container metadata."""
    expected = _normalize_expected_uids(expected_uids, expected_deployment_uids)
    seen_uids: set[str] = set()

    deployment_items = _extract_list_items(
        deployments_raw,
        max_bytes=MAX_DEPLOYMENTS_BYTES,
        max_items=MAX_DEPLOYMENTS_ITEMS,
        allowed_headers=(('v1', 'List'), ('apps/v1', 'DeploymentList')),
        label='Deployments JSON',
    )
    deployments: dict[str, _Deployment] = {}
    selectors: dict[str, _Selector] = {}
    for index, raw_item in enumerate(deployment_items, 1):
        label = f'Deployment item {index}'
        obj, metadata = _typed_object(
            raw_item, api_version='apps/v1', kind='Deployment', label=label,
        )
        name, uid = _common_metadata(metadata, label, seen_uids)
        if name not in q.FIXED_DEPLOYMENTS:
            _fail(f'{label} is an unauthorized Deployment name',
                  code='unauthorized_workload')
        if name in deployments:
            _fail(f'{label} duplicates Deployment {name}')
        if name in expected and uid != expected[name]:
            _fail(f'Deployment {name} UID does not match trusted identity',
                  code='unexpected_replacement')
        spec = _require_mapping(obj.get('spec'), f'{label} spec')
        if 'paused' in spec:
            if type(spec['paused']) is not bool:
                _fail(f'{label} paused field is malformed')
            if spec['paused']:
                _fail(f'{label} is paused')
        replicas = _strict_nonnegative(spec.get('replicas'),
                                       f'{label} replicas')
        if replicas not in (0, EXPECTED_REPLICAS[name]):
            _fail(f'{label} replicas differ from the reviewed source')
        selector = _parse_selector(spec.get('selector'), f'{label} selector')
        template_names = _templates_container_names(
            spec.get('template'), selector, f'{label} template',
        )
        status = _require_mapping(obj.get('status'), f'{label} status')
        generation = _strict_nonnegative(
            metadata.get('generation'), f'{label} generation',
            maximum=MAX_GENERATION,
        )
        observed_generation = _strict_nonnegative(
            status.get('observedGeneration'), f'{label} observedGeneration',
            maximum=MAX_GENERATION,
        )
        if observed_generation != generation:
            _fail(f'{label} status is stale for generation {generation}')
        _validate_deployment_counts(status, replicas, label)
        _validate_deployment_conditions(status, replicas, label)
        deployments[name] = _Deployment(
            name=name, uid=uid, replicas=replicas, selector=selector,
            container_names=template_names,
        )
        selectors[name] = selector
    if set(deployments) != set(q.FIXED_DEPLOYMENTS):
        _fail('Deployment inventory is incomplete')
    fixed_names = list(q.FIXED_DEPLOYMENTS)
    for left_index, left_name in enumerate(fixed_names):
        for right_name in fixed_names[left_index + 1:]:
            if _selectors_overlap(selectors[left_name], selectors[right_name]):
                _fail(f'Deployments {left_name} and {right_name} have overlapping selectors')

    deployment_by_uid = {item.uid: item for item in deployments.values()}
    replicaset_items = _extract_list_items(
        replicasets_raw,
        max_bytes=MAX_REPLICASETS_BYTES,
        max_items=MAX_REPLICASETS_ITEMS,
        allowed_headers=(('v1', 'List'), ('apps/v1', 'ReplicaSetList')),
        label='ReplicaSets JSON',
    )
    replicasets: dict[str, _ReplicaSet] = {}
    seen_rs_names: set[str] = set()
    for index, raw_item in enumerate(replicaset_items, 1):
        label = f'ReplicaSet item {index}'
        obj, metadata = _typed_object(
            raw_item, api_version='apps/v1', kind='ReplicaSet', label=label,
        )
        name, uid = _common_metadata(metadata, label, seen_uids)
        if name in seen_rs_names:
            _fail(f'{label} duplicates ReplicaSet {name}')
        seen_rs_names.add(name)
        owner_name, owner_uid = _controller_owner(
            metadata, kind='Deployment', api_version='apps/v1', label=label,
        )
        deployment = deployment_by_uid.get(owner_uid)
        if deployment is None:
            _fail(f'{label} is owned by an unknown Deployment',
                  code='unauthorized_workload')
        if owner_name != deployment.name:
            _fail(f'{label} ownerReference name does not match its UID')
        spec = _require_mapping(obj.get('spec'), f'{label} spec')
        replicas = _strict_nonnegative(spec.get('replicas'),
                                       f'{label} replicas')
        selector = _parse_selector(spec.get('selector'), f'{label} selector')
        if not _selector_implies(selector, deployment.selector):
            _fail(f'{label} selector is not contained in its Deployment selector')
        template_names = _templates_container_names(
            spec.get('template'), selector, f'{label} template',
        )
        status_counts = []
        if 'status' in obj and obj.get('status') is not None:
            status = _require_mapping(obj.get('status'), f'{label} status')
            for key in ('replicas', 'readyReplicas', 'availableReplicas',
                        'fullyLabeledReplicas'):
                if key in status:
                    value = _strict_nonnegative(status[key],
                                                f'{label} {key}')
                    status_counts.append((key, value))
            if 'observedGeneration' in status:
                _strict_nonnegative(status['observedGeneration'],
                                    f'{label} observedGeneration',
                                    maximum=MAX_GENERATION)
        replicasets[uid] = _ReplicaSet(
            name=name, uid=uid, deployment_name=deployment.name,
            selector=selector, replicas=replicas,
            container_names=template_names,
            status_counts=tuple(status_counts),
        )

    pod_items = _extract_list_items(
        pods_raw,
        max_bytes=MAX_PODS_BYTES,
        max_items=MAX_PODS_ITEMS,
        allowed_headers=(('v1', 'List'), ('v1', 'PodList')),
        label='Pods JSON',
    )
    seen_pod_names: set[str] = set()
    seen_container_ids: set[str] = set()
    pods_by_deployment: dict[str, list[q.PodIdentity]] = {
        name: [] for name in q.FIXED_DEPLOYMENTS
    }
    pods_by_replicaset: dict[str, list[q.PodIdentity]] = {}
    containers: list[ContainerIdentity] = []
    for index, raw_item in enumerate(pod_items, 1):
        label = f'Pod item {index}'
        obj, metadata = _typed_object(
            raw_item, api_version='v1', kind='Pod', label=label,
        )
        name, uid = _common_metadata(metadata, label, seen_uids)
        if name in seen_pod_names:
            _fail(f'{label} duplicates Pod {name}')
        seen_pod_names.add(name)
        if metadata.get('labels') is None:
            _fail(f'{label} has no labels')
        labels = _parse_labels(metadata.get('labels'), f'{label} labels')
        owner_name, owner_uid = _controller_owner(
            metadata, kind='ReplicaSet', api_version='apps/v1', label=label,
        )
        replicaset = replicasets.get(owner_uid)
        if replicaset is None:
            _fail(f'{label} is owned by an unknown ReplicaSet',
                  code='unauthorized_workload')
        if owner_name != replicaset.name:
            _fail(f'{label} ownerReference name does not match its UID')
        deployment = deployments[replicaset.deployment_name]
        if not _selector_matches(replicaset.selector, labels):
            _fail(f'{label} labels do not match its ReplicaSet selector')
        if not _selector_matches(deployment.selector, labels):
            _fail(f'{label} labels do not match its Deployment selector')
        matching = [
            fixed_name for fixed_name in q.FIXED_DEPLOYMENTS
            if _selector_matches(selectors[fixed_name], labels)
        ]
        if matching != [deployment.name]:
            _fail(f'{label} labels do not identify the exact owning Deployment')
        spec = _require_mapping(obj.get('spec'), f'{label} spec')
        container_names, init_names = _parse_pod_containers(spec, label)
        if (deployment.container_names is not None
                and container_names != deployment.container_names):
            _fail(f'{label} containers differ from the Deployment template')
        if (replicaset.container_names is not None
                and container_names != replicaset.container_names):
            _fail(f'{label} containers differ from the ReplicaSet template')
        status = _require_mapping(obj.get('status'), f'{label} status')
        phase = status.get('phase')
        if not isinstance(phase, str) or not phase:
            _fail(f'{label} phase is malformed')
        if phase != 'Running':
            _fail(f'{label} is not Running', code='producer_not_ready')
        _parse_conditions(status, label)
        status_map = _parse_container_statuses(
            status, container_names, label, seen_container_ids,
        )
        _validate_init_statuses(status, init_names, label)
        pod_identity = q.PodIdentity(name=name, uid=uid)
        pods_by_deployment[deployment.name].append(pod_identity)
        pods_by_replicaset.setdefault(replicaset.uid, []).append(pod_identity)
        for container_name in container_names:
            container_id, image_id, restart_count, started_at = status_map[container_name]
            containers.append(ContainerIdentity(
                namespace=NAMESPACE,
                deployment_name=deployment.name,
                deployment_uid=deployment.uid,
                pod_name=name,
                pod_uid=uid,
                container_name=container_name,
                container_id=container_id,
                image_id=image_id,
                restart_count=restart_count, started_at=started_at,
            ))

    states: list[q.DeploymentState] = []
    for name in q.FIXED_DEPLOYMENTS:
        deployment = deployments[name]
        owned_replicasets = [
            item for item in replicasets.values()
            if item.deployment_name == name
        ]
        if not owned_replicasets:
            _fail(f'Deployment {name} has no ReplicaSet')
        active_replicasets = [
            item for item in owned_replicasets if item.replicas > 0
        ]
        if len(active_replicasets) > 1:
            _fail(f'Deployment {name} has multiple active ReplicaSets')
        if deployment.replicas > 0 and len(active_replicasets) != 1:
            _fail(f'Deployment {name} has no active ReplicaSet')
        for replicaset in owned_replicasets:
            owned_pods = pods_by_replicaset.get(replicaset.uid, [])
            if len(owned_pods) != replicaset.replicas:
                _fail(f'ReplicaSet {replicaset.name} pod count differs from spec')
            for key, value in replicaset.status_counts:
                if value != len(owned_pods):
                    _fail(f'ReplicaSet {replicaset.name} {key} differs from its Pods')
        if (deployment.replicas > 0
                and active_replicasets[0].replicas != deployment.replicas):
            _fail(f'Deployment {name} active ReplicaSet replicas differ')
        owned = pods_by_deployment[name]
        if len(owned) != deployment.replicas:
            _fail(f'Deployment {name} pod count differs from desired replicas')
        pods = tuple(sorted(owned, key=lambda item: item.name))
        states.append(q.DeploymentState(
            namespace=NAMESPACE,
            name=name,
            uid=deployment.uid,
            replicas=deployment.replicas,
            pods=pods,
            ready=(deployment.replicas > 0),
        ))

    order = {name: index for index, name in enumerate(q.FIXED_DEPLOYMENTS)}
    sorted_containers = tuple(sorted(
        containers,
        key=lambda item: (
            order[item.deployment_name], item.pod_name, item.container_name,
        ),
    ))
    return InventorySnapshot(
        deployments=tuple(states),
        containers=sorted_containers,
    )


def parse_inventory(
    deployments_raw,
    replicasets_raw,
    pods_raw,
    *,
    expected_uids: Mapping[str, str] | None = None,
    expected_deployment_uids: Mapping[str, str] | None = None,
) -> list[q.DeploymentState]:
    """Return the exact fixed DeploymentState list in reviewed workload order."""
    snapshot = parse_inventory_snapshot(
        deployments_raw, replicasets_raw, pods_raw,
        expected_uids=expected_uids,
        expected_deployment_uids=expected_deployment_uids,
    )
    return list(snapshot.deployments)


parse_kubernetes_inventory = parse_inventory
parse_inventory_with_containers = parse_inventory_snapshot


__all__ = [
    'ContainerIdentity',
    'EXPECTED_REPLICAS',
    'InventorySnapshot',
    'MAX_DEPLOYMENTS_BYTES',
    'MAX_PODS_BYTES',
    'MAX_REPLICASETS_BYTES',
    'NAMESPACE',
    'TrustedContainerIdentity',
    'parse_inventory',
    'parse_inventory_snapshot',
    'parse_inventory_with_containers',
    'parse_kubernetes_inventory',
]
