"""Source-only CNPG active-profile runtime integration helper.

This module is the next bounded integration step after the reviewed CNPG
profiles.  It does not edit ``cluster.py``, install or activate CloudNativePG,
write markers, apply manifests, restore data or fall back to a legacy profile.
Later ``cluster.py`` ``up``/``restart`` integration must call the active-marker
guard before any normal reconciliation only when ``.env.cnpg`` is already
activated, then apply the returned JSON streams.  Monitoring wiring, backup and
restore execution, actual restore/rollback drills and the operator installation
remain explicitly pending later reviewed work.

The two public capabilities are:

* a strict, bounded JSON stream parser and pure plan builder.  The builder calls
  the caller's existing ``cluster.render`` for the data, application and job
  layers, converts each rendered layer through an injected read-only
  ``kubectl create --dry-run=client --validate=false -o json -f -`` call (no
  writes and no PyYAML runtime dependency), composes the reviewed
  ``cnpg_operational_profile`` plan and returns deterministic JSON strings for
  apply.  Pending placeholder public-CA ConfigMaps are never applied; an
  existing verified public CA ConfigMap is preserved and never overwritten.
* a read-only activated-cluster guard using only injected ``kubectl get`` calls.
  The guard verifies the exact active marker profile (stage-only is accepted
  only through the explicit test interface), the exact ready operator image,
  four exact three-member strict-sync clusters on the same pinned PostgreSQL
  image, one primary plus two ready replicas with exact ``-rw`` Service and
  owned EndpointSlice UID correlation, per-domain public CA ConfigMap data with
  no private key, old singleton StatefulSets absent or scaled to zero with no
  old pods, standalone NATS only and SIEM not activated.

No Secret object or raw Secret value is accepted, rendered or returned.  Live
application Deployments may already be adapted; the plan is always built from
the source render, never from live templates.  Unavailable observations fail
closed.  There is no automatic fallback, restore, marker write or activation.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import re
from typing import Any, Callable

from scripts.vps import cnpg_active_profile as active
from scripts.vps import cnpg_app_profile as app_profile
from scripts.vps import cnpg_backup_preflight as preflight
from scripts.vps import cnpg_four_profile as profiles
from scripts.vps import cnpg_network_profile as network
from scripts.vps import cnpg_operational_profile as operational

APP_NAMESPACE = profiles.APP_NAMESPACE
DOMAINS = profiles.DOMAINS
OPERATOR_NAMESPACE = network.OPERATOR_NAMESPACE
OPERATOR_DEPLOYMENT_NAME = 'cnpg-controller-manager'
OPERATOR_CONTAINER_NAME = 'manager'
OPERATOR_REPLICAS = 1
INSTANCE_COUNT = profiles.INSTANCES
PENDING_CA_ANNOTATION_KEY = 'vault-chat/ca-status'
PENDING_CA_ANNOTATION_VALUE = 'pending-operator-public-ca-copy-validation-rotation'
CA_CONFIGMAP_SUFFIX = app_profile.CA_CONFIGMAP_SUFFIX
CA_KEY = app_profile.CA_KEY
LAYERS = ('data', 'app', 'jobs')
APPLY_LAYERS = ('cnpg', 'data', 'app', 'jobs')
DRY_RUN_ARGUMENTS = (
    'create', '--dry-run=client', '--validate=false', '-o', 'json', '-f', '-',
)
MAX_STREAM_BYTES = 4 * 1024 * 1024
MAX_OBSERVATION_BYTES = 4 * 1024 * 1024
MAX_RENDER_BYTES = 2 * 1024 * 1024
MAX_STREAM_OBJECTS = operational.MAX_OBJECTS
MAX_CA_BYTES = 65536
MAX_GUARD_OBJECTS = 1024
MAX_GUARD_PODS = 64
MAX_GUARD_CONTAINERS = 64

ACTIVATION_PERFORMED = False
MARKER_WRITTEN = False
OPERATOR_INSTALLED = False
CLUSTER_MUTATED = False
RESTORE_IMPLEMENTED = False
RESTORE_PERFORMED = False
FALLBACK_PERFORMED = False

RUNTIME_STATUS = (
    'source-only CNPG active-profile runtime plan; guard required before any '
    'cluster.py reconciliation; not safe to apply standalone'
)
GUARD_STATUS = (
    'read-only activated CNPG cluster guard passed; no mutation performed'
)
PENDING_INTEGRATION = (
    'wire the active-marker guard before cluster.py up and restart reconciliation',
    'apply the returned JSON streams only after the guard and explicit operator approval',
    'monitoring workload and alert integration for CNPG native metrics',
    'backup and restore integration through the reviewed primary-aware executor',
    'reviewed operator installation and explicit active-profile activation',
    'public CA certificate copy, validation, lifecycle and rotation',
    'main CNPG NetworkPolicy List from verified Pod and API CIDRs',
    'actual restore and rollback drills after new acknowledged writes',
    'SIEM remains unchanged and outside this runtime stage',
)
LIMITATIONS = (
    'cluster.py up/restart are intentionally unchanged in this step',
    'monitoring is not wired or verified by this helper',
    'no operator installation, CNPG activation or marker write is implemented',
    'no automatic fallback, legacy restore or rollback is implemented',
    'actual backup transfer, restore and rollback evidence remains required',
    'SIEM stays inactive for this stage and NATS stays standalone',
)

_PRIVATE_KEY_PEM_RE = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')
_PEM_TOKEN_RE = re.compile(
    r'-----BEGIN ([A-Z0-9 ]+)-----|-----END ([A-Z0-9 ]+)-----'
)
_PEM_BODY_RE = re.compile(r'[A-Za-z0-9+/=\s]+')
_JSON_WHITESPACE = ' \t\r\n'


class CnpgRuntimeError(ValueError):
    """A runtime plan or guard observation is invalid; never echoes secrets."""


CNPGRuntimeError = CnpgRuntimeError


def _fail(message: str) -> None:
    raise CnpgRuntimeError(message)


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(f'{label} must be a JSON object')
    return value


def _reject_constant(_value: str) -> None:
    _fail('JSON input contains a non-finite number')


def _without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail('JSON input contains a duplicate key')
        result[key] = value
    return result


def _decode_observation(
    raw: Any,
    label: str,
    max_bytes: int,
    *,
    allow_empty: bool = False,
) -> str:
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
            _fail(f'{label} is not valid UTF-8 text')
        if len(encoded) > max_bytes:
            _fail(f'{label} exceeds the size bound')
        text = raw
    else:
        _fail(f'{label} must be text or bytes')
    if '\x00' in text:
        _fail(f'{label} contains a NUL byte')
    if not text.strip():
        if allow_empty:
            return ''
        _fail(f'{label} is empty')
    return text


def _validate_stream_resource(item: Any, label: str) -> None:
    if not isinstance(item, Mapping):
        _fail(f'{label} contains a non-object resource')
    api_version = item.get('apiVersion')
    kind = item.get('kind')
    if (
        not isinstance(api_version, str)
        or not api_version
        or api_version != api_version.strip()
        or len(api_version) > 128
    ):
        _fail(f'{label} contains a resource with an invalid apiVersion')
    if (
        not isinstance(kind, str)
        or not kind
        or kind != kind.strip()
        or len(kind) > 128
        or kind == 'List'
    ):
        _fail(f'{label} contains a resource with an invalid kind')
    if kind == 'Secret' or 'stringData' in item:
        _fail(f'{label} must not contain Secret resources or Secret data')
    metadata = item.get('metadata')
    if not isinstance(metadata, Mapping):
        _fail(f'{label} contains a resource with malformed metadata')
    name = metadata.get('name')
    if (
        not isinstance(name, str)
        or not name
        or name != name.strip()
        or len(name) > 253
    ):
        _fail(f'{label} contains a resource with an invalid metadata.name')
    namespace = metadata.get('namespace')
    if namespace is not None and (
        not isinstance(namespace, str)
        or not namespace
        or namespace != namespace.strip()
        or len(namespace) > 253
    ):
        _fail(f'{label} contains a resource with an invalid metadata.namespace')


def parse_json_stream(
    raw: Any,
    *,
    max_bytes: int = MAX_STREAM_BYTES,
    max_objects: int = MAX_STREAM_OBJECTS,
    label: str = 'kubectl dry-run JSON',
) -> list[dict[str, Any]]:
    """Strictly parse concatenated Kubernetes JSON objects or a v1 List.

    Real K3s ``kubectl create --dry-run=client --validate=false -o json -f -``
    emits one JSON object per input resource, concatenated in the stream (the
    five actual job resources are five objects).  A bounded core/v1 ``List`` is
    also accepted.  Duplicate keys, non-finite numbers, invalid top-level or
    resource types, Secrets, nested Lists, trailing malformed data, invalid
    UTF-8 and oversized streams are rejected.  No YAML parser is used.
    """
    if type(max_bytes) is not int or max_bytes <= 0:
        _fail('JSON stream byte bound is invalid')
    if type(max_objects) is not int or max_objects <= 0:
        _fail('JSON stream object bound is invalid')
    text = _decode_observation(raw, label, max_bytes)
    decoder = json.JSONDecoder(
        object_pairs_hook=_without_duplicate_keys,
        parse_constant=_reject_constant,
    )
    parsed_resources: list[dict[str, Any]] = []
    index = 0
    length = len(text)
    while True:
        while index < length and text[index] in _JSON_WHITESPACE:
            index += 1
        if index >= length:
            break
        try:
            value, end = decoder.raw_decode(text, index)
        except CnpgRuntimeError:
            raise
        except (json.JSONDecodeError, RecursionError, UnicodeError, ValueError):
            _fail(f'{label} is not valid JSON')
        index = end
        if not isinstance(value, dict):
            _fail(f'{label} must contain only JSON resource objects')
        if value.get('kind') == 'List':
            if value.get('apiVersion') != 'v1':
                _fail(f'{label} List must be core/v1')
            items = value.get('items')
            if not isinstance(items, list) or len(items) > max_objects:
                _fail(f'{label} List items are malformed or exceed the bound')
            for item in items:
                _validate_stream_resource(item, label)
                parsed_resources.append(item)
                if len(parsed_resources) > max_objects:
                    _fail(f'{label} exceeds the object bound')
        else:
            _validate_stream_resource(value, label)
            parsed_resources.append(value)
            if len(parsed_resources) > max_objects:
                _fail(f'{label} exceeds the object bound')
    if not parsed_resources:
        _fail(f'{label} contains no resources')
    return parsed_resources


parse_kubectl_json_stream = parse_json_stream
parse_dry_run_json = parse_json_stream


def _parse_json_object(
    raw: Any,
    *,
    label: str,
    max_bytes: int = MAX_OBSERVATION_BYTES,
) -> dict[str, Any]:
    text = _decode_observation(raw, label, max_bytes)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_without_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except CnpgRuntimeError:
        raise
    except (json.JSONDecodeError, RecursionError, UnicodeError):
        _fail(f'{label} is not valid JSON')
    if not isinstance(parsed, Mapping):
        _fail(f'{label} must be a JSON object')
    return dict(parsed)


def _validated_profile(profile: Any, *, active_only: bool) -> active.CnpgActiveProfile:
    if not isinstance(profile, active.CnpgActiveProfile):
        _fail('a validated CNPG profile is required')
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
    except (active.CnpgActiveProfileError, AttributeError, TypeError, ValueError):
        _fail('CNPG profile is invalid')
    if active_only and (
        not validated.active_marker
        or validated.stage_only
        or validated.source != 'active-marker'
    ):
        _fail('CNPG runtime plan requires an activated active-marker profile')
    return validated


def _ca_configmap_names() -> tuple[str, ...]:
    return tuple(
        profile.domain + CA_CONFIGMAP_SUFFIX
        for profile in profiles.domain_profiles()
    )


def _validate_public_ca_pem(value: Any, label: str) -> None:
    if not isinstance(value, str) or not value or len(value) > MAX_CA_BYTES:
        _fail(f'{label} must contain a bounded public CA certificate')
    if '\x00' in value or 'PRIVATE KEY' in value.upper():
        _fail(f'{label} must contain only a public certificate, never a private key')
    tokens = list(_PEM_TOKEN_RE.finditer(value))
    if not tokens:
        _fail(f'{label} must contain a PEM public certificate')
    position = 0
    index = 0
    count = 0
    while index < len(tokens):
        begin = tokens[index]
        if begin.group(1) != 'CERTIFICATE':
            _fail(f'{label} must contain only public CERTIFICATE blocks')
        if value[position:begin.start()].strip():
            _fail(f'{label} contains unexpected non-certificate data')
        if index + 1 >= len(tokens):
            _fail(f'{label} contains an unterminated certificate block')
        end = tokens[index + 1]
        if end.group(2) != 'CERTIFICATE':
            _fail(f'{label} must contain only public CERTIFICATE blocks')
        body = value[begin.end():end.start()]
        if not body.strip() or not _PEM_BODY_RE.fullmatch(body):
            _fail(f'{label} has malformed certificate content')
        count += 1
        position = end.end()
        index += 2
    if value[position:].strip() or count < 1:
        _fail(f'{label} contains unexpected trailing data')
    return None


def _validated_verified_ca_configmap(item: Any, name: str, label: str) -> None:
    obj = _mapping(item, label)
    if obj.get('apiVersion') != 'v1' or obj.get('kind') != 'ConfigMap':
        _fail(f'{label} must be a core/v1 ConfigMap')
    metadata = _mapping(obj.get('metadata'), f'{label} metadata')
    if metadata.get('name') != name or metadata.get('namespace') != APP_NAMESPACE:
        _fail(f'{label} identity does not match the fixed domain public CA ConfigMap')
    if metadata.get('deletionTimestamp') is not None:
        _fail(f'{label} is being deleted')
    if 'stringData' in obj or 'binaryData' in obj:
        _fail(f'{label} must contain only data.ca.crt')
    data = _mapping(obj.get('data'), f'{label} data')
    if set(data) != {CA_KEY}:
        _fail(f'{label} must contain exactly one ca.crt public certificate')
    _validate_public_ca_pem(data.get(CA_KEY), f'{label} ca.crt')


def _is_pending_ca_placeholder(item: Mapping[str, Any], name: str) -> bool:
    if item.get('apiVersion') != 'v1' or item.get('kind') != 'ConfigMap':
        return False
    metadata = item.get('metadata')
    if not isinstance(metadata, Mapping):
        return False
    if metadata.get('name') != name or metadata.get('namespace') != APP_NAMESPACE:
        return False
    if metadata.get('deletionTimestamp') is not None:
        return False
    if any(key in item for key in ('data', 'binaryData', 'stringData', 'secret')):
        return False
    annotations = metadata.get('annotations')
    return (
        isinstance(annotations, Mapping)
        and annotations.get(PENDING_CA_ANNOTATION_KEY)
        == PENDING_CA_ANNOTATION_VALUE
    )


def _assert_no_secret_material(value: Any, label: str) -> None:
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, Mapping):
            if node.get('kind') == 'Secret' or 'stringData' in node:
                _fail(f'{label} must not contain Secret resources or Secret data')
            for key, nested in node.items():
                if isinstance(key, str) and _PRIVATE_KEY_PEM_RE.search(key):
                    _fail(f'{label} must not contain private key material')
                stack.append(nested)
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, str) and _PRIVATE_KEY_PEM_RE.search(node):
            _fail(f'{label} must not contain private key material')


def _render_layer(
    layer: str,
    *,
    render: Callable[..., Any],
    values: Any,
    manifests: Any,
    kubectl: Callable[..., Any],
) -> list[dict[str, Any]]:
    if not callable(render) or not callable(kubectl):
        _fail('render and kubectl dependencies must be callable')
    if isinstance(manifests, Mapping):
        directory = manifests.get(layer)
    else:
        try:
            directory = manifests / layer
        except (TypeError, AttributeError):
            _fail('manifest layer directories are invalid')
    if directory is None:
        _fail(f'{layer} manifest directory is missing')
    try:
        rendered = render(directory, values)
    except Exception:
        _fail(f'{layer} layer could not be rendered')
    rendered_text = _decode_observation(
        rendered, f'{layer} rendered manifests', MAX_RENDER_BYTES,
    )
    try:
        output = kubectl(
            *DRY_RUN_ARGUMENTS,
            namespace=None,
            stdin=rendered_text,
            capture=True,
        )
    except Exception:
        _fail(f'{layer} client dry-run failed')
    output_text = _decode_observation(
        output, f'{layer} client dry-run JSON', MAX_STREAM_BYTES,
    )
    return parse_json_stream(
        output_text,
        max_bytes=MAX_STREAM_BYTES,
        max_objects=MAX_STREAM_OBJECTS,
        label=f'{layer} client dry-run JSON',
    )


def _verified_ca_mapping(
    supplied: Any,
    names: tuple[str, ...],
) -> dict[str, Mapping[str, Any]]:
    if supplied is None:
        return {}
    if isinstance(supplied, Mapping):
        by_name = dict(supplied)
    elif isinstance(supplied, Sequence) and not isinstance(
        supplied, (str, bytes, bytearray),
    ):
        by_name = {}
        if len(supplied) > len(names):
            _fail('verified CA ConfigMap list exceeds the bound')
        for entry in supplied:
            obj = _mapping(entry, 'verified CA ConfigMap')
            metadata = _mapping(obj.get('metadata'), 'verified CA ConfigMap metadata')
            name = metadata.get('name')
            if not isinstance(name, str) or name in by_name:
                _fail('verified CA ConfigMap identity is invalid or duplicated')
            by_name[name] = obj
    else:
        _fail('verified CA ConfigMaps must be a bounded mapping or sequence')
    if set(by_name) != set(names):
        _fail('verified CA ConfigMaps must cover all four fixed domains exactly')
    for name in names:
        _validated_verified_ca_configmap(
            by_name[name], name, f'verified CA ConfigMap {name}',
        )
    return {name: by_name[name] for name in names}


def _filter_plan_ca_and_secrets(
    plan: Mapping[str, Any],
    *,
    verified_ca_configmaps: Any,
) -> tuple[list[str], list[str]]:
    names = _ca_configmap_names()
    verified = _verified_ca_mapping(verified_ca_configmaps, names)
    app = _mapping(plan.get('app'), 'application plan layer')
    items = app.get('items')
    if not isinstance(items, list):
        _fail('application plan layer items are malformed')
    filtered: list[dict[str, Any]] = []
    omitted: list[str] = []
    for item in items:
        obj = _mapping(item, 'application plan resource')
        metadata = obj.get('metadata')
        name = metadata.get('name') if isinstance(metadata, Mapping) else None
        if name in names:
            if _is_pending_ca_placeholder(obj, name):
                omitted.append(name)
                continue
            _fail('refusing to apply or overwrite a non-placeholder public CA ConfigMap')
        filtered.append(dict(obj))
    if len(omitted) != len(names) or set(omitted) != set(names):
        _fail('pending public CA placeholder ConfigMaps are missing from source render')
    app['items'] = filtered
    for layer in APPLY_LAYERS:
        section = _mapping(plan.get(layer), f'{layer} plan layer')
        layer_items = section.get('items')
        if not isinstance(layer_items, list):
            _fail(f'{layer} plan layer items are malformed')
        for item in layer_items:
            obj = _mapping(item, f'{layer} plan resource')
            metadata = obj.get('metadata')
            name = metadata.get('name') if isinstance(metadata, Mapping) else None
            if name in names:
                _fail('plan must never apply or overwrite an actual public CA ConfigMap')
        _assert_no_secret_material(section, f'{layer} plan layer')
    preserved = list(names) if verified else []
    return omitted, preserved


def render_apply_streams(plan: Any) -> dict[str, str]:
    """Return deterministic JSON text per apply layer; never renders Secrets."""
    if not isinstance(plan, Mapping):
        _fail('CNPG runtime plan must be a mapping')
    ca_names = _ca_configmap_names()
    streams: dict[str, str] = {}
    for layer in APPLY_LAYERS:
        obj = _mapping(plan.get(layer), f'{layer} plan layer')
        if (
            obj.get('apiVersion') != 'v1'
            or obj.get('kind') != 'List'
            or not isinstance(obj.get('items'), list)
        ):
            _fail(f'{layer} plan layer must be a bounded core/v1 List')
        if len(obj['items']) > MAX_GUARD_OBJECTS:
            _fail(f'{layer} plan layer exceeds the object bound')
        for item in obj['items']:
            resource = _mapping(item, f'{layer} plan resource')
            metadata = _mapping(resource.get('metadata'), f'{layer} resource metadata')
            if metadata.get('name') in ca_names:
                _fail('apply streams must not include a public CA ConfigMap')
        _assert_no_secret_material(obj, f'{layer} apply stream')
        streams[layer] = json.dumps(
            obj, sort_keys=True, ensure_ascii=False, separators=(',', ':'),
        )
    return streams


build_apply_streams = render_apply_streams
apply_json_streams = render_apply_streams


def build_runtime_plan(
    profile: Any,
    *,
    render: Callable[..., Any],
    values: Any,
    kubectl: Callable[..., Any],
    manifests: Any,
    verified_ca_configmaps: Any = None,
) -> dict[str, Any]:
    """Build the actual CNPG runtime plan from source render and read-only dry-run.

    ``profile`` must be the already validated active-marker profile.  The
    caller supplies its existing ``render`` function, values, manifest root and
    injected ``kubectl`` callable; every dry-run uses the exact client-only
    ``create --dry-run=client --validate=false -o json -f -`` arguments and
    never writes.  The returned plan contains deterministic JSON strings in
    ``apply`` for the CNPG, data, application and job layers.  Pending
    placeholder public CA ConfigMaps are omitted; supplied verified live public
    CAs are validated and preserved, never overwritten.
    """
    validated = _validated_profile(profile, active_only=True)
    data_items = _render_layer(
        'data', render=render, values=values, manifests=manifests, kubectl=kubectl,
    )
    app_items = _render_layer(
        'app', render=render, values=values, manifests=manifests, kubectl=kubectl,
    )
    job_items = _render_layer(
        'jobs', render=render, values=values, manifests=manifests, kubectl=kubectl,
    )
    try:
        plan = operational.build_operational_plan(
            validated, data_items, app_items, job_items,
        )
    except operational.CnpgOperationalProfileError as error:
        _fail(f'CNPG operational profile rejected rendered resources: {error}')
    omitted, preserved = _filter_plan_ca_and_secrets(
        plan, verified_ca_configmaps=verified_ca_configmaps,
    )
    streams = render_apply_streams(plan)
    return {
        'status': RUNTIME_STATUS,
        'activation': ACTIVATION_PERFORMED,
        'operator_installed': OPERATOR_INSTALLED,
        'cluster_mutated': CLUSTER_MUTATED,
        'marker_written': MARKER_WRITTEN,
        'restore_performed': RESTORE_PERFORMED,
        'fallback_performed': FALLBACK_PERFORMED,
        'profile': validated.as_dict(),
        'profile_source': validated.source,
        'active_marker': validated.active_marker,
        'stage_only': validated.stage_only,
        'omitted_pending_ca_configmaps': omitted,
        'preserved_ca_configmaps': preserved,
        'apply_order': list(APPLY_LAYERS),
        'apply': streams,
        'cnpg': plan['cnpg'],
        'data': plan['data'],
        'app': plan['app'],
        'jobs': plan['jobs'],
        'pending_integration': list(PENDING_INTEGRATION),
        'limitations': list(LIMITATIONS),
    }


def _kubectl_get_json(
    kubectl: Callable[..., Any],
    arguments: tuple[str, ...],
    *,
    namespace: str | None,
    label: str,
    allow_empty: bool = False,
) -> dict[str, Any] | None:
    if not callable(kubectl):
        _fail('kubectl dependency must be callable')
    try:
        output = kubectl('get', *arguments, '-o', 'json', namespace=namespace, capture=True)
    except Exception:
        _fail(f'{label} is unavailable')
    text = _decode_observation(
        output, label, MAX_OBSERVATION_BYTES, allow_empty=allow_empty,
    )
    if not text:
        return None
    return _parse_json_object(text, label=label)


def _list_items(
    obj: Any,
    label: str,
    *,
    kinds: tuple[str, ...],
    api_versions: tuple[str, ...],
    max_items: int,
    allow_empty: bool = True,
) -> list[Mapping[str, Any]]:
    data = _mapping(obj, label)
    if data.get('apiVersion') not in api_versions or data.get('kind') not in kinds:
        _fail(f'{label} has an unexpected list identity')
    items = data.get('items')
    if not isinstance(items, list) or len(items) > max_items:
        _fail(f'{label} items are malformed or exceed the bound')
    if not allow_empty and not items:
        _fail(f'{label} is empty')
    if any(not isinstance(item, Mapping) for item in items):
        _fail(f'{label} contains a non-object item')
    return list(items)


def _validate_operator(obj: Any, profile: active.CnpgActiveProfile) -> dict[str, Any]:
    deployment = _mapping(obj, 'CNPG operator Deployment observation')
    if (
        deployment.get('apiVersion') != 'apps/v1'
        or deployment.get('kind') != 'Deployment'
    ):
        _fail('CNPG operator observation must be an apps/v1 Deployment')
    metadata = _mapping(deployment.get('metadata'), 'CNPG operator Deployment metadata')
    if (
        metadata.get('name') != OPERATOR_DEPLOYMENT_NAME
        or metadata.get('namespace') != OPERATOR_NAMESPACE
    ):
        _fail('CNPG operator Deployment identity does not match cnpg-system')
    if metadata.get('deletionTimestamp') is not None:
        _fail('CNPG operator Deployment is being deleted')
    spec = _mapping(deployment.get('spec'), 'CNPG operator Deployment spec')
    if type(spec.get('replicas')) is not int or spec.get('replicas') != OPERATOR_REPLICAS:
        _fail('CNPG operator Deployment must declare exactly one replica')
    template = _mapping(spec.get('template'), 'CNPG operator pod template')
    template_metadata = _mapping(
        template.get('metadata'), 'CNPG operator pod template metadata',
    )
    labels = _mapping(template_metadata.get('labels'), 'CNPG operator pod labels')
    if (
        labels.get(network.OPERATOR_POD_LABEL_KEY)
        != network.OPERATOR_POD_LABEL_VALUE
    ):
        _fail('CNPG operator pod label does not match the reviewed selector')
    pod_spec = _mapping(template.get('spec'), 'CNPG operator pod spec')
    containers = pod_spec.get('containers')
    if not isinstance(containers, list) or len(containers) != 1:
        _fail('CNPG operator Deployment must declare exactly one container')
    container = _mapping(containers[0], 'CNPG operator container')
    if container.get('name') != OPERATOR_CONTAINER_NAME:
        _fail('CNPG operator container name does not match manager')
    if container.get('image') != profile.operator_image:
        _fail('CNPG operator declared image does not match the active profile')
    status = _mapping(deployment.get('status'), 'CNPG operator Deployment status')
    if type(status.get('readyReplicas')) is not int or status.get('readyReplicas') != 1:
        _fail('CNPG operator Deployment is not Ready')
    for key in ('replicas', 'updatedReplicas', 'availableReplicas'):
        if key in status and (type(status.get(key)) is not int or status.get(key) != 1):
            _fail('CNPG operator Deployment is not Ready')
    if 'unavailableReplicas' in status and (
        type(status.get('unavailableReplicas')) is not int
        or status.get('unavailableReplicas') != 0
    ):
        _fail('CNPG operator Deployment is not Ready')
    conditions = status.get('conditions')
    if conditions is not None:
        if not isinstance(conditions, list) or len(conditions) > 64:
            _fail('CNPG operator Deployment conditions are malformed')
        for condition in conditions:
            entry = _mapping(condition, 'CNPG operator Deployment condition')
            if entry.get('type') in ('Available', 'Ready') and entry.get('status') != 'True':
                _fail('CNPG operator Deployment is not Ready')
    return {
        'namespace': OPERATOR_NAMESPACE,
        'name': OPERATOR_DEPLOYMENT_NAME,
        'container': OPERATOR_CONTAINER_NAME,
        'image': profile.operator_image,
        'ready_replicas': 1,
    }


def _expected_cluster_sources(image: str) -> dict[str, dict[str, Any]]:
    try:
        manifests = profiles.build_manifests(image)
    except profiles.CnpgProfileError:
        _fail('reviewed CNPG four-cluster source rejected the pinned image')
    if (
        not isinstance(manifests, Mapping)
        or manifests.get('apiVersion') != 'v1'
        or manifests.get('kind') != 'List'
        or not isinstance(manifests.get('items'), list)
    ):
        _fail('reviewed CNPG four-cluster source is malformed')
    clusters: dict[str, dict[str, Any]] = {}
    expected_names = {profile.base for profile in profiles.domain_profiles()}
    for item in manifests['items']:
        if not isinstance(item, Mapping) or item.get('kind') != 'Cluster':
            continue
        metadata = item.get('metadata')
        if not isinstance(metadata, Mapping) or not isinstance(metadata.get('name'), str):
            _fail('reviewed CNPG Cluster source identity is malformed')
        name = metadata['name']
        if name in clusters:
            _fail('reviewed CNPG Cluster source has a duplicate identity')
        clusters[name] = dict(item)
    if set(clusters) != expected_names or len(clusters) != 4:
        _fail('reviewed CNPG source must contain exactly four fixed clusters')
    return clusters


def _validate_synchronous(value: Any, expected: Mapping[str, Any]) -> None:
    if not isinstance(value, Mapping) or set(value) != set(expected):
        _fail('CNPG strict synchronous replication spec differs from accepted source')
    for key in expected:
        if key not in value:
            _fail('CNPG strict synchronous replication spec differs from accepted source')
    method = value.get('method')
    number = value.get('number')
    durability = value.get('dataDurability')
    quorum = value.get('failoverQuorum')
    if (
        type(method) is not str
        or method != expected['method']
        or type(number) is not int
        or number != expected['number']
        or type(durability) is not str
        or durability != expected['dataDurability']
        or quorum is not True
        or expected.get('failoverQuorum') is not True
    ):
        _fail('CNPG strict synchronous replication spec differs from accepted source')


def _validate_cluster(
    obj: Any,
    profile: profiles.DomainProfile,
    expected: Mapping[str, Any],
    profile_images: active.CnpgActiveProfile,
) -> dict[str, Any]:
    cluster = _mapping(obj, f'{profile.domain} CNPG Cluster observation')
    if (
        cluster.get('apiVersion') != 'postgresql.cnpg.io/v1'
        or cluster.get('kind') != 'Cluster'
    ):
        _fail(f'{profile.domain} observation must be a postgresql.cnpg.io/v1 Cluster')
    metadata = _mapping(cluster.get('metadata'), f'{profile.domain} Cluster metadata')
    if (
        metadata.get('name') != profile.base
        or metadata.get('namespace') != profile.namespace
    ):
        _fail(f'{profile.domain} CNPG Cluster identity does not match the fixed namespace')
    if metadata.get('deletionTimestamp') is not None:
        _fail(f'{profile.domain} CNPG Cluster is being deleted')
    spec = _mapping(cluster.get('spec'), f'{profile.domain} Cluster spec')
    expected_spec = _mapping(expected.get('spec'), f'{profile.domain} source Cluster spec')
    if type(spec.get('instances')) is not int or spec.get('instances') != INSTANCE_COUNT:
        _fail(f'{profile.domain} CNPG Cluster must have exactly three instances')
    image_name = spec.get('imageName')
    if (
        not isinstance(image_name, str)
        or image_name != profile_images.postgres_image
        or image_name != expected_spec.get('imageName')
    ):
        _fail(f'{profile.domain} CNPG Cluster image does not match the pinned active image')
    if spec.get('enableSuperuserAccess') is not False:
        _fail(f'{profile.domain} CNPG Cluster must keep superuser access disabled')
    storage = _mapping(spec.get('storage'), f'{profile.domain} Cluster storage')
    expected_storage = _mapping(
        expected_spec.get('storage'), f'{profile.domain} source Cluster storage',
    )
    if (
        storage.get('size') != expected_storage.get('size')
        or storage.get('storageClass') != expected_storage.get('storageClass')
    ):
        _fail(f'{profile.domain} CNPG Cluster storage differs from accepted source')
    certificates = _mapping(
        spec.get('certificates'), f'{profile.domain} Cluster certificates',
    )
    if certificates != expected_spec.get('certificates'):
        _fail(f'{profile.domain} CNPG Cluster certificate names differ from accepted source')
    postgresql = _mapping(
        spec.get('postgresql'), f'{profile.domain} Cluster postgresql',
    )
    expected_postgresql = _mapping(
        expected_spec.get('postgresql'), f'{profile.domain} source postgresql',
    )
    _validate_synchronous(
        postgresql.get('synchronous'), expected_postgresql['synchronous'],
    )
    if postgresql.get('pg_hba') != expected_postgresql.get('pg_hba'):
        _fail(f'{profile.domain} CNPG Cluster pg_hba differs from accepted source')
    bootstrap = _mapping(spec.get('bootstrap'), f'{profile.domain} Cluster bootstrap')
    initdb = _mapping(bootstrap.get('initdb'), f'{profile.domain} Cluster initdb')
    if (
        initdb.get('database') != profile.database
        or initdb.get('owner') != profile.owner
        or initdb.get('dataChecksums') is not True
        or not isinstance(initdb.get('secret'), Mapping)
        or initdb['secret'].get('name') != profile.owner_secret_name
    ):
        _fail(f'{profile.domain} CNPG Cluster bootstrap identity differs from accepted source')
    managed = _mapping(spec.get('managed'), f'{profile.domain} Cluster managed')
    roles = managed.get('roles')
    if not isinstance(roles, list) or len(roles) != 1:
        _fail(f'{profile.domain} CNPG Cluster managed roles differ from accepted source')
    role = _mapping(roles[0], f'{profile.domain} Cluster managed role')
    if (
        role.get('name') != profile.runtime
        or not isinstance(role.get('passwordSecret'), Mapping)
        or role['passwordSecret'].get('name') != profile.runtime_secret_name
    ):
        _fail(f'{profile.domain} CNPG Cluster runtime role differs from accepted source')
    status = _mapping(cluster.get('status'), f'{profile.domain} Cluster status')
    for key in ('instances', 'readyInstances'):
        if type(status.get(key)) is not int or status.get(key) != INSTANCE_COUNT:
            _fail(f'{profile.domain} CNPG Cluster must report all three instances ready')
    return {
        'namespace': profile.namespace,
        'name': profile.base,
        'image': profile_images.postgres_image,
        'ready_instances': INSTANCE_COUNT,
        'strict_sync': True,
    }


def _validate_member_pod(
    pod: Any,
    profile: profiles.DomainProfile,
    validated: active.CnpgActiveProfile,
) -> None:
    obj = _mapping(pod, f'{profile.domain} CNPG Pod')
    metadata = _mapping(obj.get('metadata'), f'{profile.domain} CNPG Pod metadata')
    labels = _mapping(metadata.get('labels'), f'{profile.domain} CNPG Pod labels')
    if labels.get(preflight.CLUSTER_LABEL) != profile.base:
        _fail(f'{profile.domain} CNPG Pod cluster label differs from the fixed cluster')
    if labels.get(preflight.INSTANCE_ROLE_LABEL) not in (
        preflight.PRIMARY_ROLE_VALUE, preflight.REPLICA_ROLE_VALUE,
    ):
        _fail(f'{profile.domain} CNPG Pod role label is invalid')
    if metadata.get('deletionTimestamp') is not None:
        _fail(f'{profile.domain} CNPG member Pod is being deleted')
    status = _mapping(obj.get('status'), f'{profile.domain} CNPG Pod status')
    if status.get('phase') != 'Running':
        _fail(f'{profile.domain} CNPG member Pod is not Running')
    conditions = status.get('conditions')
    if not isinstance(conditions, list) or not conditions or len(conditions) > 64:
        _fail(f'{profile.domain} CNPG member Pod conditions are malformed')
    ready = []
    for condition in conditions:
        entry = _mapping(condition, f'{profile.domain} CNPG Pod condition')
        if entry.get('type') == 'Ready':
            ready.append(entry.get('status'))
    if ready != ['True']:
        _fail(f'{profile.domain} CNPG member Pod is not Ready')
    spec = _mapping(obj.get('spec'), f'{profile.domain} CNPG Pod spec')
    containers = spec.get('containers')
    if (
        not isinstance(containers, list)
        or not containers
        or len(containers) > MAX_GUARD_CONTAINERS
    ):
        _fail(f'{profile.domain} CNPG member Pod containers are malformed')
    postgres_containers = [
        entry for entry in containers
        if isinstance(entry, Mapping) and entry.get('name') == 'postgres'
    ]
    if len(postgres_containers) != 1:
        _fail(f'{profile.domain} CNPG member Pod must have one postgres container')
    if postgres_containers[0].get('image') != validated.postgres_image:
        _fail(f'{profile.domain} CNPG member Pod image differs from the pinned active image')


def _validate_domain_runtime(
    profile: profiles.DomainProfile,
    validated: active.CnpgActiveProfile,
    cluster_obj: Any,
    expected_cluster: Mapping[str, Any],
    *,
    kubectl: Callable[..., Any],
) -> dict[str, Any]:
    cluster_report = _validate_cluster(
        cluster_obj, profile, expected_cluster, validated,
    )
    service_name = profile.base + preflight.SERVICE_SUFFIX
    service = _kubectl_get_json(
        kubectl,
        ('service', service_name),
        namespace=profile.namespace,
        label=f'{profile.domain} primary -rw Service observation',
    )
    endpoint_slices = _kubectl_get_json(
        kubectl,
        (
            'endpointslices', '-l',
            f'{preflight.SERVICE_NAME_LABEL}={service_name}',
        ),
        namespace=profile.namespace,
        label=f'{profile.domain} primary EndpointSlice observation',
    )
    pods_obj = _kubectl_get_json(
        kubectl,
        (
            'pods', '-l',
            f'{preflight.CLUSTER_LABEL}={profile.base}',
        ),
        namespace=profile.namespace,
        label=f'{profile.domain} CNPG Pod observations',
    )
    try:
        routing = preflight.verify_primary_routing(
            profile.domain,
            service=service,
            pods=pods_obj,
            endpoint_slices=endpoint_slices,
        )
    except (
        preflight.CnpgBackupPreflightError,
        TypeError, KeyError, ValueError,
    ):
        _fail(f'{profile.domain} CNPG primary Service, EndpointSlice or Pod verification failed')
    items = _list_items(
        pods_obj,
        f'{profile.domain} CNPG Pods',
        kinds=('PodList', 'List'),
        api_versions=('v1',),
        max_items=MAX_GUARD_PODS,
        allow_empty=False,
    )
    if len(items) != INSTANCE_COUNT:
        _fail(f'{profile.domain} CNPG Cluster must have exactly three member Pods')
    replicas = 0
    for item in items:
        pod = _mapping(item, f'{profile.domain} CNPG Pod')
        metadata = _mapping(pod.get('metadata'), f'{profile.domain} CNPG Pod metadata')
        labels = _mapping(metadata.get('labels'), f'{profile.domain} CNPG Pod labels')
        role = labels.get(preflight.INSTANCE_ROLE_LABEL)
        _validate_member_pod(pod, profile, validated)
        if role == preflight.PRIMARY_ROLE_VALUE:
            continue
        if role == preflight.REPLICA_ROLE_VALUE:
            replicas += 1
            continue
        _fail(f'{profile.domain} CNPG member Pod role is invalid')
    if replicas != INSTANCE_COUNT - 1:
        _fail(f'{profile.domain} CNPG Cluster must have two ready replica Pods')
    ca_name = profile.domain + CA_CONFIGMAP_SUFFIX
    ca_configmap = _kubectl_get_json(
        kubectl,
        ('configmap', ca_name),
        namespace=APP_NAMESPACE,
        label=f'{profile.domain} public CA ConfigMap observation',
    )
    _validated_verified_ca_configmap(
        ca_configmap, ca_name, f'{profile.domain} public CA ConfigMap',
    )
    cluster_report.update({
        'primary_pod': routing.pod_name,
        'primary_pod_uid': routing.pod_uid,
        'primary_service_uid': routing.service_uid,
        'replica_pods': replicas,
    })
    return cluster_report


def _validate_legacy_singletons(
    kubectl: Callable[..., Any],
) -> dict[str, str]:
    states: dict[str, str] = {}
    for profile in profiles.domain_profiles():
        name = f'{profile.domain}-postgres'
        statefulset = _kubectl_get_json(
            kubectl,
            ('statefulset', name, '--ignore-not-found'),
            namespace=APP_NAMESPACE,
            label=f'legacy singleton StatefulSet {name} observation',
            allow_empty=True,
        )
        if statefulset is None:
            state = 'absent'
        else:
            obj = _mapping(statefulset, f'legacy singleton StatefulSet {name}')
            if obj.get('apiVersion') != 'apps/v1' or obj.get('kind') != 'StatefulSet':
                _fail(f'legacy singleton resource {name} has an invalid identity')
            metadata = _mapping(obj.get('metadata'), f'legacy singleton StatefulSet {name} metadata')
            if metadata.get('name') != name or metadata.get('namespace') != APP_NAMESPACE:
                _fail(f'legacy singleton StatefulSet {name} has an invalid identity')
            spec = _mapping(obj.get('spec'), f'legacy singleton StatefulSet {name} spec')
            replicas = spec.get('replicas')
            if type(replicas) is not int or replicas != 0:
                _fail(f'old singleton PostgreSQL StatefulSet {name} must be absent or scaled to zero')
            status = obj.get('status')
            if isinstance(status, Mapping):
                for key in ('replicas', 'readyReplicas', 'currentReplicas', 'updatedReplicas'):
                    value = status.get(key)
                    if value is not None and (type(value) is not int or value != 0):
                        _fail(f'old singleton PostgreSQL StatefulSet {name} still reports replicas')
            state = 'replicas-zero'
        pods_obj = _kubectl_get_json(
            kubectl,
            ('pods', '-l', f'app={name}'),
            namespace=APP_NAMESPACE,
            label=f'legacy singleton Pods {name} observation',
        )
        old_pods = _list_items(
            pods_obj,
            f'legacy singleton Pods {name}',
            kinds=('PodList', 'List'),
            api_versions=('v1',),
            max_items=MAX_GUARD_PODS,
            allow_empty=True,
        )
        if old_pods:
            _fail(f'old singleton PostgreSQL Pods for {name} still exist')
        states[name] = state
    return states


def _has_nats_ha_marker(obj: Mapping[str, Any]) -> bool:
    metadata = obj.get('metadata')
    if isinstance(metadata, Mapping):
        labels = metadata.get('labels')
        if isinstance(labels, Mapping) and labels.get('broker') == 'nats-ha':
            return True
    spec = obj.get('spec')
    if isinstance(spec, Mapping):
        selector = spec.get('selector')
        if isinstance(selector, Mapping):
            if selector.get('broker') == 'nats-ha':
                return True
            match_labels = selector.get('matchLabels')
            if isinstance(match_labels, Mapping) and match_labels.get('broker') == 'nats-ha':
                return True
        template = spec.get('template')
        if isinstance(template, Mapping):
            template_metadata = template.get('metadata')
            if isinstance(template_metadata, Mapping):
                template_labels = template_metadata.get('labels')
                if isinstance(template_labels, Mapping) and template_labels.get('broker') == 'nats-ha':
                    return True
    return False


def _validate_nats_and_siem(kubectl: Callable[..., Any]) -> None:
    siem_namespace = _kubectl_get_json(
        kubectl,
        ('namespace', 'vault-siem', '--ignore-not-found'),
        namespace=None,
        label='SIEM namespace observation',
        allow_empty=True,
    )
    if siem_namespace is not None:
        _fail('SIEM activation is rejected during this CNPG runtime stage')
    inventory = _kubectl_get_json(
        kubectl,
        (
            'deployments,statefulsets,daemonsets,services,networkpolicies,configmaps',
            '--all-namespaces',
        ),
        namespace=None,
        label='NATS and SIEM cluster inventory observation',
    )
    items = _list_items(
        inventory,
        'NATS and SIEM cluster inventory',
        kinds=('List',),
        api_versions=('v1',),
        max_items=MAX_GUARD_OBJECTS,
        allow_empty=True,
    )
    for item in items:
        obj = _mapping(item, 'NATS and SIEM inventory item')
        metadata = _mapping(obj.get('metadata'), 'NATS and SIEM inventory metadata')
        name = metadata.get('name')
        namespace = metadata.get('namespace')
        if not isinstance(name, str) or not name:
            _fail('NATS and SIEM inventory resource identity is malformed')
        if namespace is not None and not isinstance(namespace, str):
            _fail('NATS and SIEM inventory resource namespace is malformed')
        if (
            namespace == 'vault-siem'
            or (isinstance(namespace, str) and namespace.startswith('vault-siem'))
            or name.startswith('vault-siem')
            or name == 'opensearch'
        ):
            _fail('SIEM activation is rejected during this CNPG runtime stage')
        if (
            name.startswith('nats-ha')
            or name == 'nats-ha-config'
            or _has_nats_ha_marker(obj)
        ):
            _fail('NATS HA activation is rejected; standalone NATS only')
        if (
            obj.get('kind') == 'StatefulSet'
            and namespace == APP_NAMESPACE
            and name == 'nats'
        ):
            spec = _mapping(obj.get('spec'), 'standalone NATS StatefulSet spec')
            replicas = spec.get('replicas')
            if type(replicas) is not int or replicas != 1:
                _fail('standalone NATS StatefulSet must have exactly one replica')
    return None


def _guard_database_runtime(
    profile: active.CnpgActiveProfile,
    *,
    kubectl: Callable[..., Any],
) -> dict[str, Any]:
    validated = _validated_profile(profile, active_only=False)
    if not callable(kubectl):
        _fail('kubectl dependency must be callable')
    operator_obj = _kubectl_get_json(
        kubectl,
        ('deployment', OPERATOR_DEPLOYMENT_NAME),
        namespace=OPERATOR_NAMESPACE,
        label='CNPG operator Deployment observation',
    )
    operator_report = _validate_operator(operator_obj, validated)
    expected_clusters = _expected_cluster_sources(validated.postgres_image)
    clusters_report: dict[str, dict[str, Any]] = {}
    for domain_profile in profiles.domain_profiles():
        cluster_obj = _kubectl_get_json(
            kubectl,
            ('clusters.postgresql.cnpg.io', domain_profile.base),
            namespace=domain_profile.namespace,
            label=f'{domain_profile.domain} CNPG Cluster observation',
        )
        clusters_report[domain_profile.base] = _validate_domain_runtime(
            domain_profile,
            validated,
            cluster_obj,
            expected_clusters[domain_profile.base],
            kubectl=kubectl,
        )
    legacy_states = _validate_legacy_singletons(kubectl)
    return {
        'status': GUARD_STATUS,
        'profile': validated.as_dict(),
        'profile_source': validated.source,
        'active_marker': validated.active_marker,
        'stage_only': validated.stage_only,
        'operator': operator_report,
        'postgres_image': validated.postgres_image,
        'clusters': clusters_report,
        'ca_configmaps': list(_ca_configmap_names()),
        'legacy_statefulsets': legacy_states,
        'activation_performed': ACTIVATION_PERFORMED,
        'operator_installed': OPERATOR_INSTALLED,
        'cluster_mutated': CLUSTER_MUTATED,
        'marker_written': MARKER_WRITTEN,
        'restore_performed': RESTORE_PERFORMED,
        'fallback_performed': FALLBACK_PERFORMED,
        'pending_integration': list(PENDING_INTEGRATION),
        'limitations': list(LIMITATIONS),
    }


def _guard_profile(profile: active.CnpgActiveProfile, *, kubectl: Callable[..., Any]) -> dict[str, Any]:
    # The ordinary caller still rejects every HA/SIEM resource. The separate
    # staged combined verifier reuses only the independent database checks.
    report = _guard_database_runtime(profile, kubectl=kubectl)
    _validate_nats_and_siem(kubectl)
    return {**report, 'nats_profile': 'standalone', 'siem_active': False}


def guard_activated_cluster(
    root: Any = active.ROOT,
    *,
    kubectl: Callable[..., Any],
    stage_only: bool = False,
    stage_only_postgres_image: Any = None,
    stage_only_operator_image: Any = None,
    stage_only_storage_profile: Any = None,
    stage_only_nats_profile: Any = None,
) -> dict[str, Any]:
    """Read-only activated CNPG cluster guard; fails closed when unavailable.

    Normal use resolves the exact active marker and rejects stage-only.  The
    explicit ``stage_only`` parameters are the synthetic test interface and
    still produce a report marked ``stage_only=True``.  Only injected read-only
    ``kubectl get`` calls are performed; no marker, fallback, restore or apply
    action exists here.  The caller must invoke this guard before any normal
    ``cluster.py`` reconciliation.
    """
    if not callable(kubectl):
        _fail('kubectl dependency must be callable')
    try:
        profile = active.resolve_profile(
            root,
            stage_only=stage_only,
            stage_only_postgres_image=stage_only_postgres_image,
            stage_only_operator_image=stage_only_operator_image,
            stage_only_storage_profile=stage_only_storage_profile,
            stage_only_nats_profile=stage_only_nats_profile,
        )
    except active.CnpgActiveProfileError:
        _fail('CNPG active profile marker is absent, ambiguous or invalid')
    return _guard_profile(profile, kubectl=kubectl)


verify_activated_cluster = guard_activated_cluster
require_activated_cluster = guard_activated_cluster


def prepare_runtime_plan(
    root: Any = active.ROOT,
    *,
    kubectl: Callable[..., Any],
    render: Callable[..., Any],
    values: Any,
    manifests: Any,
    verified_ca_configmaps: Any = None,
) -> dict[str, Any]:
    """Resolve active marker, guard the cluster, then build the source plan.

    The guard runs completely before source render or any dry-run conversion.
    A failed or unavailable guard prevents every later step.  This helper never
    activates, writes, restores, falls back or applies anything.
    """
    if not callable(kubectl):
        _fail('kubectl dependency must be callable')
    try:
        profile = active.resolve_profile(root)
    except active.CnpgActiveProfileError:
        _fail('CNPG active profile marker is absent, ambiguous or invalid')
    guard = _guard_profile(profile, kubectl=kubectl)
    plan = build_runtime_plan(
        profile,
        render=render,
        values=values,
        kubectl=kubectl,
        manifests=manifests,
        verified_ca_configmaps=verified_ca_configmaps,
    )
    plan['preserved_ca_configmaps'] = list(guard['ca_configmaps'])
    plan['guard'] = guard
    return plan


prepare_reconciliation_plan = prepare_runtime_plan
build_and_guard_runtime_plan = prepare_runtime_plan


__all__ = [
    'ACTIVATION_PERFORMED',
    'APPLY_LAYERS',
    'APP_NAMESPACE',
    'CA_CONFIGMAP_SUFFIX',
    'CA_KEY',
    'CLUSTER_MUTATED',
    'CNPGRuntimeError',
    'CnpgRuntimeError',
    'DOMAINS',
    'DRY_RUN_ARGUMENTS',
    'FALLBACK_PERFORMED',
    'GUARD_STATUS',
    'INSTANCE_COUNT',
    'LAYERS',
    'LIMITATIONS',
    'MARKER_WRITTEN',
    'MAX_CA_BYTES',
    'MAX_GUARD_OBJECTS',
    'MAX_OBSERVATION_BYTES',
    'MAX_RENDER_BYTES',
    'MAX_STREAM_BYTES',
    'MAX_STREAM_OBJECTS',
    'OPERATOR_CONTAINER_NAME',
    'OPERATOR_DEPLOYMENT_NAME',
    'OPERATOR_INSTALLED',
    'OPERATOR_NAMESPACE',
    'PENDING_CA_ANNOTATION_KEY',
    'PENDING_CA_ANNOTATION_VALUE',
    'PENDING_INTEGRATION',
    'RESTORE_IMPLEMENTED',
    'RESTORE_PERFORMED',
    'RUNTIME_STATUS',
    'apply_json_streams',
    'build_and_guard_runtime_plan',
    'build_apply_streams',
    'build_runtime_plan',
    'guard_activated_cluster',
    'parse_dry_run_json',
    'parse_json_stream',
    'parse_kubectl_json_stream',
    'prepare_reconciliation_plan',
    'prepare_runtime_plan',
    'render_apply_streams',
    'require_activated_cluster',
    'verify_activated_cluster',
]
