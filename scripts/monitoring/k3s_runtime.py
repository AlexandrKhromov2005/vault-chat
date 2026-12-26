"""Small k3s runtime adapter for the pure monitoring workload renderer.

The caller injects a ``kubectl`` callable (same calling convention as
``scripts/vps/cluster.py:kubectl``).  This module never starts subprocesses,
performs live cluster access itself, or writes files.  Secret values are read
only from the existing Compose secret paths and passed to ``kubectl`` on stdin.
"""
from __future__ import annotations

import base64
from collections.abc import Mapping
import json
from pathlib import Path
import re
from typing import Any

from scripts.monitoring import config, k3s_workloads, minio_token
from scripts.vps import cnpg_active_profile, cnpg_app_profile, cnpg_metrics

REPO_ROOT = Path(__file__).resolve().parents[2]
NAMESPACE = k3s_workloads.NAMESPACE
APP_NAMESPACE = k3s_workloads.APP_NAMESPACE
SECRET_NAME = 'vault-monitoring-secrets'
MINIO_SECRET_NAME = minio_token.SECRET_NAME
MINIO_SECRET_KEY = minio_token.SECRET_KEY
GRAFANA_PASSWORD_KEY = 'grafana_admin_password'
TELEGRAM_TOKEN_KEY = 'telegram_token'
GRAFANA_PASSWORD_PATH = Path('secrets/grafana_admin_password')
TELEGRAM_TOKEN_PATH = Path('secrets/monitoring/telegram_token')
TELEGRAM_CHAT_ID_PATH = Path('secrets/monitoring/telegram_chat_id')
CONFIG_PATHS = {
    key: (REPO_ROOT / 'scripts/monitoring/alerts.py' if key == 'alerts.py'
          else REPO_ROOT / 'deployments/monitoring' / key)
    for key in k3s_workloads.REQUIRED_CONFIG_KEYS
}
CNPG_DOMAINS = cnpg_metrics.DOMAINS
CNPG_CA_KEY = cnpg_metrics.CA_KEY
CNPG_APP_CA_SUFFIX = cnpg_app_profile.CA_CONFIGMAP_SUFFIX
CNPG_MONITORING_CA_SUFFIX = cnpg_metrics.CA_CONFIGMAP_SUFFIX
CNPG_PENDING_CA_ANNOTATION_KEY = 'vault-chat/cnpg-metrics-ca-status'
CNPG_PENDING_CA_ANNOTATION_VALUE = 'pending-operator-public-ca-copy-validation-rotation'
MAX_CA_BYTES = 65536
MAX_CA_OBSERVATION_BYTES = 2 * MAX_CA_BYTES
_PEM_TOKEN_RE = re.compile(
    r'-----BEGIN ([A-Z0-9 ]+)-----|-----END ([A-Z0-9 ]+)-----'
)
_PEM_BODY_RE = re.compile(r'[A-Za-z0-9+/=\s]+')


def _active_cnpg_profile(root: Path) -> Any:
    """Return the validated active CNPG profile, None if absent, else fail closed."""
    try:
        profile = cnpg_active_profile.read_active_profile(root)
    except cnpg_active_profile.CnpgActiveProfileError as error:
        raise ValueError(f'CNPG active profile marker is invalid: {error}') from None
    if profile is None:
        return None
    if not profile.active_marker or profile.stage_only or profile.source != 'active-marker':
        raise ValueError('CNPG active profile marker is not an activated profile')
    return profile


def _decode_observation(raw: Any, label: str) -> str:
    if isinstance(raw, bytes):
        if len(raw) > MAX_CA_OBSERVATION_BYTES:
            raise RuntimeError(f'{label} exceeds the size bound')
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            raise RuntimeError(f'{label} is not valid UTF-8') from None
    elif isinstance(raw, str):
        try:
            encoded = raw.encode('utf-8')
        except UnicodeEncodeError:
            raise RuntimeError(f'{label} is not valid UTF-8 text') from None
        if len(encoded) > MAX_CA_OBSERVATION_BYTES:
            raise RuntimeError(f'{label} exceeds the size bound')
        text = raw
    else:
        raise RuntimeError(f'{label} must be text or bytes')
    if '\x00' in text or not text.strip():
        raise RuntimeError(f'{label} is empty or malformed')
    return text


def _reject_constant(_value: str) -> None:
    raise ValueError('non-finite number')


def _without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def _parse_observation_object(raw: Any, label: str) -> dict[str, Any]:
    text = _decode_observation(raw, label)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_without_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, RecursionError, UnicodeError, ValueError):
        raise RuntimeError(f'{label} is malformed') from None
    if not isinstance(parsed, Mapping):
        raise RuntimeError(f'{label} must be a JSON object')
    return dict(parsed)


def _validate_public_ca(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise RuntimeError(f'{label} must contain a public CA certificate')
    try:
        size = len(value.encode('utf-8'))
    except UnicodeEncodeError:
        raise RuntimeError(f'{label} is not valid UTF-8 text') from None
    if size > MAX_CA_BYTES:
        raise RuntimeError(f'{label} exceeds the size bound')
    if '\x00' in value or 'PRIVATE KEY' in value.upper():
        raise RuntimeError(f'{label} must contain only a public certificate, never a private key')
    tokens = list(_PEM_TOKEN_RE.finditer(value))
    if not tokens:
        raise RuntimeError(f'{label} must contain a PEM public certificate')
    position = 0
    index = 0
    count = 0
    while index < len(tokens):
        begin = tokens[index]
        if begin.group(1) != 'CERTIFICATE':
            raise RuntimeError(f'{label} must contain only public CERTIFICATE blocks')
        if value[position:begin.start()].strip():
            raise RuntimeError(f'{label} contains unexpected non-certificate data')
        if index + 1 >= len(tokens):
            raise RuntimeError(f'{label} contains an unterminated certificate block')
        end = tokens[index + 1]
        if end.group(2) != 'CERTIFICATE':
            raise RuntimeError(f'{label} must contain only public CERTIFICATE blocks')
        body = value[begin.end():end.start()]
        if not body.strip() or not _PEM_BODY_RE.fullmatch(body):
            raise RuntimeError(f'{label} has malformed certificate content')
        count += 1
        position = end.end()
        index += 2
    if value[position:].strip() or count < 1:
        raise RuntimeError(f'{label} contains unexpected trailing data')
    return value


def _static_config_texts() -> dict[str, str]:
    return {key: path.read_text(encoding='utf-8') for key, path in CONFIG_PATHS.items()}


def _telegram_chat_id(root: Path) -> int | None:
    token = root / TELEGRAM_TOKEN_PATH
    chat = root / TELEGRAM_CHAT_ID_PATH
    if token.exists() != chat.exists():
        raise ValueError('Telegram requires both telegram_token and telegram_chat_id files')
    if not token.exists():
        return None
    if not token.is_file() or not chat.is_file():
        raise ValueError('Telegram configuration must use regular files')
    try:
        chat_id = int(chat.read_text(encoding='utf-8').strip())
    except (OSError, ValueError):
        raise ValueError('Invalid Telegram chat_id') from None
    if chat_id == 0 or not -(2 ** 63) <= chat_id < 2 ** 63:
        raise ValueError('Invalid Telegram chat_id')
    return chat_id


def _render_with_profile(
    root: Path,
    public_ip: str,
    telegram_egress_cidrs: Any,
    profile: Any,
    ha: bool = False,
) -> tuple[dict[str, Any], bool]:
    if not isinstance(ha, bool):
        raise ValueError('ha must be a boolean')
    if profile is not None and ha:
        raise ValueError(
            'active CNPG profile and NATS HA profile cannot be combined'
        )
    chat_id = _telegram_chat_id(root)
    secret_refs: dict[str, Any] = {
        'grafana': {'name': SECRET_NAME, 'key': GRAFANA_PASSWORD_KEY},
    }
    if chat_id is not None:
        secret_refs['telegram'] = {
            'token': {'name': SECRET_NAME, 'key': TELEGRAM_TOKEN_KEY},
            'chat_id': chat_id,
        }
    manifest = k3s_workloads.render(
        config.settings(root),
        public_ip,
        _static_config_texts(),
        secret_refs,
        telegram_egress_cidrs=telegram_egress_cidrs,
        cnpg=profile is not None,
        ha=ha,
    )
    return manifest, chat_id is not None


def _render(
    root: Path,
    public_ip: str,
    telegram_egress_cidrs: Any,
    ha: bool = False,
) -> tuple[dict[str, Any], bool]:
    if not isinstance(ha, bool):
        raise ValueError('ha must be a boolean')
    return _render_with_profile(
        root, public_ip, telegram_egress_cidrs, _active_cnpg_profile(root), ha=ha,
    )


def render(
    root: Path | str,
    public_ip: str,
    *,
    telegram_egress_cidrs: Any = None,
    ha: bool = False,
) -> dict[str, Any]:
    """Render the monitoring List using fixed repository static config files.

    ``ha`` is the explicit validated NATS HA monitoring profile selected only
    by the private marker; the default standalone profile is unchanged.
    """
    return _render(Path(root), public_ip, telegram_egress_cidrs, ha)[0]


def _read_secret(root: Path, relative: Path, label: str) -> bytes:
    try:
        value = (root / relative).read_bytes()
    except OSError:
        raise RuntimeError(f'{label} file is missing or unreadable') from None
    if not value.strip():
        raise RuntimeError(f'{label} file is empty')
    return value


def _secret_manifest(root: Path, has_telegram: bool) -> dict[str, Any]:
    values = {
        GRAFANA_PASSWORD_KEY: _read_secret(root, GRAFANA_PASSWORD_PATH, 'Grafana password'),
    }
    if has_telegram:
        values[TELEGRAM_TOKEN_KEY] = _read_secret(root, TELEGRAM_TOKEN_PATH, 'Telegram token')
    return {
        'apiVersion': 'v1',
        'kind': 'Secret',
        'type': 'Opaque',
        'metadata': {'name': SECRET_NAME, 'namespace': NAMESPACE},
        'data': {key: base64.b64encode(value).decode('ascii') for key, value in values.items()},
    }


def _minio_secret_manifest(root: Path) -> dict[str, Any]:
    failed = False
    document: dict[str, Any] | None = None
    try:
        token = minio_token.issue_token(root)
        document = minio_token.secret_document(token)
    except Exception:
        failed = True
    if failed or document is None:
        raise RuntimeError('building MinIO metrics Secret failed')
    return document


def _kubectl_apply(kubectl: Any, document: dict[str, Any], namespace: str | None) -> None:
    kubectl(
        'apply', '--server-side', '--force-conflicts', '--field-manager=vault-monitoring',
        '-f', '-', namespace=namespace, stdin=json.dumps(document), capture=True,
    )


def _application_ca_name(domain: str) -> str:
    return f'{domain}{CNPG_APP_CA_SUFFIX}'


def _monitoring_ca_name(domain: str) -> str:
    return f'{domain}{CNPG_MONITORING_CA_SUFFIX}'


def _validated_application_ca_configmap(
    kubectl: Any, domain: str,
) -> str:
    name = _application_ca_name(domain)
    label = f'CNPG application public CA ConfigMap {name}'
    try:
        output = kubectl(
            'get', 'configmap', name, '-o', 'json',
            namespace=APP_NAMESPACE, capture=True,
        )
    except Exception:
        raise RuntimeError(f'{label} is unavailable') from None
    document = _parse_observation_object(output, label)
    if (
        document.get('apiVersion') != 'v1'
        or document.get('kind') != 'ConfigMap'
    ):
        raise RuntimeError(f'{label} must be a core/v1 ConfigMap')
    metadata = document.get('metadata')
    if not isinstance(metadata, Mapping):
        raise RuntimeError(f'{label} metadata is malformed')
    if metadata.get('name') != name or metadata.get('namespace') != APP_NAMESPACE:
        raise RuntimeError(f'{label} identity does not match {APP_NAMESPACE}/{name}')
    if metadata.get('deletionTimestamp') is not None:
        raise RuntimeError(f'{label} is being deleted')
    if 'stringData' in document or 'binaryData' in document:
        raise RuntimeError(f'{label} must contain only data.ca.crt')
    data = document.get('data')
    if not isinstance(data, Mapping) or set(data) != {CNPG_CA_KEY}:
        raise RuntimeError(f'{label} must contain exactly data.ca.crt')
    return _validate_public_ca(data.get(CNPG_CA_KEY), f'{label} ca.crt')


def _load_verified_application_cas(kubectl: Any) -> dict[str, str]:
    return {
        domain: _validated_application_ca_configmap(kubectl, domain)
        for domain in CNPG_DOMAINS
    }


def _validate_pending_monitoring_ca(item: Any, domain: str) -> None:
    name = _monitoring_ca_name(domain)
    label = f'CNPG monitoring CA ConfigMap {name}'
    if not isinstance(item, Mapping):
        raise RuntimeError(f'{label} is malformed')
    if item.get('apiVersion') != 'v1' or item.get('kind') != 'ConfigMap':
        raise RuntimeError(f'{label} must be a core/v1 ConfigMap')
    metadata = item.get('metadata')
    if not isinstance(metadata, Mapping):
        raise RuntimeError(f'{label} metadata is malformed')
    if metadata.get('name') != name or metadata.get('namespace') != NAMESPACE:
        raise RuntimeError(f'{label} identity does not match {NAMESPACE}/{name}')
    if metadata.get('deletionTimestamp') is not None:
        raise RuntimeError(f'{label} is being deleted')
    if any(key in item for key in ('data', 'binaryData', 'stringData', 'secret')):
        raise RuntimeError(f'{label} must be a pending placeholder without certificate data')
    annotations = metadata.get('annotations')
    if (
        not isinstance(annotations, Mapping)
        or annotations.get(CNPG_PENDING_CA_ANNOTATION_KEY)
        != CNPG_PENDING_CA_ANNOTATION_VALUE
    ):
        raise RuntimeError(f'{label} is not the reviewed pending placeholder')


def _hydrate_monitoring_cas(
    items: list[Any],
    verified_cas: dict[str, str],
) -> list[Any]:
    expected = {
        _monitoring_ca_name(domain): domain for domain in CNPG_DOMAINS
    }
    application_names = {
        _application_ca_name(domain) for domain in CNPG_DOMAINS
    }
    found: set[str] = set()
    result: list[Any] = []
    for item in items:
        if isinstance(item, Mapping):
            metadata = item.get('metadata')
            if isinstance(metadata, Mapping):
                name = metadata.get('name')
                if name in application_names:
                    raise RuntimeError(
                        'monitoring apply must not overwrite application CNPG CA ConfigMaps'
                    )
                if item.get('kind') == 'ConfigMap' and name in expected:
                    domain = expected[name]
                    _validate_pending_monitoring_ca(item, domain)
                    if name in found:
                        raise RuntimeError(f'duplicate CNPG monitoring CA ConfigMap {name}')
                    found.add(name)
                    result.append({
                        'apiVersion': 'v1',
                        'kind': 'ConfigMap',
                        'metadata': {'name': name, 'namespace': NAMESPACE},
                        'data': {CNPG_CA_KEY: verified_cas[domain]},
                    })
                    continue
        result.append(item)
    if found != set(expected):
        raise RuntimeError(
            'exact four pending CNPG monitoring CA ConfigMaps are required for hydration'
        )
    return result


def apply(
    root: Path | str,
    public_ip: str,
    *,
    kubectl: Any,
    telegram_egress_cidrs: Any = None,
    ha: bool = False,
) -> None:
    """Apply namespace, then Secret, then the remaining workload List via stdin."""
    if not callable(kubectl):
        raise TypeError('kubectl must be callable')
    root = Path(root)
    if not isinstance(ha, bool):
        raise ValueError('ha must be a boolean')
    profile = _active_cnpg_profile(root)
    manifest, has_telegram = _render_with_profile(
        root, public_ip, telegram_egress_cidrs, profile, ha=ha,
    )
    secret = _secret_manifest(root, has_telegram)
    minio_secret = _minio_secret_manifest(root)
    namespace = next(item for item in manifest['items'] if item['kind'] == 'Namespace')
    remaining_items = [
        item for item in manifest['items'] if item['kind'] != 'Namespace'
    ]
    if profile is not None:
        verified_cas = _load_verified_application_cas(kubectl)
        remaining_items = _hydrate_monitoring_cas(remaining_items, verified_cas)
    remaining = {**manifest, 'items': remaining_items}

    _kubectl_apply(kubectl, namespace, None)
    failed = False
    try:
        _kubectl_apply(kubectl, secret, NAMESPACE)
    except Exception:
        failed = True
    if failed:
        raise RuntimeError('applying monitoring Secret failed; kubectl error suppressed')
    failed = False
    try:
        _kubectl_apply(kubectl, minio_secret, NAMESPACE)
    except Exception:
        failed = True
    if failed:
        raise RuntimeError('applying MinIO metrics Secret failed; kubectl error suppressed')
    _kubectl_apply(kubectl, remaining, NAMESPACE)


__all__ = [
    'CONFIG_PATHS',
    'GRAFANA_PASSWORD_PATH',
    'MINIO_SECRET_KEY',
    'MINIO_SECRET_NAME',
    'NAMESPACE',
    'SECRET_NAME',
    'TELEGRAM_CHAT_ID_PATH',
    'TELEGRAM_TOKEN_PATH',
    'apply',
    'render',
]
