"""Small k3s runtime adapter for the pure monitoring workload renderer.

The caller injects a ``kubectl`` callable (same calling convention as
``scripts/vps/cluster.py:kubectl``).  This module never starts subprocesses,
performs live cluster access itself, or writes files.  Secret values are read
only from the existing Compose secret paths and passed to ``kubectl`` on stdin.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from scripts.monitoring import config, k3s_workloads, minio_token

REPO_ROOT = Path(__file__).resolve().parents[2]
NAMESPACE = k3s_workloads.NAMESPACE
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


def _render(root: Path, public_ip: str, telegram_egress_cidrs: Any) -> tuple[dict[str, Any], bool]:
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
    )
    return manifest, chat_id is not None


def render(root: Path | str, public_ip: str, *, telegram_egress_cidrs: Any = None) -> dict[str, Any]:
    """Render the monitoring List using fixed repository static config files."""
    return _render(Path(root), public_ip, telegram_egress_cidrs)[0]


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


def apply(
    root: Path | str,
    public_ip: str,
    *,
    kubectl: Any,
    telegram_egress_cidrs: Any = None,
) -> None:
    """Apply namespace, then Secret, then the remaining workload List via stdin."""
    if not callable(kubectl):
        raise TypeError('kubectl must be callable')
    root = Path(root)
    manifest, has_telegram = _render(root, public_ip, telegram_egress_cidrs)
    secret = _secret_manifest(root, has_telegram)
    minio_secret = _minio_secret_manifest(root)
    namespace = next(item for item in manifest['items'] if item['kind'] == 'Namespace')
    remaining = {
        **manifest,
        'items': [item for item in manifest['items'] if item['kind'] != 'Namespace'],
    }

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
