"""MinIO metrics bearer token Secret and daily refresh helpers.

The separate provisioning module ``scripts.vps.minio_metrics`` owns the
dedicated MinIO monitoring credentials in ``.env.vps`` and exposes
``monitor_credentials(values)`` and ``bearer_token(values, now=...)``.  This
helper connects that contract to the monitoring namespace without logging
credentials or tokens and with generic errors only.
"""
from __future__ import annotations

import base64
import datetime
import importlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping

NAMESPACE = 'vault-chat-monitoring'
SECRET_NAME = 'vault-minio-metrics-token'
SECRET_KEY = 'token'
MOUNT_DIR = '/run/secrets/minio-metrics'
CREDENTIALS_FILE = f'{MOUNT_DIR}/{SECRET_KEY}'
DEFAULT_ROOT = Path('/opt/vault-chat')
CLUSTER_MARKER = '.env.cluster'
CLUSTER_MARKER_CONTENT = b'VAULT_RUNTIME=k3s\n'
MONITORING_ENV = '.env.monitoring'
RUN_DIR = Path('/run/vault-chat-minio-metrics')
MARKER_NAME = 'minio-metrics-token.day'
MARKER_PATH = RUN_DIR / MARKER_NAME
KUBECTL_TIMEOUT = 10
MAX_TOKEN_BYTES = 4096


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _ensure_repo_root() -> None:
    root = str(_repo_root())
    if root not in sys.path:
        sys.path.insert(0, root)


def read_env_values(root: str | Path) -> dict[str, str]:
    """Read ``.env.vps`` through the existing safe environment reader."""
    _ensure_repo_root()
    try:
        postgres_metrics = importlib.import_module('scripts.vps.postgres_metrics')
        values = postgres_metrics.read_env_values(Path(root) / '.env.vps')
        return {key: values[key] for key in ('S3_METRICS_ACCESS_KEY', 'S3_METRICS_SECRET_KEY',
                'S3_ROOT_ACCESS_KEY', 'S3_ROOT_SECRET_KEY', 'S3_ACCESS_KEY', 'S3_SECRET_KEY') if key in values}
    except Exception:
        raise RuntimeError('.env.vps is missing or unreadable') from None


def _provider(provider: Any = None) -> Any:
    if provider is None:
        _ensure_repo_root()
        try:
            provider = importlib.import_module('scripts.vps.minio_metrics')
        except Exception:
            raise RuntimeError('MinIO metrics token provider is unavailable') from None
    bearer_token = getattr(provider, 'bearer_token', None)
    if not callable(bearer_token):
        raise RuntimeError('MinIO metrics token provider is incomplete')
    return provider


def _normalize_token(token: Any) -> str:
    if isinstance(token, bytes):
        try:
            text = token.decode('utf-8')
        except UnicodeDecodeError:
            raise RuntimeError('MinIO metrics token is invalid') from None
    elif isinstance(token, str):
        text = token
    else:
        raise RuntimeError('MinIO metrics token is invalid')
    text = text.strip()
    if not text or len(text.encode('utf-8')) > MAX_TOKEN_BYTES:
        raise RuntimeError('MinIO metrics token is invalid')
    if any(ord(character) < 33 or ord(character) == 127 for character in text):
        raise RuntimeError('MinIO metrics token is invalid')
    return text


def issue_token(root: str | Path, *, now: Any = None, provider: Any = None) -> str:
    """Build the MinIO bearer token from the dedicated monitor credentials."""
    values = read_env_values(root)
    module = _provider(provider)
    timestamp = time.time() if now is None else now
    failed = False
    token: Any = None
    try:
        token = module.bearer_token(values, now=timestamp)
    except Exception:
        failed = True
    if failed:
        raise RuntimeError('MinIO metrics token could not be generated')
    return _normalize_token(token)


def secret_document(token: Any) -> dict[str, Any]:
    """Return only the dedicated monitoring Secret with the token key."""
    text = _normalize_token(token)
    return {
        'apiVersion': 'v1',
        'kind': 'Secret',
        'type': 'Opaque',
        'metadata': {'name': SECRET_NAME, 'namespace': NAMESPACE},
        'data': {
            SECRET_KEY: base64.b64encode(text.encode('utf-8')).decode('ascii'),
        },
    }


def _utc_day(now: Any) -> str:
    if isinstance(now, datetime.datetime):
        value = now if now.tzinfo is not None else now.replace(tzinfo=datetime.timezone.utc)
        return value.astimezone(datetime.timezone.utc).date().isoformat()
    if isinstance(now, datetime.date):
        return now.isoformat()
    return datetime.datetime.fromtimestamp(float(now), datetime.timezone.utc).date().isoformat()


def _regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def _cluster_marker_ok(root: Path) -> bool:
    marker = root / CLUSTER_MARKER
    if not _regular_file(marker):
        return False
    try:
        return (marker.stat().st_size == len(CLUSTER_MARKER_CONTENT) and
                marker.read_bytes() == CLUSTER_MARKER_CONTENT)
    except OSError:
        return False


def _marker_day(path: Path) -> str | None:
    if not _regular_file(path):
        return None
    try:
        return path.read_text(encoding='utf-8').strip()
    except (OSError, UnicodeError):
        return None


def _marker_path(
    marker_dir: str | Path | None,
    marker_path: str | Path | None,
) -> Path:
    if marker_path is not None:
        return Path(marker_path)
    if marker_dir is not None:
        return Path(marker_dir) / MARKER_NAME
    return MARKER_PATH


def _write_marker(path: Path, day: str) -> None:
    directory = path.parent
    try:
        info = directory.lstat()
    except FileNotFoundError:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = directory.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RuntimeError('MinIO metrics marker directory is unsafe')
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise RuntimeError('MinIO metrics marker directory must be private')
    descriptor, temporary = tempfile.mkstemp(
        prefix=f'.{path.name}.', dir=directory,
    )
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            descriptor = -1
            stream.write(day + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
        directory_fd = os.open(directory, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def _run_command(
    command: list[str],
    *,
    text_input: str | None,
    run: Any,
) -> Any:
    runner = subprocess.run if run is None else run
    options: dict[str, Any] = {
        'stdout': subprocess.DEVNULL,
        'stderr': subprocess.DEVNULL,
        'timeout': KUBECTL_TIMEOUT,
        'check': False,
    }
    if text_input is None:
        options['stdin'] = subprocess.DEVNULL
    else:
        options['input'] = text_input
        options['text'] = True
    try:
        return runner(command, **options)
    except Exception:
        raise RuntimeError('MinIO metrics token Kubernetes call failed') from None


def _namespace_exists(run: Any) -> bool:
    result = _run_command(
        ['k3s', 'kubectl', 'get', 'namespace', NAMESPACE],
        text_input=None, run=run,
    )
    return getattr(result, 'returncode', 1) == 0


def _apply_secret(document: Mapping[str, Any], run: Any) -> None:
    payload = json.dumps(document, separators=(',', ':'))
    result = _run_command(
        [
            'k3s', 'kubectl', '-n', NAMESPACE,
            'apply', '--server-side', '--force-conflicts',
            '--field-manager=vault-monitoring', '-f', '-',
        ],
        text_input=payload, run=run,
    )
    if getattr(result, 'returncode', 1) != 0:
        raise RuntimeError('applying MinIO metrics Secret failed')


def refresh(
    root: str | Path = DEFAULT_ROOT,
    *,
    now: Any = None,
    marker_dir: str | Path | None = None,
    marker_path: str | Path | None = None,
    run: Any = None,
    provider: Any = None,
) -> bool:
    """Refresh the MinIO token Secret at most once per UTC day.

    Returns ``True`` only after a successful apply and atomic marker update.
    Missing marker/configuration, an absent monitoring namespace or any
    Kubernetes/provider failure leaves the day marker unchanged so the
    operations timer retries on the next minute.
    """
    root_path = Path(root)
    timestamp = time.time() if now is None else now
    day = _utc_day(timestamp)
    path = _marker_path(marker_dir, marker_path)
    if _marker_day(path) == day:
        return False
    if not _cluster_marker_ok(root_path):
        return False
    if not _regular_file(root_path / MONITORING_ENV):
        return False
    try:
        if not _namespace_exists(run):
            return False
        token = issue_token(root_path, now=timestamp, provider=provider)
        document = secret_document(token)
        _apply_secret(document, run)
        _write_marker(path, day)
    except Exception:
        return False
    return True


__all__ = [
    'CLUSTER_MARKER',
    'CLUSTER_MARKER_CONTENT',
    'CREDENTIALS_FILE',
    'DEFAULT_ROOT',
    'KUBECTL_TIMEOUT',
    'MARKER_NAME',
    'MARKER_PATH',
    'MAX_TOKEN_BYTES',
    'MONITORING_ENV',
    'MOUNT_DIR',
    'NAMESPACE',
    'RUN_DIR',
    'SECRET_KEY',
    'SECRET_NAME',
    'issue_token',
    'read_env_values',
    'refresh',
    'secret_document',
]
