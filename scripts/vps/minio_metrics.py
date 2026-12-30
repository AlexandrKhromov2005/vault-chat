"""VPS-only MinIO native monitoring credentials and JWT signing.

The module has no imports from the monitoring renderer and performs no I/O by
itself: callers pass the parsed ``.env.vps`` values.  Errors and the CLI never
include credentials or tokens.
"""
from __future__ import annotations

import base64
from collections.abc import Mapping
import hashlib
import hmac
import json
from pathlib import Path
import re
import time
from typing import Any, NamedTuple

ACCESS_KEY_ENV = 'S3_METRICS_ACCESS_KEY'
SECRET_KEY_ENV = 'S3_METRICS_SECRET_KEY'
ROOT_ACCESS_KEY_ENV = 'S3_ROOT_ACCESS_KEY'
ROOT_SECRET_KEY_ENV = 'S3_ROOT_SECRET_KEY'
MEDIA_ACCESS_KEY_ENV = 'S3_ACCESS_KEY'
MEDIA_SECRET_KEY_ENV = 'S3_SECRET_KEY'
SECRET_NAME = 's3-metrics'
ACCESS_KEY_FIELD = 'access-key'
SECRET_KEY_FIELD = 'secret-key'
POLICY_NAME = 'vault-prometheus'
JWT_ISSUER = 'prometheus'
JWT_LIFETIME_SECONDS = 30 * 24 * 60 * 60

_ACCESS_KEY_RE = re.compile(r'[A-Za-z0-9_-]{16,128}\Z')
_SECRET_KEY_RE = re.compile(r'[A-Za-z0-9_-]{32,128}\Z')


class MonitorCredentials(NamedTuple):
    access_key: str
    secret_key: str


def _validated(key: str, value: Any, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise RuntimeError(f'{key} is invalid in .env.vps')
    return value


def monitor_credentials(values: Mapping[str, Any]) -> MonitorCredentials:
    """Return the validated MinIO monitoring credential pair without logging it."""
    if not isinstance(values, Mapping):
        raise RuntimeError('.env.vps values must be a mapping')
    missing = [key for key in (ACCESS_KEY_ENV, SECRET_KEY_ENV) if not values.get(key)]
    if missing:
        names = ', '.join(missing)
        raise RuntimeError(
            f'{names} is missing in .env.vps; run the idempotent '
            '`scripts/vps.sh init PUBLIC_IP VAULT_IMAGE_TAG` with the existing public IP '
            'and image tag before upgrading to add it without replacing existing credentials'
        )
    access_key = _validated(ACCESS_KEY_ENV, values.get(ACCESS_KEY_ENV), _ACCESS_KEY_RE)
    secret_key = _validated(SECRET_KEY_ENV, values.get(SECRET_KEY_ENV), _SECRET_KEY_RE)
    existing = {
        values.get(key)
        for key in (ROOT_ACCESS_KEY_ENV, ROOT_SECRET_KEY_ENV, MEDIA_ACCESS_KEY_ENV, MEDIA_SECRET_KEY_ENV)
    }
    if access_key in existing or secret_key in existing:
        raise RuntimeError('MinIO monitor credentials must be distinct from root and Media credentials')
    if access_key == secret_key:
        raise RuntimeError('MinIO monitor credentials must be distinct from each other')
    return MonitorCredentials(access_key, secret_key)


def secret_entries(values: Mapping[str, Any]) -> dict[str, dict[str, bytes]]:
    """Build only the dedicated monitor-only Secret payload."""
    credentials = monitor_credentials(values)
    return {
        SECRET_NAME: {
            ACCESS_KEY_FIELD: credentials.access_key.encode('utf-8'),
            SECRET_KEY_FIELD: credentials.secret_key.encode('utf-8'),
        },
    }


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def jwt_token(username: str, secret_key: str, now: int | None = None) -> str:
    """Return the canonical HS512 MinIO Prometheus bearer token.

    The token is signed with the monitor user's secret key using standard
    HMAC-SHA512 and has ``iss=prometheus``, ``sub=username`` and an expiry
    thirty days after ``now`` (or the current time when omitted).
    """
    if not isinstance(username, str) or not username:
        raise RuntimeError('MinIO monitor username is required')
    if not isinstance(secret_key, str) or not secret_key:
        raise RuntimeError('MinIO monitor secret key is required')
    issued_at = int(time.time() if now is None else now)
    header = {'alg': 'HS512', 'typ': 'JWT'}
    payload = {'iss': JWT_ISSUER, 'sub': username, 'exp': issued_at + JWT_LIFETIME_SECONDS}

    def encode(value: Mapping[str, Any]) -> str:
        raw = json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode('ascii')
        return _b64url(raw)

    signing_input = f'{encode(header)}.{encode(payload)}'
    signature = hmac.new(secret_key.encode('utf-8'), signing_input.encode('ascii'), hashlib.sha512).digest()
    return f'{signing_input}.{_b64url(signature)}'


def monitor_jwt(values: Mapping[str, Any], now: int | None = None) -> str:
    """Validate the configured credentials and return their monitoring token."""
    credentials = monitor_credentials(values)
    return jwt_token(credentials.access_key, credentials.secret_key, now=now)


def bearer_token(values: Mapping[str, Any], *, now: int | None = None) -> str:
    """Interface used by the monitoring runtime; contents never enter logs."""
    return monitor_jwt(values, now=now)


def read_env_values(path: str | Path) -> dict[str, str]:
    try:
        text = Path(path).read_text(encoding='utf-8')
    except (OSError, UnicodeError):
        raise RuntimeError('.env.vps is missing or unreadable') from None
    values: dict[str, str] = {}
    for line in text.splitlines():
        if line and not line.startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            values[key] = value
    return values


def check_env_file(path: str | Path) -> None:
    monitor_credentials(read_env_values(path))


def main(argv: list[str] | None = None) -> int:
    import sys
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 2 or arguments[0] not in ('check-env', 'preflight'):
        sys.stderr.write('Usage: minio_metrics.py preflight .env.vps\n')
        return 2
    try:
        check_env_file(arguments[1])
    except Exception as error:
        sys.stderr.write(f'{error}\n')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())


__all__ = [
    'ACCESS_KEY_ENV',
    'ACCESS_KEY_FIELD',
    'JWT_ISSUER',
    'JWT_LIFETIME_SECONDS',
    'MEDIA_ACCESS_KEY_ENV',
    'MEDIA_SECRET_KEY_ENV',
    'MonitorCredentials',
    'POLICY_NAME',
    'ROOT_ACCESS_KEY_ENV',
    'ROOT_SECRET_KEY_ENV',
    'SECRET_KEY_ENV',
    'SECRET_KEY_FIELD',
    'SECRET_NAME',
    'check_env_file',
    'jwt_token',
    'main',
    'monitor_credentials',
    'monitor_jwt',
    'read_env_values',
    'secret_entries',
]
