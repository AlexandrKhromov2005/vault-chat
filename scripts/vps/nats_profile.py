"""Opt-in single-VPS NATS HA profile selection: strict, read-only helpers.

This is preparatory wiring only.  It never creates, writes or removes
``.env.nats_ha``, never generates or rotates route certificates, and never
returns the dedicated route CA private key.  The default when the marker is
absent remains the existing standalone push profile.
"""
from __future__ import annotations

from collections.abc import Mapping
import os
from pathlib import Path
import stat
import sys
from typing import Any

NATS_HA_MARKER_NAME = '.env.nats_ha'
NATS_HA_MARKER_CONTENT = b'NATS_PROFILE=ha\n'
NATS_HA_STATEFULSETS = ('nats-ha-a', 'nats-ha-b', 'nats-ha-c')
NATS_HA_ROUTE_SECRETS = tuple(f'route-{name}' for name in NATS_HA_STATEFULSETS)
NATS_HA_ROUTE_KEYS = ('ca.pem', 'tls.crt', 'tls.key')
NATS_HA_ROUTE_ROOT = Path('secrets/nats-routes')
MAX_MARKER_BYTES = 64
MAX_PUSH_CONFIG_BYTES = 64 * 1024


class NatsProfileError(RuntimeError):
    """The explicit NATS HA profile marker, push config or route set is unsafe."""


def marker_path(root: Any) -> Path:
    return Path(root) / NATS_HA_MARKER_NAME


def _marker_content_valid(data: bytes) -> bool:
    return data in (NATS_HA_MARKER_CONTENT, b'NATS_PROFILE=ha')


def marker_enabled(root: Any) -> bool:
    """Return True only for an explicit private marker with exact HA content.

    An absent marker selects the unchanged standalone profile.  A present
    symlink, non-regular file, wrong owner/mode, hardlink, oversized file or
    malformed/unexpected content fails closed instead of falling back.
    """
    path = marker_path(root)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        raise NatsProfileError('NATS HA profile marker is inaccessible') from None
    if stat.S_ISLNK(info.st_mode):
        raise NatsProfileError('NATS HA profile marker must not be a symlink')
    if not stat.S_ISREG(info.st_mode):
        raise NatsProfileError('NATS HA profile marker must be a regular file')
    if info.st_uid != os.geteuid():
        raise NatsProfileError('NATS HA profile marker must be owned by the operator')
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise NatsProfileError('NATS HA profile marker must have mode 0600')
    if info.st_nlink != 1:
        raise NatsProfileError('NATS HA profile marker must not be hardlinked')
    if info.st_size > MAX_MARKER_BYTES:
        raise NatsProfileError('NATS HA profile marker is too large')

    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise NatsProfileError('NATS HA profile marker could not be opened safely') from None
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_uid != os.geteuid()
            or stat.S_IMODE(opened.st_mode) != 0o600
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
        ):
            raise NatsProfileError('NATS HA profile marker changed while being checked')
        with os.fdopen(fd, 'rb') as stream:
            fd = None
            data = stream.read(MAX_MARKER_BYTES + 1)
    except NatsProfileError:
        raise
    except OSError:
        raise NatsProfileError('NATS HA profile marker could not be read') from None
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > MAX_MARKER_BYTES or not _marker_content_valid(data):
        raise NatsProfileError('NATS HA profile marker must contain exactly NATS_PROFILE=ha')
    return True


def push_configured(root: Any) -> bool:
    """Check the existing explicit push opt-in required by the HA profile."""
    path = Path(root) / '.env.push'
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        raise NatsProfileError('.env.push is inaccessible') from None
    if (
        not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
        or info.st_size > MAX_PUSH_CONFIG_BYTES
    ):
        raise NatsProfileError('.env.push must be an operator-owned private regular file')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.geteuid()
                or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_nlink != 1
                or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
            ):
                raise NatsProfileError('.env.push changed while being checked')
            raw = stream.read(MAX_PUSH_CONFIG_BYTES + 1)
    except OSError:
        raise NatsProfileError('.env.push could not be opened safely') from None
    if len(raw) > MAX_PUSH_CONFIG_BYTES:
        raise NatsProfileError('.env.push is too large')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise NatsProfileError('.env.push is not valid UTF-8') from None
    if '\x00' in text or '\r' in text:
        raise NatsProfileError('.env.push contains invalid control characters')
    values = {}
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        key, separator, value = line.partition('=')
        if not separator or not key or key in values:
            raise NatsProfileError('.env.push contains malformed or duplicate keys')
        values[key] = value
    return bool(values.get('AUTH_PUSH_FCM_CREDENTIALS_FILE', '').strip())


def nats_ha_enabled(root: Any) -> bool:
    """Validate the explicit marker and its push prerequisite, or return False."""
    if not marker_enabled(root):
        return False
    if not push_configured(root):
        raise NatsProfileError(
            'NATS HA profile (.env.nats_ha) requires existing .env.push with '
            'AUTH_PUSH_FCM_CREDENTIALS_FILE'
        )
    return True


def route_secret_entries(root: Any) -> dict[str, dict[str, bytes]]:
    """Return only the three verified leaf route Secret entry sets.

    Reads existing material through ``nats_route_certs.secret_entries`` (which
    verifies it and never creates or rotates anything).  The dedicated route
    CA private key is never part of the returned mapping.
    """
    from scripts.vps import nats_route_certs

    route_root = Path(root) / NATS_HA_ROUTE_ROOT
    try:
        entries = nats_route_certs.secret_entries(route_root)
    except Exception:
        raise NatsProfileError(
            'verified NATS HA route certificates are required in private secrets/nats-routes'
        ) from None
    if not isinstance(entries, Mapping) or set(entries) != set(NATS_HA_ROUTE_SECRETS):
        raise NatsProfileError(
            'NATS HA route material must contain only route-nats-ha-a/b/c Secret entries'
        )
    result: dict[str, dict[str, bytes]] = {}
    for name in NATS_HA_ROUTE_SECRETS:
        entry = entries[name]
        if not isinstance(entry, Mapping) or set(entry) != set(NATS_HA_ROUTE_KEYS):
            raise NatsProfileError(
                f'NATS HA route Secret {name} must contain only ca.pem, tls.crt and tls.key'
            )
        converted: dict[str, bytes] = {}
        for key in NATS_HA_ROUTE_KEYS:
            value = entry[key]
            if isinstance(value, str):
                encoded = value.encode('utf-8')
            elif isinstance(value, bytes):
                encoded = value
            else:
                raise NatsProfileError(f'NATS HA route Secret {name} has invalid {key}')
            if not encoded:
                raise NatsProfileError(f'NATS HA route Secret {name} has empty {key}')
            converted[key] = encoded
        result[name] = converted
    return result


def validate_root(root: Any) -> bool:
    """Validate the complete opt-in profile state before backup/use.

    Returns True only when the explicit HA marker is present and valid.  Route
    material that exists without the marker is still required to be complete
    so a partial set is never archived or silently accepted.
    """
    ha = nats_ha_enabled(root)
    route_root = Path(root) / NATS_HA_ROUTE_ROOT
    route_present = os.path.lexists(route_root)
    if ha or route_present:
        route_secret_entries(root)
    return ha


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] != 'check-root':
        print('Usage: nats_profile.py check-root VAULT_ROOT', file=sys.stderr)
        return 2
    try:
        validate_root(Path(args[1]))
    except (NatsProfileError, OSError):
        print('NATS HA profile or route material validation failed', file=sys.stderr)
        return 1
    return 0


__all__ = [
    'MAX_MARKER_BYTES',
    'NATS_HA_MARKER_CONTENT',
    'NATS_HA_MARKER_NAME',
    'NATS_HA_ROUTE_KEYS',
    'NATS_HA_ROUTE_ROOT',
    'NATS_HA_ROUTE_SECRETS',
    'NATS_HA_STATEFULSETS',
    'NatsProfileError',
    'main',
    'marker_enabled',
    'marker_path',
    'nats_ha_enabled',
    'push_configured',
    'route_secret_entries',
    'validate_root',
]


if __name__ == '__main__':
    sys.exit(main())
