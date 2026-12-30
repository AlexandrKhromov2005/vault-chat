"""Pure source-only validation for the staged CNPG active-profile marker.

This module defines the exact opt-in marker ``ROOT/.env.cnpg`` for the separate
CloudNativePG deployment on the existing one VPS.  It only validates or reads
the optional marker and never creates, writes, updates or deletes it; activation
is an explicit later operator action.  NATS remains standalone and SIEM is not
activated or referenced by this marker.

The marker is JSON with exactly the five reviewed fields::

    {
      "version": 1,
      "postgres_image": "ghcr.io/cloudnative-pg/postgresql:16.<x>-system-trixie@sha256:<64 hex>",
      "operator_image": "ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:<64 hex>",
      "storage_profile": "four-independent-strict-sync-3",
      "nats_profile": "standalone"
    }

It carries no credentials and is accepted only when it is a regular,
root-owned, single-link file with mode 0600, reached without following a
symlink and bounded in size.  Reading is optional (an absent marker returns
``None``) but ambiguous, malformed, unsafe or oversized input fails closed.

Synthetic tests may build an explicitly marked stage-only profile from explicit
parameters instead of reading the marker; that profile records
``active_marker=False`` and can never be mistaken for an activated deployment.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
if __package__ in (None, '') and str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.vps import cnpg_backup_client as backup_client
from scripts.vps import cnpg_four_profile as profiles

ROOT = Path('/opt/vault-chat')
MARKER_NAME = '.env.cnpg'
MARKER_FILENAME = MARKER_NAME
MARKER_PATH = ROOT / MARKER_NAME

MAX_MARKER_BYTES = 4096
SCHEMA_VERSION = 1
EXPECTED_DOMAINS = profiles.DOMAINS
POSTGRES_IMAGE_REPOSITORY = backup_client.POSTGRES_IMAGE_REPOSITORY
OPERATOR_IMAGE_REPOSITORY = 'ghcr.io/cloudnative-pg/cloudnative-pg'
OPERATOR_IMAGE_TAG = '1.31.0'
STORAGE_PROFILE = 'four-independent-strict-sync-3'
NATS_PROFILE = 'standalone'
EXPECTED_KEYS = frozenset({
    'version',
    'postgres_image',
    'operator_image',
    'storage_profile',
    'nats_profile',
})
MARKER_UID = 0
MARKER_MODE = 0o600
ACTIVATION_PERFORMED = False
MARKER_WRITTEN = False

_OPERATOR_IMAGE_RE = re.compile(
    r'ghcr\.io/cloudnative-pg/cloudnative-pg:1\.31\.0@sha256:[0-9a-f]{64}\Z'
)


class CnpgActiveProfileError(ValueError):
    """Marker or explicit profile input is unsafe, ambiguous or malformed."""


CNPGActiveProfileError = CnpgActiveProfileError


@dataclass(frozen=True)
class CnpgActiveProfile:
    """Validated all-four-domain CNPG active or explicit stage-only profile."""

    version: int
    postgres_image: str
    operator_image: str
    storage_profile: str
    nats_profile: str
    domains: tuple[str, ...] = EXPECTED_DOMAINS
    active_marker: bool = True
    source: str = 'active-marker'

    def __post_init__(self) -> None:
        _validate_profile_fields(
            version=self.version,
            postgres_image=self.postgres_image,
            operator_image=self.operator_image,
            storage_profile=self.storage_profile,
            nats_profile=self.nats_profile,
            domains=self.domains,
            active_marker=self.active_marker,
            source=self.source,
        )

    @property
    def marker_present(self) -> bool:
        return self.active_marker

    @property
    def stage_only(self) -> bool:
        return self.source == 'stage-only'

    def as_dict(self) -> dict[str, Any]:
        """Return only the exact five marker schema fields, never credentials."""
        return {
            'version': self.version,
            'postgres_image': self.postgres_image,
            'operator_image': self.operator_image,
            'storage_profile': self.storage_profile,
            'nats_profile': self.nats_profile,
        }


ActiveProfileMarker = CnpgActiveProfile


def _validate_fixed_domains(domains: Any) -> tuple[str, ...]:
    try:
        fixed = profiles.domain_profiles()
    except profiles.CnpgProfileError as error:
        raise CnpgActiveProfileError('fixed CNPG domain mapping is invalid') from None
    if (
        len(fixed) != 4
        or tuple(profile.domain for profile in fixed) != EXPECTED_DOMAINS
    ):
        raise CnpgActiveProfileError('CNPG active profile requires all four fixed domains')
    if not isinstance(domains, tuple) or domains != EXPECTED_DOMAINS:
        raise CnpgActiveProfileError('CNPG active profile requires all four fixed domains')
    return domains


def _validate_postgres_image(value: Any) -> str:
    try:
        return backup_client.validate_image(value)
    except ValueError:
        raise CnpgActiveProfileError(
            'postgres_image must be the accepted official digest-pinned CNPG PostgreSQL 16.x image'
        ) from None


def _validate_operator_image(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise CnpgActiveProfileError(
            'operator_image must be the official digest-pinned CloudNativePG 1.31.0 image'
        )
    if not _OPERATOR_IMAGE_RE.fullmatch(value):
        raise CnpgActiveProfileError(
            'operator_image must be ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0'
            '@sha256:<64 lowercase hex>'
        )
    return value


def _validate_profile_fields(
    *,
    version: Any,
    postgres_image: Any,
    operator_image: Any,
    storage_profile: Any,
    nats_profile: Any,
    domains: Any,
    active_marker: Any,
    source: Any,
) -> None:
    if type(version) is not int or version != SCHEMA_VERSION:
        raise CnpgActiveProfileError('CNPG active profile version must be 1')
    _validate_postgres_image(postgres_image)
    _validate_operator_image(operator_image)
    if storage_profile != STORAGE_PROFILE:
        raise CnpgActiveProfileError(
            'storage_profile must be four-independent-strict-sync-3'
        )
    if nats_profile != NATS_PROFILE:
        raise CnpgActiveProfileError('nats_profile must be standalone')
    _validate_fixed_domains(domains)
    if type(active_marker) is not bool or type(source) is not str:
        raise CnpgActiveProfileError('invalid CNPG active profile state')
    if (active_marker and source != 'active-marker') or (
        not active_marker and source != 'stage-only'
    ):
        raise CnpgActiveProfileError('invalid CNPG active profile state')
    if set(_profile_schema(version, postgres_image, operator_image, storage_profile, nats_profile)) != EXPECTED_KEYS:
        raise CnpgActiveProfileError('invalid CNPG active profile schema')


def _profile_schema(
    version: int,
    postgres_image: str,
    operator_image: str,
    storage_profile: str,
    nats_profile: str,
) -> dict[str, Any]:
    return {
        'version': version,
        'postgres_image': postgres_image,
        'operator_image': operator_image,
        'storage_profile': storage_profile,
        'nats_profile': nats_profile,
    }


def _bounded_text(raw: Any) -> str:
    if isinstance(raw, bytes):
        if len(raw) > MAX_MARKER_BYTES:
            raise CnpgActiveProfileError('CNPG active profile marker exceeds size bound')
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            raise CnpgActiveProfileError('CNPG active profile marker is not valid UTF-8') from None
    elif isinstance(raw, str):
        try:
            encoded = raw.encode('utf-8')
        except UnicodeEncodeError:
            raise CnpgActiveProfileError('CNPG active profile marker is not valid text') from None
        if len(encoded) > MAX_MARKER_BYTES:
            raise CnpgActiveProfileError('CNPG active profile marker exceeds size bound')
        text = raw
    else:
        raise CnpgActiveProfileError('CNPG active profile marker must be text or bytes')
    if not text.strip():
        raise CnpgActiveProfileError('CNPG active profile marker is empty')
    if '\x00' in text or '\r' in text:
        raise CnpgActiveProfileError('CNPG active profile marker contains control characters')
    return text


def _reject_constant(_value: str) -> None:
    raise CnpgActiveProfileError('CNPG active profile marker contains a non-finite number')


def _without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CnpgActiveProfileError('CNPG active profile marker contains a duplicate JSON key')
        result[key] = value
    return result


def parse_active_profile(raw: Any) -> CnpgActiveProfile:
    """Strictly parse and validate marker text/bytes without any file I/O."""
    text = _bounded_text(raw)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_without_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except CnpgActiveProfileError:
        raise
    except (json.JSONDecodeError, RecursionError, UnicodeError):
        raise CnpgActiveProfileError('CNPG active profile marker is not valid JSON') from None
    if not isinstance(parsed, Mapping) or set(parsed) != EXPECTED_KEYS:
        raise CnpgActiveProfileError(
            'CNPG active profile marker must contain exactly the reviewed schema fields with no credentials'
        )
    return CnpgActiveProfile(
        version=parsed['version'],
        postgres_image=parsed['postgres_image'],
        operator_image=parsed['operator_image'],
        storage_profile=parsed['storage_profile'],
        nats_profile=parsed['nats_profile'],
        domains=EXPECTED_DOMAINS,
        active_marker=True,
        source='active-marker',
    )


def parse_stage_only_profile(
    *,
    postgres_image: Any,
    operator_image: Any,
    storage_profile: Any = STORAGE_PROFILE,
    nats_profile: Any = NATS_PROFILE,
) -> CnpgActiveProfile:
    """Build a validated stage-only profile for synthetic tests, never activation."""
    _validate_postgres_image(postgres_image)
    _validate_operator_image(operator_image)
    return CnpgActiveProfile(
        version=SCHEMA_VERSION,
        postgres_image=postgres_image,
        operator_image=operator_image,
        storage_profile=storage_profile,
        nats_profile=nats_profile,
        domains=EXPECTED_DOMAINS,
        active_marker=False,
        source='stage-only',
    )


parse_marker = parse_active_profile
build_stage_only_profile = parse_stage_only_profile


def marker_path(root: Any = ROOT) -> Path:
    return Path(root) / MARKER_NAME


def _lstat(path: Path) -> os.stat_result:
    return os.lstat(path)


def _open_nofollow(path: Path) -> int:
    return os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))


def _fstat(fd: int) -> os.stat_result:
    return os.fstat(fd)


def _fdopen(fd: int) -> Any:
    return os.fdopen(fd, 'rb')


def _close(fd: int) -> None:
    os.close(fd)


def _check_marker_stat(info: Any) -> None:
    try:
        mode = info.st_mode
        uid = info.st_uid
        gid = info.st_gid
        size = info.st_size
    except AttributeError:
        raise CnpgActiveProfileError('CNPG active profile marker metadata is unavailable') from None
    if stat.S_ISLNK(mode):
        raise CnpgActiveProfileError('CNPG active profile marker must not be a symlink')
    if not stat.S_ISREG(mode):
        raise CnpgActiveProfileError('CNPG active profile marker must be a regular file')
    if uid != MARKER_UID or gid != 0:
        raise CnpgActiveProfileError('CNPG active profile marker must be owned by root')
    if getattr(info, 'st_nlink', 1) != 1:
        raise CnpgActiveProfileError('CNPG active profile marker must not be hard linked')
    if stat.S_IMODE(mode) != MARKER_MODE:
        raise CnpgActiveProfileError('CNPG active profile marker must have mode 0600')
    if type(size) is not int or size < 0 or size > MAX_MARKER_BYTES:
        raise CnpgActiveProfileError('CNPG active profile marker exceeds size bound')


def read_active_profile(root: Any = ROOT) -> CnpgActiveProfile | None:
    """Read the optional root-owned marker safely; absent returns ``None``.

    Any ambiguity, symlink, wrong owner/mode/type, hard link, race, read error,
    oversize content or malformed schema fails closed.
    """
    path = marker_path(root)
    try:
        inspected = _lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise CnpgActiveProfileError('CNPG active profile marker is unavailable') from None
    _check_marker_stat(inspected)
    try:
        fd = _open_nofollow(path)
    except FileNotFoundError:
        raise CnpgActiveProfileError(
            'CNPG active profile marker changed while being opened'
        ) from None
    except OSError:
        raise CnpgActiveProfileError(
            'CNPG active profile marker could not be opened safely'
        ) from None
    stream = None
    try:
        opened = _fstat(fd)
        if (opened.st_dev, opened.st_ino) != (inspected.st_dev, inspected.st_ino):
            raise CnpgActiveProfileError('CNPG active profile marker changed while being read')
        _check_marker_stat(opened)
        stream = _fdopen(fd)
        fd = None
        with stream:
            data = stream.read(MAX_MARKER_BYTES + 1)
    except CnpgActiveProfileError:
        raise
    except OSError:
        raise CnpgActiveProfileError('CNPG active profile marker could not be read') from None
    finally:
        if fd is not None:
            _close(fd)
    if not isinstance(data, (bytes, str)):
        raise CnpgActiveProfileError('CNPG active profile marker content is malformed')
    if len(data) > MAX_MARKER_BYTES:
        raise CnpgActiveProfileError('CNPG active profile marker exceeds size bound')
    return parse_active_profile(data)


load_active_profile = read_active_profile
read_marker = read_active_profile
load_marker = read_active_profile


def resolve_profile(
    root: Any = ROOT,
    *,
    stage_only: bool = False,
    stage_only_postgres_image: Any = None,
    stage_only_operator_image: Any = None,
    stage_only_storage_profile: Any = None,
    stage_only_nats_profile: Any = None,
) -> CnpgActiveProfile:
    """Resolve the active marker or explicit synthetic stage-only parameters.

    Missing marker fails closed for active mode.  Mixing marker presence with
    stage-only inputs is ambiguous and rejected.  Stage-only output always has
    ``active_marker=False`` and never writes or activates the marker.
    """
    stage_inputs = (
        stage_only_postgres_image,
        stage_only_operator_image,
        stage_only_storage_profile,
        stage_only_nats_profile,
    )
    if type(stage_only) is not bool:
        raise CnpgActiveProfileError('stage_only must be an explicit boolean')
    if stage_only:
        if stage_only_postgres_image is None or stage_only_operator_image is None:
            raise CnpgActiveProfileError(
                'stage-only mode requires explicit postgres_image and operator_image'
            )
        path = marker_path(root)
        try:
            marker_exists = _lstat(path) is not None
        except FileNotFoundError:
            marker_exists = False
        except OSError:
            raise CnpgActiveProfileError('CNPG active profile marker is unavailable') from None
        if marker_exists:
            raise CnpgActiveProfileError(
                'CNPG active marker and explicit stage-only profile are ambiguous'
            )
        return parse_stage_only_profile(
            postgres_image=stage_only_postgres_image,
            operator_image=stage_only_operator_image,
            storage_profile=(
                STORAGE_PROFILE if stage_only_storage_profile is None else stage_only_storage_profile
            ),
            nats_profile=(
                NATS_PROFILE if stage_only_nats_profile is None else stage_only_nats_profile
            ),
        )
    if any(value is not None for value in stage_inputs):
        raise CnpgActiveProfileError(
            'stage-only parameters require explicit stage_only=True'
        )
    marker = read_active_profile(root)
    if marker is None:
        raise CnpgActiveProfileError('CNPG active profile marker is absent')
    return marker


def main(argv: list[str] | None = None) -> int:
    """Validate the optional marker without writing anything.

    ``config`` prints the two explicit validated image references for an
    active marker; an absent marker prints nothing.  ``validate`` only checks
    the marker.  Neither mode creates, updates or removes the marker.
    """
    import argparse

    arguments = list(sys.argv[1:] if argv is None else argv)
    mode = 'config'
    if arguments and arguments[0] in ('config', 'validate'):
        mode = arguments.pop(0)
    parser = argparse.ArgumentParser(
        description='Validate the optional CNPG active marker',
    )
    parser.add_argument('--root', default=str(ROOT))
    options = parser.parse_args(arguments)
    try:
        profile = read_active_profile(Path(options.root))
    except CnpgActiveProfileError as error:
        print(f'CNPG active profile invalid: {error}', file=sys.stderr)
        return 1
    except Exception:
        print('CNPG active profile validation failed', file=sys.stderr)
        return 1
    if profile is None:
        return 0
    if mode == 'config':
        print(f'{profile.postgres_image} {profile.operator_image}')
    return 0


if __name__ == '__main__':
    sys.exit(main())


__all__ = [
    'ACTIVATION_PERFORMED',
    'ActiveProfileMarker',
    'CNPGActiveProfileError',
    'CnpgActiveProfile',
    'CnpgActiveProfileError',
    'EXPECTED_DOMAINS',
    'EXPECTED_KEYS',
    'MARKER_FILENAME',
    'MARKER_MODE',
    'MARKER_NAME',
    'MARKER_PATH',
    'MARKER_UID',
    'MARKER_WRITTEN',
    'MAX_MARKER_BYTES',
    'NATS_PROFILE',
    'OPERATOR_IMAGE_REPOSITORY',
    'OPERATOR_IMAGE_TAG',
    'POSTGRES_IMAGE_REPOSITORY',
    'ROOT',
    'SCHEMA_VERSION',
    'STORAGE_PROFILE',
    'build_stage_only_profile',
    'load_active_profile',
    'load_marker',
    'main',
    'marker_path',
    'parse_active_profile',
    'parse_marker',
    'parse_stage_only_profile',
    'read_active_profile',
    'read_marker',
    'resolve_profile',
]
