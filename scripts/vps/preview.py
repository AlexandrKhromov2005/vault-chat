"""Read-only preflight for the opt-in Compose preview overlay.

This helper never starts, stops, creates or removes containers. It validates
the operator-created ``.env.preview`` file strictly, resolves the configured
preview image tag to a local Docker image ID, and compares that against the
exactly two running preview worker containers and the existing Media container
routing. Any missing, partial, unknown or ambiguous state fails closed.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Callable, Mapping, Sequence, Any

WORKER_SERVICES = ('media-preview-1', 'media-preview-2')
MEDIA_SERVICE = 'media'
PREVIEW_IMAGE_REPO = 'vault-chat/preview'
EXPECTED_MEDIA_ROUTING = (
    'passthrough:///media-preview-1:50054,'
    'passthrough:///media-preview-2:50054'
)
CONFIG_KEYS = frozenset({'PREVIEW_IMAGE_TAG', 'PREVIEW_MEDIA_ENABLED'})
MAX_CONFIG_BYTES = 4096

_TAG_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z')
_IMAGE_ID_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_PROJECT_RE = re.compile(r'[a-z0-9_-]+\Z')
_KEY_RE = re.compile(r'[A-Z][A-Z0-9_]*\Z')
_PREVIEW_NAME_RE = re.compile(r'(?:^|[-_])media-preview(?:[-_]|$)')


class PreviewError(RuntimeError):
    """A sanitized preflight failure; never includes secret values."""


@dataclass(frozen=True)
class PreviewConfig:
    image_tag: str
    media_enabled: bool


def _validated_tag(value: Any) -> str:
    if not isinstance(value, str) or not _TAG_RE.fullmatch(value):
        raise PreviewError('PREVIEW_IMAGE_TAG must be a valid Docker tag')
    return value


def parse_config(text: Any) -> PreviewConfig:
    """Strictly parse the two-line opt-in file without accepting extra keys."""
    if not isinstance(text, str):
        raise PreviewError('invalid .env.preview: expected UTF-8 text')
    if '\x00' in text or '\r' in text:
        raise PreviewError('invalid .env.preview: control characters are not allowed')
    lines = text.splitlines()
    if len(lines) != 2:
        raise PreviewError(
            'invalid .env.preview: expected exactly PREVIEW_IMAGE_TAG and PREVIEW_MEDIA_ENABLED'
        )
    values: dict[str, str] = {}
    for line in lines:
        if not line or line != line.strip():
            raise PreviewError('invalid .env.preview: malformed line')
        key, separator, value = line.partition('=')
        if (
            not separator
            or not _KEY_RE.fullmatch(key)
            or key not in CONFIG_KEYS
        ):
            raise PreviewError('invalid .env.preview: unknown or malformed line')
        if key in values:
            raise PreviewError(f'invalid .env.preview: duplicate {key}')
        values[key] = value
    if set(values) != CONFIG_KEYS:
        raise PreviewError('invalid .env.preview: missing required key')
    tag = _validated_tag(values['PREVIEW_IMAGE_TAG'])
    flag = values['PREVIEW_MEDIA_ENABLED']
    if flag not in ('0', '1'):
        raise PreviewError('invalid .env.preview: PREVIEW_MEDIA_ENABLED must be 0 or 1')
    return PreviewConfig(tag, flag == '1')


def load_config(root: Any) -> PreviewConfig:
    path = Path(root) / '.env.preview'
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise PreviewError('refusing preview preflight: .env.preview is missing') from None
    except OSError as error:
        raise PreviewError(
            f'cannot inspect .env.preview: {error.strerror or "OS error"}'
        ) from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise PreviewError('refusing preview preflight: .env.preview must be a regular file')
    if info.st_size > MAX_CONFIG_BYTES:
        raise PreviewError('refusing preview preflight: .env.preview is too large')
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise PreviewError(
            f'cannot read .env.preview: {error.strerror or "OS error"}'
        ) from error
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise PreviewError('invalid .env.preview: not valid UTF-8') from None
    return parse_config(text)


def default_run(command: Sequence[str], *, timeout: int = 30) -> str:
    """Run one read-only Docker CLI command and return its stdout."""
    if not isinstance(command, (list, tuple)) or not all(
        isinstance(part, str) for part in command
    ):
        raise PreviewError('invalid read-only command')
    try:
        result = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise PreviewError(
            f'read-only docker command failed: {command[0]} ({type(error).__name__})'
        ) from error
    if result.returncode:
        detail = (result.stderr or '').strip().splitlines()
        suffix = f': {detail[-1][:200]}' if detail else ''
        raise PreviewError(
            f"read-only docker command failed ({result.returncode}): "
            f"{' '.join(command[:3])}{suffix}"
        )
    return result.stdout


def _json_lines(text: str, label: str, expected_count: int | None = None) -> list[dict[str, Any]]:
    if not isinstance(text, str):
        raise PreviewError(f'{label} returned invalid output')
    documents: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            document = json.loads(line)
        except (TypeError, ValueError):
            raise PreviewError(f'{label} returned malformed JSON') from None
        if not isinstance(document, dict):
            raise PreviewError(f'{label} returned an invalid object')
        documents.append(document)
    if expected_count is not None and len(documents) != expected_count:
        raise PreviewError(f'{label} returned an unexpected number of objects')
    if not documents:
        raise PreviewError(f'{label} returned no objects')
    return documents


def _verified_image(tag: str, run: Callable[[Sequence[str]], str]) -> tuple[str, str]:
    reference = f'{PREVIEW_IMAGE_REPO}:{tag}'
    output = run([
        'docker', 'image', 'inspect', '--format', '{{json .}}', reference,
    ])
    image = _json_lines(output, 'preview image inspect', 1)[0]
    image_id = image.get('Id')
    if not isinstance(image_id, str) or not _IMAGE_ID_RE.fullmatch(image_id):
        raise PreviewError('preview image has no verified Docker image ID')
    tags = image.get('RepoTags')
    if tags is not None:
        if (
            not isinstance(tags, list)
            or any(not isinstance(item, str) for item in tags)
            or reference not in tags
        ):
            raise PreviewError('preview image tag does not match PREVIEW_IMAGE_TAG')
    return reference, image_id


def _project_containers(
    project: str, run: Callable[[Sequence[str]], str],
) -> list[tuple[str, str, str]]:
    output = run([
        'docker', 'ps',
        '--filter', f'label=com.docker.compose.project={project}',
        '--format', '{{.ID}}|{{.Names}}|{{.Label "com.docker.compose.service"}}',
    ])
    if not isinstance(output, str):
        raise PreviewError('docker ps returned invalid output')
    rows: list[tuple[str, str, str]] = []
    seen_ids: set[str] = set()
    for line in output.splitlines():
        if not line.strip():
            continue
        parts = line.split('|')
        if len(parts) != 3:
            raise PreviewError('ambiguous container listing')
        container_id, name, service = parts
        if service == '<no value>':
            service = ''
        if (
            not container_id
            or not name
            or container_id != container_id.strip()
            or name != name.strip()
            or service != service.strip()
        ):
            raise PreviewError('ambiguous container listing')
        if container_id in seen_ids:
            raise PreviewError('duplicate container ID in listing')
        seen_ids.add(container_id)
        rows.append((container_id, name, service))
    return rows


def _inspect_containers(
    rows: Sequence[tuple[str, str, str]], run: Callable[[Sequence[str]], str],
) -> dict[str, dict[str, Any]]:
    ids = [row[0] for row in rows]
    output = run(['docker', 'inspect', '--format', '{{json .}}', *ids])
    documents = _json_lines(output, 'container inspect', len(ids))
    by_id: dict[str, dict[str, Any]] = {}
    for document in documents:
        full_id = document.get('Id')
        if not isinstance(full_id, str) or not full_id:
            raise PreviewError('container inspect returned no ID')
        matches = [container_id for container_id in ids if full_id.startswith(container_id)]
        if len(matches) != 1:
            raise PreviewError('ambiguous container inspect result')
        container_id = matches[0]
        if container_id in by_id:
            raise PreviewError('duplicate container inspect result')
        by_id[container_id] = document
    if set(by_id) != set(ids):
        raise PreviewError('incomplete container inspect result')
    return by_id


def _require_running(document: Mapping[str, Any], label: str) -> None:
    state = document.get('State')
    if (
        not isinstance(state, dict)
        or state.get('Running') is not True
        or state.get('Status') != 'running'
    ):
        raise PreviewError(f'{label} is not running')


def _check_workers(
    rows: Sequence[tuple[str, str, str]],
    documents: Mapping[str, Mapping[str, Any]],
    reference: str,
    image_id: str,
) -> None:
    names = [name for _, name, _ in rows]
    if len(set(names)) != len(names):
        raise PreviewError('preview worker names are ambiguous')
    for container_id, _, service in rows:
        document = documents[container_id]
        _require_running(document, f'preview worker {service}')
        state = document.get('State')
        health = state.get('Health') if isinstance(state, dict) else None
        if not isinstance(health, dict) or health.get('Status') != 'healthy':
            raise PreviewError(f'preview worker {service} is not healthy')
        config = document.get('Config')
        if not isinstance(config, dict):
            raise PreviewError(f'preview worker {service} configuration is unavailable')
        if config.get('Image') != reference:
            raise PreviewError(
                f'preview worker {service} image does not match PREVIEW_IMAGE_TAG'
            )
        if document.get('Image') != image_id:
            raise PreviewError(
                f'preview worker {service} image ID does not match the verified image'
            )


def _check_media(
    row: tuple[str, str, str],
    document: Mapping[str, Any],
    project: str,
    media_enabled: bool,
) -> None:
    _require_running(document, 'Media container')
    config = document.get('Config')
    if not isinstance(config, dict):
        raise PreviewError('Media container configuration is unavailable')

    environment = config.get('Env')
    if environment is None:
        environment = []
    if not isinstance(environment, list):
        raise PreviewError('Media environment is malformed')
    routing_values: list[str] = []
    for entry in environment:
        if not isinstance(entry, str) or '=' not in entry:
            raise PreviewError('Media environment is malformed')
        key, value = entry.split('=', 1)
        if not key:
            raise PreviewError('Media environment is malformed')
        if key == 'MEDIA_PREVIEW_GRPC_ADDRS':
            routing_values.append(value)
    if len(routing_values) > 1:
        raise PreviewError('Media preview routing is ambiguous')
    routing = routing_values[0] if routing_values else ''

    networking = document.get('NetworkSettings')
    networks = networking.get('Networks') if isinstance(networking, dict) else None
    if not isinstance(networks, dict) or any(
        not isinstance(name, str) or not name for name in networks
    ):
        raise PreviewError('Media networks are unavailable')
    preview_network = f'{project}_preview'
    attached = preview_network in networks

    if media_enabled:
        if not attached:
            raise PreviewError(
                f'Media is not connected to {preview_network} while PREVIEW_MEDIA_ENABLED=1'
            )
        if routing != EXPECTED_MEDIA_ROUTING:
            raise PreviewError(
                'Media preview routing does not match PREVIEW_MEDIA_ENABLED=1'
            )
    else:
        if attached:
            raise PreviewError(
                f'Media is connected to {preview_network} while PREVIEW_MEDIA_ENABLED=0'
            )
        if routing != '':
            raise PreviewError(
                'Media has preview routing while PREVIEW_MEDIA_ENABLED=0'
            )


def preflight(
    root: Any = None,
    project: str | None = None,
    run: Callable[[Sequence[str]], str] | None = None,
) -> PreviewConfig:
    """Validate the opt-in configuration and current read-only Docker state."""
    if root is None:
        root = os.environ.get('VAULT_ROOT', '/opt/vault-chat')
    if project is None:
        project = os.environ.get('VAULT_PROJECT', 'vault-chat')
    if not isinstance(project, str) or not _PROJECT_RE.fullmatch(project):
        raise PreviewError('invalid VAULT_PROJECT')
    runner = default_run if run is None else run
    if not callable(runner):
        raise TypeError('run must be callable')

    config = load_config(root)
    reference, image_id = _verified_image(config.image_tag, runner)
    rows = _project_containers(project, runner)

    worker_rows = [
        row for row in rows
        if row[2] in WORKER_SERVICES
        or row[2].startswith('media-preview')
        or _PREVIEW_NAME_RE.search(row[1])
    ]
    if len(worker_rows) != 2:
        raise PreviewError(
            f'expected exactly two running preview workers, found {len(worker_rows)}'
        )
    services = sorted(service for _, _, service in worker_rows)
    if services != sorted(WORKER_SERVICES):
        raise PreviewError(
            'preview workers must be exactly media-preview-1 and media-preview-2'
        )

    media_rows = [row for row in rows if row[2] == MEDIA_SERVICE]
    if len(media_rows) != 1:
        raise PreviewError(
            f'expected exactly one running Media container, found {len(media_rows)}'
        )

    relevant = [*worker_rows, media_rows[0]]
    documents = _inspect_containers(relevant, runner)
    _check_workers(worker_rows, documents, reference, image_id)
    _check_media(media_rows[0], documents[media_rows[0][0]], project, config.media_enabled)
    return config


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    arguments = list(sys.argv[1:] if argv is None else argv)
    mode = 'preflight'
    if arguments and arguments[0] in ('preflight', 'config'):
        mode = arguments.pop(0)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--root',
        default=os.environ.get('VAULT_ROOT', '/opt/vault-chat'),
        help='Vault Chat checkout to validate (default: VAULT_ROOT or /opt/vault-chat)',
    )
    parser.add_argument(
        '--project',
        default=os.environ.get('VAULT_PROJECT', 'vault-chat'),
        help='Compose/Docker project name (default: VAULT_PROJECT or vault-chat)',
    )
    options = parser.parse_args(arguments)
    try:
        if mode == 'config':
            config = load_config(Path(options.root))
            print(f'{config.image_tag} {int(config.media_enabled)}')
            return 0
        config = preflight(Path(options.root), options.project)
    except PreviewError as error:
        prefix = 'invalid .env.preview' if mode == 'config' else 'preview preflight failed'
        print(f'{prefix}: {error}', file=sys.stderr)
        return 1
    state = 'enabled' if config.media_enabled else 'disabled'
    print(f'preview preflight OK: tag={config.image_tag} media={state}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
