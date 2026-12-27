"""Source-only helpers for the opt-in k3s preview transition.

The functions here never pull images and never start workloads while Compose is
serving.  Every external command is injected so the transition can be tested
and wired into ``scripts/vps/cluster.py`` separately.
"""
from __future__ import annotations

import base64
import inspect
import json
import os
import platform
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

PREVIEW_NAMESPACE = 'vault-chat-preview'
PREVIEW_RUNTIMECLASS = 'vault-preview'
PREVIEW_IMAGE_REPO = 'vault-chat/preview'
PREVIEW_CONTAINERD_REPO = 'docker.io/vault-chat/preview'
NATIVE_PREVIEW_PIN = Path('/etc/vault-chat/native-preview-image.json')
PREVIEW_DEPLOYMENTS = ('media-preview-1', 'media-preview-2')
PREVIEW_SECRET_NAME = 'rpc-preview'
PREVIEW_SECRET_KEYS = ('ca.pem', 'tls.crt', 'tls.key')
PREVIEW_RELEASE_PLACEHOLDER = f'{PREVIEW_IMAGE_REPO}:PREVIEW_RELEASE'
CONTAINERD_NAMESPACE = 'k8s.io'
EXPECTED_PIDS_MAX = '16'
EXPECTED_MEMORY_MAX = '201326592'
EXPECTED_MEMORY_SWAP_MAX = '0'
ISOLATION_MANIFESTS = ('namespace.yaml', 'runtime-class.yaml', 'network-policies.yaml')
MANIFEST_NAME = 'workers.yaml'
MAX_MANIFEST_BYTES = 1 << 20
MAX_SECRET_BYTES = 1 << 20

_TAG_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z')
_DIGEST_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_CONTAINER_ID_RE = re.compile(r'[0-9a-f]{64}\Z')
_CGROUP_PATH_RE = re.compile(r'/(?:[A-Za-z0-9_.+@:-]+/)*[A-Za-z0-9_.+@:-]+\Z')

INDEX_MEDIA_TYPES = frozenset({
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
})
MANIFEST_MEDIA_TYPES = frozenset({
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
})
CONFIG_MEDIA_TYPES = frozenset({
    'application/vnd.oci.image.config.v1+json',
    'application/vnd.docker.container.image.v1+json',
})
WORKLOAD_KINDS = frozenset({
    'Pod', 'Deployment', 'ReplicaSet', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob',
})


class PreviewError(RuntimeError):
    """A sanitized preview transition failure; never includes secret material."""


@dataclass(frozen=True)
class PreviewImage:
    tag: str
    reference: str
    containerd_ref: str
    docker_id: str
    manifest_digest: str
    config_digest: str

    @property
    def image_id(self) -> str:
        """The exact CRI image ID (the selected manifest's config digest)."""
        return self.config_digest


def _required_tag(tag: Any) -> str:
    if not isinstance(tag, str) or not _TAG_RE.fullmatch(tag) or tag == 'PREVIEW_RELEASE':
        raise PreviewError('invalid preview image tag')
    return tag


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise PreviewError(f'{label} has no valid sha256 digest')
    return value


def _callable(value: Any, label: str) -> Callable[..., Any]:
    if not callable(value):
        raise TypeError(f'{label} must be callable')
    return value


def _signature(function: Callable[..., Any]) -> inspect.Signature | None:
    try:
        return inspect.signature(function)
    except (TypeError, ValueError):
        return None


def _call_supported(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    signature = _signature(function)
    if signature is None:
        return function(*args, **kwargs)
    parameters = signature.parameters.values()
    if any(parameter.kind is inspect.Parameter.VAR_KEYWORD for parameter in parameters):
        return function(*args, **kwargs)
    accepted = {
        name: value for name, value in kwargs.items() if name in signature.parameters
    }
    return function(*args, **accepted)


def _run_capture(
    run: Callable[..., Any], command: Sequence[str], **options: Any,
) -> str:
    runner = _callable(run, 'run')
    result = _call_supported(runner, list(command), capture=True, **options)
    if not isinstance(result, str):
        raise PreviewError('command returned invalid output')
    return result


def _kubectl(
    kubectl: Callable[..., Any],
    *arguments: str,
    namespace: str | None = PREVIEW_NAMESPACE,
    capture: bool = True,
) -> str:
    runner = _callable(kubectl, 'kubectl')
    signature = _signature(runner)
    has_namespace = (
        signature is not None
        and ('namespace' in signature.parameters
             or any(parameter.kind is inspect.Parameter.VAR_KEYWORD
                    for parameter in signature.parameters.values()))
    )
    arguments = tuple(str(argument) for argument in arguments)
    if namespace and not has_namespace:
        arguments = ('-n', namespace, *arguments)
    result = _call_supported(
        runner, *arguments, namespace=namespace, capture=capture,
    )
    if not isinstance(result, str):
        raise PreviewError('kubectl returned invalid output')
    return result


def _single_json_object(text: str, label: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise PreviewError(f'{label} returned invalid output')
    try:
        document = json.loads(text.strip())
    except (TypeError, ValueError):
        raise PreviewError(f'{label} returned malformed JSON') from None
    if not isinstance(document, dict):
        raise PreviewError(f'{label} returned an invalid object')
    return document


def _parse_ctr_images(text: str, reference: str) -> str | None:
    if not isinstance(text, str):
        raise PreviewError('containerd image listing returned invalid output')
    stripped = text.strip()
    if not stripped:
        return None
    documents: list[dict[str, Any]] | None = None
    try:
        parsed = json.loads(stripped)
    except ValueError:
        parsed = None
    if isinstance(parsed, list):
        documents = parsed
    elif isinstance(parsed, dict):
        documents = [parsed]
    if documents is not None:
        if any(not isinstance(document, dict) for document in documents):
            raise PreviewError('containerd image listing returned an invalid entry')
        digests: list[str] = []
        for document in documents:
            name = document.get('Name', document.get('name', document.get('Ref', document.get('ref'))))
            if name != reference:
                continue
            digest = document.get('Digest', document.get('digest'))
            if digest is None:
                target = document.get('Target', document.get('target'))
                if isinstance(target, dict):
                    digest = target.get('digest', target.get('Digest'))
                elif isinstance(target, str):
                    digest = target
            digests.append(_digest(digest, 'containerd image entry'))
        if len(digests) > 1:
            raise PreviewError('containerd image listing has duplicate exact references')
        return digests[0] if digests else None
    lines = [line for line in stripped.splitlines() if line.strip()]
    if lines and all(line.lstrip().startswith('{') for line in lines):
        try:
            documents = [json.loads(line) for line in lines]
        except ValueError:
            raise PreviewError('containerd image listing returned malformed JSON') from None
        if any(not isinstance(document, dict) for document in documents):
            raise PreviewError('containerd image listing returned an invalid entry')
        digests = []
        for document in documents:
            name = document.get('Name', document.get('name', document.get('Ref', document.get('ref'))))
            if name != reference:
                continue
            digest = document.get('Digest', document.get('digest'))
            if digest is None:
                target = document.get('Target', document.get('target'))
                if isinstance(target, dict):
                    digest = target.get('digest', target.get('Digest'))
                elif isinstance(target, str):
                    digest = target
            digests.append(_digest(digest, 'containerd image entry'))
        if len(digests) > 1:
            raise PreviewError('containerd image listing has duplicate exact references')
        return digests[0] if digests else None
    digests = []
    for line in lines:
        fields = line.split()
        if not fields:
            continue
        if fields[0].upper() in ('REF', 'NAME'):
            continue
        if fields[0] != reference:
            continue
        if len(fields) >= 3:
            digest = fields[2]
        elif len(fields) == 2:
            digest = fields[1]
        else:
            raise PreviewError('containerd image listing has malformed exact reference')
        digests.append(_digest(digest, 'containerd image entry'))
    if len(digests) > 1:
        raise PreviewError('containerd image listing has duplicate exact references')
    return digests[0] if digests else None


def _docker_image(tag: str, run: Callable[..., Any]) -> tuple[str, str]:
    reference = f'{PREVIEW_IMAGE_REPO}:{tag}'
    output = _run_capture(run, [
        'docker', 'image', 'inspect', '--format', '{{json .}}', reference,
    ])
    document = _single_json_object(output, 'docker image inspect')
    image_id = _digest(document.get('Id'), 'Docker preview image')
    tags = document.get('RepoTags')
    if tags is not None:
        if (
            not isinstance(tags, list)
            or any(not isinstance(item, str) for item in tags)
            or reference not in tags
        ):
            raise PreviewError('Docker preview image tag does not match the requested tag')
    return reference, image_id


def _containerd_digest(reference: str, run: Callable[..., Any]) -> str | None:
    output = _run_capture(run, [
        'k3s', 'ctr', '-n', CONTAINERD_NAMESPACE, 'images', 'ls',
    ])
    return _parse_ctr_images(output, reference)


def _content_get(digest: str, run: Callable[..., Any]) -> dict[str, Any]:
    output = _run_capture(run, [
        'k3s', 'ctr', '-n', CONTAINERD_NAMESPACE, 'content', 'get', digest,
    ])
    return _single_json_object(output, f'containerd content {digest}')


def _target_architecture(architecture: str | None) -> str:
    raw = platform.machine() if architecture is None else architecture
    if not isinstance(raw, str) or not raw:
        raise PreviewError('unsupported host architecture for preview images')
    value = raw.lower()
    if value.startswith('linux/'):
        operating_system, _, value = value.partition('/')
        if operating_system != 'linux':
            raise PreviewError('preview images support only linux platforms')
    if value in ('x86_64', 'amd64'):
        return 'amd64'
    if value in ('aarch64', 'arm64'):
        return 'arm64'
    raise PreviewError(f'unsupported platform for preview images: {raw}')


def _select_manifest(content: Mapping[str, Any], architecture: str) -> str:
    descriptors = content.get('manifests')
    if not isinstance(descriptors, list) or not descriptors:
        raise PreviewError('preview image index has no manifests')
    matches: list[str] = []
    for descriptor in descriptors:
        if not isinstance(descriptor, dict):
            raise PreviewError('preview image index has a malformed descriptor')
        digest = _digest(descriptor.get('digest'), 'preview image index manifest')
        platform_value = descriptor.get('platform')
        if not isinstance(platform_value, dict):
            raise PreviewError('preview image index descriptor has no platform')
        operating_system = platform_value.get('os')
        descriptor_arch = platform_value.get('architecture')
        if not isinstance(operating_system, str) or not isinstance(descriptor_arch, str):
            raise PreviewError('preview image index descriptor has a malformed platform')
        if operating_system == 'linux' and descriptor_arch == architecture:
            matches.append(digest)
    if len(matches) != 1:
        raise PreviewError(
            f'preview image index must contain exactly one linux/{architecture} manifest'
        )
    return matches[0]


def _manifest_config(manifest: Mapping[str, Any]) -> str:
    media_type = manifest.get('mediaType')
    if media_type not in MANIFEST_MEDIA_TYPES:
        raise PreviewError('unsupported preview image manifest media type')
    config = manifest.get('config')
    if not isinstance(config, dict):
        raise PreviewError('preview image manifest has no config descriptor')
    config_media_type = config.get('mediaType')
    if config_media_type is not None and config_media_type not in CONFIG_MEDIA_TYPES:
        raise PreviewError('unsupported preview image config media type')
    return _digest(config.get('digest'), 'preview image config')


def _validate_cri_image(
    containerd_ref: str, config_digest: str, run: Callable[..., Any],
) -> None:
    output = _run_capture(run, ['k3s', 'crictl', 'inspecti', containerd_ref])
    document = _single_json_object(output, 'crictl inspecti')
    status = document.get('status')
    if not isinstance(status, dict):
        raise PreviewError('crictl inspecti returned no image status')
    image_id = status.get('id')
    if image_id != config_digest:
        raise PreviewError('CRI image ID does not match the selected manifest config digest')
    repo_tags = status.get('repoTags')
    if repo_tags is not None:
        if not isinstance(repo_tags, list) or any(not isinstance(item, str) for item in repo_tags):
            raise PreviewError('crictl inspecti returned malformed repository tags')
        if containerd_ref not in repo_tags:
            raise PreviewError('CRI image tag does not match the exact preview reference')


def _resolve_chain(
    tag_digest: str,
    docker_id: str,
    *,
    run: Callable[..., Any],
    architecture: str,
) -> tuple[str, str]:
    content = _content_get(tag_digest, run)
    media_type = content.get('mediaType')
    if media_type in INDEX_MEDIA_TYPES:
        manifest_digest = _select_manifest(content, architecture)
        manifest = _content_get(manifest_digest, run)
        config_digest = _manifest_config(manifest)
        linked = {tag_digest, manifest_digest, config_digest}
    elif media_type in MANIFEST_MEDIA_TYPES:
        manifest_digest = tag_digest
        config_digest = _manifest_config(content)
        linked = {tag_digest, config_digest}
    else:
        raise PreviewError('unsupported preview image media type in containerd content')
    if docker_id not in linked:
        raise PreviewError('existing containerd preview tag does not match the Docker image ID')
    return manifest_digest, config_digest


def read_native_preview_pin(path: Path, tag: str) -> PreviewImage:
    """Read an operator-provisioned pin from a previously verified source.

    This pin must be transferred with the exact OCI artifact, not invented
    from the destination tag. Native-only operation must fail closed if it is
    absent or stale; never pull or substitute a different image.
    """
    tag = _required_tag(tag)
    path = Path(path)
    try:
        parent = path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_gid != 0
                or stat.S_IMODE(parent.st_mode) & 0o077):
            raise PreviewError('native preview pin directory must be root-private')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or info.st_nlink != 1 or info.st_size > 4096
                    or stat.S_IMODE(info.st_mode) & 0o077):
                raise PreviewError('unsafe native preview pin')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                raw = stream.read(4097)
        finally:
            os.close(fd)
        def unique(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError('duplicate key')
                obj[key] = value
            return obj
        if len(raw) > 4096:
            raise PreviewError('native preview pin is too large')
        obj = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(obj, dict) or set(obj) != {
            'tag', 'reference', 'containerd_ref', 'docker_id', 'manifest_digest', 'config_digest',
        }:
            raise PreviewError('native preview pin schema is invalid')
        if (obj['tag'] != tag or obj['reference'] != f'{PREVIEW_IMAGE_REPO}:{tag}'
                or obj['containerd_ref'] != f'{PREVIEW_CONTAINERD_REPO}:{tag}'):
            raise PreviewError('native preview pin does not match configured tag')
        for key in ('docker_id', 'manifest_digest', 'config_digest'):
            _digest(obj[key], 'native preview pin digest')
        return PreviewImage(**obj)
    except (OSError, ValueError, UnicodeError) as error:
        raise PreviewError('native preview pin is missing or invalid') from error


def stage_image(
    tag: str,
    *,
    run: Callable[..., Any],
    pipe: Callable[..., Any],
    architecture: str | None = None,
    native_pin: Path | None = None,
) -> PreviewImage:
    """Verify the exact preview image and resolve its CRI image ID."""
    tag = _required_tag(tag)
    runner = _callable(run, 'run')
    import_pipe = _callable(pipe, 'pipe')
    target_arch = _target_architecture(architecture)
    pinned = read_native_preview_pin(native_pin, tag) if native_pin is not None else None
    reference, docker_id = (pinned.reference, pinned.docker_id) if pinned else _docker_image(tag, runner)
    containerd_ref = f'{PREVIEW_CONTAINERD_REPO}:{tag}'

    digest = _containerd_digest(containerd_ref, runner)
    if digest is None:
        if pinned:
            raise PreviewError('native preview image must be imported from the pinned OCI archive')
        import_pipe(
            ['docker', 'save', reference],
            ['k3s', 'ctr', '-n', CONTAINERD_NAMESPACE, 'images', 'import', '-'],
        )
        digest = _containerd_digest(containerd_ref, runner)
        if digest is None:
            raise PreviewError('preview image import did not create the exact containerd tag')

    manifest_digest, config_digest = _resolve_chain(
        digest, docker_id, run=runner, architecture=target_arch,
    )
    if pinned and (manifest_digest, config_digest) != (pinned.manifest_digest, pinned.config_digest):
        raise PreviewError('native preview image does not match pinned manifest/config digests')
    _validate_cri_image(containerd_ref, config_digest, runner)
    return PreviewImage(
        tag=tag,
        reference=reference,
        containerd_ref=containerd_ref,
        docker_id=docker_id,
        manifest_digest=manifest_digest,
        config_digest=config_digest,
    )


def _read_manifest(path: Path, label: str) -> str:
    try:
        info = path.lstat()
    except OSError as error:
        raise PreviewError(f'{label} is unavailable ({type(error).__name__})') from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise PreviewError(f'{label} must be a regular checked-in file')
    if info.st_size > MAX_MANIFEST_BYTES:
        raise PreviewError(f'{label} is too large')
    try:
        return path.read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError) as error:
        raise PreviewError(f'{label} cannot be read ({type(error).__name__})') from None


def _preview_manifest_dir(root: Any) -> Path:
    return Path(root) / 'deployments/k8s/vps/preview'


def _validate_no_workloads(text: str, label: str) -> None:
    if PREVIEW_RELEASE_PLACEHOLDER in text or 'PREVIEW_RELEASE' in text:
        raise PreviewError(f'{label} contains an unreplaced preview placeholder')
    for match in re.finditer(r'(?m)^\s*kind:\s*([A-Za-z0-9]+)\s*$', text):
        if match.group(1) in WORKLOAD_KINDS:
            raise PreviewError(f'{label} unexpectedly contains a workload')


def stage_isolation(root: Any, *, apply: Callable[[str], Any]) -> None:
    """Apply namespace, RuntimeClass and NetworkPolicies only, never workloads."""
    apply_text = _callable(apply, 'apply')
    directory = _preview_manifest_dir(root)
    for name in ISOLATION_MANIFESTS:
        text = _read_manifest(directory / name, name)
        _validate_no_workloads(text, name)
        apply_text(text)


def _read_secret_material(root: Any) -> dict[str, bytes]:
    directory = Path(root) / 'secrets/rpc/preview'
    try:
        info = directory.lstat()
    except OSError:
        raise PreviewError('preview RPC secret material is unavailable') from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise PreviewError('preview RPC secret material must be a regular directory')
    values: dict[str, bytes] = {}
    for name in PREVIEW_SECRET_KEYS:
        path = directory / name
        try:
            file_info = path.lstat()
        except OSError:
            raise PreviewError(f'preview RPC secret {name} is unavailable') from None
        if stat.S_ISLNK(file_info.st_mode) or not stat.S_ISREG(file_info.st_mode):
            raise PreviewError(f'preview RPC secret {name} must be a regular file')
        if file_info.st_size <= 0 or file_info.st_size > MAX_SECRET_BYTES:
            raise PreviewError(f'preview RPC secret {name} has an invalid size')
        try:
            values[name] = path.read_bytes()
        except OSError:
            raise PreviewError(f'preview RPC secret {name} cannot be read') from None
    return values


def build_preview_secret(root: Any) -> str:
    """Return the one Secret allowed for preview workers, without printing it."""
    material = _read_secret_material(root)
    document = {
        'apiVersion': 'v1',
        'kind': 'Secret',
        'metadata': {'name': PREVIEW_SECRET_NAME, 'namespace': PREVIEW_NAMESPACE},
        'type': 'Opaque',
        'data': {
            name: base64.b64encode(material[name]).decode('ascii')
            for name in PREVIEW_SECRET_KEYS
        },
    }
    return json.dumps(document, separators=(',', ':'))


def stage_secret(root: Any, *, apply: Callable[[str], Any]) -> None:
    """Apply only rpc-preview in vault-chat-preview with the three RPC keys."""
    apply_text = _callable(apply, 'apply')
    text = build_preview_secret(root)
    try:
        apply_text(text)
    except Exception:
        raise PreviewError('failed to apply the preview RPC secret') from None


def render_workers(root: Any, tag: str) -> str:
    """Render the checked-in workers manifest, replacing exactly two tags."""
    tag = _required_tag(tag)
    directory = _preview_manifest_dir(root)
    text = _read_manifest(directory / MANIFEST_NAME, MANIFEST_NAME)
    placeholder_count = text.count(PREVIEW_RELEASE_PLACEHOLDER)
    if placeholder_count != 2 or text.count('PREVIEW_RELEASE') != 2:
        raise PreviewError('workers manifest must contain exactly two PREVIEW_RELEASE images')
    replacement = f'{PREVIEW_IMAGE_REPO}:{tag}'
    rendered = text.replace(PREVIEW_RELEASE_PLACEHOLDER, replacement)
    if 'PREVIEW_RELEASE' in rendered:
        raise PreviewError('workers manifest still contains a preview placeholder')
    images = re.findall(r'(?m)^\s*image:\s*(\S+)\s*$', rendered)
    if len(images) != 2 or any(image != replacement for image in images):
        raise PreviewError('workers manifest does not contain exactly two exact preview images')
    deployments = re.findall(r'(?m)^\s*kind:\s*Deployment\s*$', rendered)
    if len(deployments) != 2:
        raise PreviewError('workers manifest must contain exactly two Deployments')
    if re.search(r'(?m)^\s*runtimeClassName:\s*(?!vault-preview\s*$)\S+', rendered):
        raise PreviewError('workers manifest has an unexpected RuntimeClass')
    return rendered


def stage_preview(
    root: Any,
    tag: str,
    *,
    run: Callable[..., Any],
    apply: Callable[[str], Any],
    pipe: Callable[..., Any],
    architecture: str | None = None,
    native_pin: Path | None = None,
) -> PreviewImage:
    """Stage the verified image and isolation objects; start no workload."""
    image = stage_image(tag, run=run, pipe=pipe, architecture=architecture, native_pin=native_pin)
    stage_isolation(root, apply=apply)
    stage_secret(root, apply=apply)
    return image


def rollout_preview(kubectl: Callable[..., Any], *, timeout: str = '300s') -> None:
    if not isinstance(timeout, str) or not timeout:
        raise PreviewError('invalid rollout timeout')
    for name in PREVIEW_DEPLOYMENTS:
        _kubectl(
            kubectl, 'rollout', 'status', f'deployment/{name}',
            f'--timeout={timeout}', namespace=PREVIEW_NAMESPACE, capture=True,
        )


def start_preview(
    root: Any,
    tag: str,
    *,
    apply: Callable[[str], Any],
    kubectl: Callable[..., Any],
    compose_stopped: Callable[[], bool] | bool,
    timeout: str = '300s',
) -> None:
    """Start only the two checked-in preview Deployments after Compose stops."""
    apply_text = _callable(apply, 'apply')
    stopped = compose_stopped() if callable(compose_stopped) else compose_stopped
    if stopped is not True:
        raise PreviewError('refusing to start preview workers before Compose is stopped')
    text = render_workers(root, tag)
    apply_text(text)
    rollout_preview(kubectl, timeout=timeout)


def _expected_ref(tag: str) -> str:
    return f'{PREVIEW_IMAGE_REPO}:{_required_tag(tag)}'


def _check_deployment(
    document: Mapping[str, Any], name: str, expected_image: str,
) -> None:
    metadata = document.get('metadata')
    if (
        not isinstance(metadata, dict)
        or metadata.get('name') != name
        or metadata.get('namespace') != PREVIEW_NAMESPACE
    ):
        raise PreviewError(f'preview deployment {name} has unexpected metadata')
    spec = document.get('spec')
    if not isinstance(spec, dict) or spec.get('replicas', 1) != 1:
        raise PreviewError(f'preview deployment {name} must have exactly one replica')
    template = spec.get('template')
    template_spec = template.get('spec') if isinstance(template, dict) else None
    if not isinstance(template_spec, dict):
        raise PreviewError(f'preview deployment {name} has no pod template')
    if template_spec.get('runtimeClassName') != PREVIEW_RUNTIMECLASS:
        raise PreviewError(f'preview deployment {name} does not use {PREVIEW_RUNTIMECLASS}')
    containers = template_spec.get('containers')
    if not isinstance(containers, list) or len(containers) != 1:
        raise PreviewError(f'preview deployment {name} must have exactly one container')
    container = containers[0]
    if not isinstance(container, dict) or container.get('image') != expected_image:
        raise PreviewError(f'preview deployment {name} has an unexpected image')
    if container.get('name') != name:
        raise PreviewError(f'preview deployment {name} has an unexpected container name')


def _reported_image_id(
    value: Any, label: str, expected_id: str, allowed: set[str],
) -> None:
    """Accept a CRI container image ID only when it names the verified image."""
    if not isinstance(value, str) or not value:
        raise PreviewError(f'{label} reports a malformed image ID')
    candidates = {expected_id, *allowed}
    if value in candidates:
        return
    if '@' in value and value.rsplit('@', 1)[1] in candidates:
        return
    raise PreviewError(f'{label} reports a different container image ID')


def _check_pod(
    document: Mapping[str, Any],
    name: str,
    expected_image: str,
    expected_id: str,
    allowed_image_ids: set[str],
) -> str:
    metadata = document.get('metadata')
    if (
        not isinstance(metadata, dict)
        or metadata.get('namespace') != PREVIEW_NAMESPACE
    ):
        raise PreviewError(f'preview pod for {name} has unexpected metadata')
    labels = metadata.get('labels')
    if not isinstance(labels, dict) or labels.get('app') != name:
        raise PreviewError(f'preview pod for {name} has unexpected labels')
    spec = document.get('spec')
    if not isinstance(spec, dict) or spec.get('runtimeClassName') != PREVIEW_RUNTIMECLASS:
        raise PreviewError(f'preview pod for {name} does not use {PREVIEW_RUNTIMECLASS}')
    containers = spec.get('containers')
    if not isinstance(containers, list) or len(containers) != 1:
        raise PreviewError(f'preview pod for {name} must have exactly one container')
    container = containers[0]
    if not isinstance(container, dict) or container.get('image') != expected_image:
        raise PreviewError(f'preview pod for {name} has an unexpected image')
    status = document.get('status')
    if not isinstance(status, dict) or status.get('phase') != 'Running':
        raise PreviewError(f'preview pod for {name} is not running')
    conditions = status.get('conditions')
    if not isinstance(conditions, list):
        raise PreviewError(f'preview pod for {name} has no readiness conditions')
    ready = [
        condition for condition in conditions
        if isinstance(condition, dict) and condition.get('type') == 'Ready'
    ]
    if len(ready) != 1 or ready[0].get('status') != 'True':
        raise PreviewError(f'preview pod for {name} is not ready')
    statuses = status.get('containerStatuses')
    if not isinstance(statuses, list) or len(statuses) != 1:
        raise PreviewError(f'preview pod for {name} has no single container status')
    container_status = statuses[0]
    if (
        not isinstance(container_status, dict)
        or container_status.get('name') != name
        or container_status.get('ready') is not True
        or container_status.get('image') not in (expected_image, 'docker.io/' + expected_image)
    ):
        raise PreviewError(f'preview container for {name} is not ready with the exact image')
    _reported_image_id(
        container_status.get('imageID'), f'preview container for {name}',
        expected_id, allowed_image_ids,
    )
    container_id = container_status.get('containerID')
    if not isinstance(container_id, str) or not container_id.startswith('containerd://'):
        raise PreviewError(f'preview container for {name} has no supported container ID')
    identifier = container_id.removeprefix('containerd://')
    if not _CONTAINER_ID_RE.fullmatch(identifier):
        raise PreviewError(f'preview container for {name} has an invalid container ID')
    return identifier


def _container_pid(
    container_id: str, run: Callable[..., Any],
) -> int:
    output = _run_capture(run, ['k3s', 'crictl', 'inspect', container_id])
    document = _single_json_object(output, 'crictl inspect')
    status = document.get('status')
    if not isinstance(status, dict) or status.get('id') != container_id:
        raise PreviewError('crictl inspect returned a different container ID')
    info = document.get('info')
    if not isinstance(info, dict):
        raise PreviewError('crictl inspect returned no container information')
    pid = info.get('pid')
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise PreviewError('crictl inspect returned an invalid container PID')
    return pid


def _cgroup2_path(pid: int, proc_root: Path) -> str:
    path = Path(proc_root) / str(pid) / 'cgroup'
    try:
        text = path.read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError) as error:
        raise PreviewError(f'cannot read /proc/{pid}/cgroup ({type(error).__name__})') from None
    lines = [line for line in text.splitlines() if line]
    if len(lines) != 1:
        raise PreviewError(f'/proc/{pid}/cgroup is not a single cgroup2 hierarchy')
    line = lines[0]
    hierarchy, separator, cgroup = line.partition('::')
    if hierarchy != '0' or not separator or not _CGROUP_PATH_RE.fullmatch(cgroup):
        raise PreviewError(f'/proc/{pid}/cgroup has an invalid cgroup2 path')
    parts = cgroup.lstrip('/').split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise PreviewError(f'/proc/{pid}/cgroup has an unsafe cgroup2 path')
    return cgroup


def _cgroup_limit(cgroup_root: Path, cgroup: str, name: str, expected: str) -> None:
    relative = Path(*cgroup.lstrip('/').split('/'))
    path = Path(cgroup_root) / relative / name
    try:
        text = path.read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError) as error:
        raise PreviewError(f'cannot read cgroup2 {name} ({type(error).__name__})') from None
    if text not in (expected, expected + '\n'):
        raise PreviewError(f'cgroup2 {name} is {text.strip()!r}, expected {expected!r}')


def verify_cgroup2_limits(
    pid: int,
    *,
    proc_root: Path = Path('/proc'),
    cgroup_root: Path = Path('/sys/fs/cgroup'),
) -> None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise PreviewError('invalid PID for cgroup2 verification')
    cgroup = _cgroup2_path(pid, Path(proc_root))
    root = Path(cgroup_root)
    _cgroup_limit(root, cgroup, 'pids.max', EXPECTED_PIDS_MAX)
    _cgroup_limit(root, cgroup, 'memory.max', EXPECTED_MEMORY_MAX)
    _cgroup_limit(root, cgroup, 'memory.swap.max', EXPECTED_MEMORY_SWAP_MAX)


def verify_preview(
    tag: str,
    image_id: str | PreviewImage,
    *,
    kubectl: Callable[..., Any],
    run: Callable[..., Any],
    proc_root: Path = Path('/proc'),
    cgroup_root: Path = Path('/sys/fs/cgroup'),
) -> None:
    """Verify both deployments, their running pods and host cgroup2 limits."""
    expected_image = _expected_ref(tag)
    if isinstance(image_id, PreviewImage):
        expected_id = _digest(image_id.image_id, 'expected CRI image ID')
        allowed_image_ids = {
            image_id.manifest_digest, image_id.docker_id, image_id.config_digest,
        }
    else:
        expected_id = _digest(image_id, 'expected CRI image ID')
        allowed_image_ids = {expected_id}
    runner = _callable(run, 'run')
    kubectl_runner = _callable(kubectl, 'kubectl')
    for name in PREVIEW_DEPLOYMENTS:
        deployment_output = _kubectl(
            kubectl_runner, 'get', 'deployment', name, '-o', 'json',
            namespace=PREVIEW_NAMESPACE, capture=True,
        )
        _check_deployment(
            _single_json_object(deployment_output, f'deployment {name}'),
            name,
            expected_image,
        )
        pods_output = _kubectl(
            kubectl_runner, 'get', 'pods', '-l', f'app={name}', '-o', 'json',
            namespace=PREVIEW_NAMESPACE, capture=True,
        )
        pods = _single_json_object(pods_output, f'pods for {name}')
        items = pods.get('items')
        if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
            raise PreviewError(f'expected exactly one running pod for {name}')
        container_id = _check_pod(
            items[0], name, expected_image, expected_id, allowed_image_ids,
        )
        pid = _container_pid(container_id, runner)
        verify_cgroup2_limits(pid, proc_root=proc_root, cgroup_root=cgroup_root)


def start_and_verify_preview(
    root: Any,
    tag: str,
    image_id: str | PreviewImage,
    *,
    apply: Callable[[str], Any],
    kubectl: Callable[..., Any],
    run: Callable[..., Any],
    compose_stopped: Callable[[], bool] | bool,
    timeout: str = '300s',
    proc_root: Path = Path('/proc'),
    cgroup_root: Path = Path('/sys/fs/cgroup'),
) -> None:
    start_preview(
        root, tag, apply=apply, kubectl=kubectl,
        compose_stopped=compose_stopped, timeout=timeout,
    )
    verify_preview(
        tag, image_id, kubectl=kubectl, run=run,
        proc_root=proc_root, cgroup_root=cgroup_root,
    )


def stop_preview(*, kubectl: Callable[..., Any]) -> None:
    """Delete only the two preview Deployments; fail if any Pod remains."""
    kubectl_runner = _callable(kubectl, 'kubectl')
    try:
        _kubectl(
            kubectl_runner, 'delete', 'deployment', *PREVIEW_DEPLOYMENTS,
            '--ignore-not-found', '--cascade=foreground', '--timeout=120s',
            namespace=PREVIEW_NAMESPACE, capture=True,
        )
    except Exception as error:
        if isinstance(error, PreviewError):
            raise
        raise PreviewError(
            f'could not remove the two preview deployments ({type(error).__name__})'
        ) from None
    output = _kubectl(
        kubectl_runner, 'get', 'pods', '-o', 'json',
        namespace=PREVIEW_NAMESPACE, capture=True,
    )
    pods = _single_json_object(output, 'preview namespace pods')
    items = pods.get('items')
    if not isinstance(items, list):
        raise PreviewError('preview namespace pod listing is malformed')
    if items:
        names = []
        for item in items:
            metadata = item.get('metadata') if isinstance(item, dict) else None
            pod_name = metadata.get('name') if isinstance(metadata, dict) else None
            names.append(pod_name if isinstance(pod_name, str) and pod_name else '<unknown>')
        raise PreviewError(
            'preview namespace still contains Pods before Compose rollback: '
            + ', '.join(names)
        )
