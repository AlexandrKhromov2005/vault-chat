"""Pure validation and staged planning for the compact SIEM profile.

This is a source-only preparatory API.  It receives Kubernetes objects that the
caller has already rendered and parsed from a synthetic Kustomize build.  It
never reads files, invokes tools, contacts a cluster, applies Secrets or prints
values. Use only a locally rendered, exact reviewed source tree. Scope checks
are not a general Kubernetes admission policy for arbitrary external workloads.  It does not install, initialize OpenSearch security or activate any
workload.

Secret adapters are separate pure functions.  They accept explicit byte
mappings with strict exact key sets and return Secret documents without logging; their encoded data is sensitive and only for private stdin.  No admin client certificate/key or CA signing key is
allowed in rendered Kubernetes objects or in these adapters.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from collections.abc import Iterable, Mapping
import re
from typing import Any

NAMESPACE = 'vault-siem'
CHAT_NAMESPACE = 'vault-chat'
EDGE_NAMESPACE = 'vault-chat-edge'
PREVIEW_NAMESPACE = 'vault-chat-preview'
INTEGRATED_NAMESPACES = ('vault-patroni-auth','vault-patroni-chat','vault-patroni-media','vault-patroni-calls','vault-chat-monitoring','kube-system')
CNPG_NAMESPACES = ('vault-cnpg-auth','vault-cnpg-chat','vault-cnpg-media','vault-cnpg-calls')
CNPG_OPERATOR_NAMESPACE = 'cnpg-system'
CNPG_SCOPED_NAMESPACES = (*CNPG_NAMESPACES, CNPG_OPERATOR_NAMESPACE,
                          'vault-chat-monitoring', 'kube-system')
COLLECTOR_SERVICE_ACCOUNT = 'vault-siem-collector'
COLLECTOR_NAME = 'vault-siem-collector'
COLLECTOR_RBAC_NAME = 'vault-siem-collector-pods'
OPENSEARCH_NAME = 'opensearch'
OPENSEARCH_CONFIG_NAME = 'vault-siem-opensearch-config'
COLLECTOR_CONFIG_NAME = 'vault-siem-collector-config'

# Explicit, opt-in native OpenSearch fs snapshot repository profile.  The
# default compact/CNPG/preview profiles never include these resources.
BACKUP_PVC_NAME = 'vault-siem-backup-repository'
BACKUP_VOLUME_NAME = 'backup-repository'
BACKUP_REPOSITORY_PATH = '/var/backups/vault-chat/siem'
BACKUP_MOUNT_PATH = BACKUP_REPOSITORY_PATH
BACKUP_PVC_DEFAULT_SIZE = '10Gi'
BACKUP_PVC_MIN_MIB = 1024
BACKUP_PVC_MAX_MIB = 1024 * 1024
# Exact reviewed TLS/security configuration plus the single backup repository path.
BACKUP_OPENSEARCH_CONFIG_SHA256 = 'c95ec7ef96afa5695771fa6e83d90fbc920d233274fff83e20b59ac3d8ec19ac'

NODE_TLS_SECRET_NAME = 'vault-siem-opensearch-tls'
COLLECTOR_CA_SECRET_NAME = 'vault-siem-opensearch-ca'
WRITER_SECRET_NAME = 'vault-siem-opensearch-credentials'

NODE_TLS_KEYS = ('ca.crt', 'node.crt', 'node.key')
COLLECTOR_CA_KEYS = ('ca.crt',)
WRITER_KEYS = ('username', 'password')

FOUNDATION_STAGE = 'foundation'
OPENSEARCH_STAGE = 'opensearch'
COLLECTOR_STAGE = 'collector'

COLLECTOR_BLOCKED_UNTIL = (
    'security-index-initialized',
    'authenticated-rbac-verified',
    'tls-verified',
    'index-template-verified',
    'retention-policy-verified',
    'alert-monitors-verified',
)

ALLOWED_KINDS = frozenset({
    'Namespace',
    'ServiceAccount',
    'ConfigMap',
    'Role',
    'RoleBinding',
    'Service',
    'StatefulSet',
    'NetworkPolicy',
    'DaemonSet',
    'PersistentVolumeClaim',
})

_API_VERSIONS = {
    'Namespace': 'v1',
    'ServiceAccount': 'v1',
    'ConfigMap': 'v1',
    'Role': 'rbac.authorization.k8s.io/v1',
    'RoleBinding': 'rbac.authorization.k8s.io/v1',
    'Service': 'v1',
    'StatefulSet': 'apps/v1',
    'NetworkPolicy': 'networking.k8s.io/v1',
    'DaemonSet': 'apps/v1',
    'PersistentVolumeClaim': 'v1',
}

_CONFIG_SUFFIX_RE = re.compile(r'[a-z0-9]{10}\Z')
_BACKUP_SIZE_RE = re.compile(r'([1-9][0-9]{0,5})(Mi|Gi)\Z')
_FORBIDDEN_MATERIAL_NAMES = ('admin.key', 'admin.crt', 'ca.key')
_PRIVATE_KEY_MARKERS = (
    '-----BEGIN PRIVATE KEY-----',
    '-----BEGIN RSA PRIVATE KEY-----',
    '-----BEGIN EC PRIVATE KEY-----',
    '-----BEGIN ENCRYPTED PRIVATE KEY-----',
)
_SECRET_ENV_NAME_RE = re.compile(r'(?:PASSWORD|SECRET|TOKEN|CREDENTIAL|PRIVATE_KEY)', re.I)


class SiemStagingError(ValueError):
    """A sanitized validation failure; never includes secret values."""


@dataclass(frozen=True)
class ApplyStage:
    """One ordered apply list from the staged compact profile."""

    name: str
    objects: tuple[dict[str, Any], ...]
    required_secrets: tuple[str, ...] = ()
    blocked_until: tuple[str, ...] = ()

    @property
    def apply_list(self) -> list[dict[str, Any]]:
        """Return a fresh list of objects for a future external executor."""
        return list(self.objects)


@dataclass(frozen=True)
class InstallationPlan:
    """Validated compact profile split into ordered apply stages."""

    preview: bool
    stages: tuple[ApplyStage, ...]
    integrated: bool = False
    cnpg: bool = False
    backup: bool = False
    backup_pvc_size: str | None = None

    def stage(self, name: str) -> ApplyStage:
        for stage in self.stages:
            if stage.name == name:
                return stage
        raise KeyError(name)


def _require_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise SiemStagingError(f'{label} must be a mapping')
    return value


def _require_nonempty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise SiemStagingError(f'{label} must be a non-empty string')
    return value


def _reject_forbidden_material(value: Any, label: str) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                raise SiemStagingError(f'{label} has a non-string field name')
            if any(token in key for token in _FORBIDDEN_MATERIAL_NAMES):
                raise SiemStagingError(f'{label} contains forbidden private material')
            _reject_forbidden_material(child, label)
    elif isinstance(value, list):
        for child in value:
            _reject_forbidden_material(child, label)
    elif isinstance(value, str):
        if any(token in value for token in _FORBIDDEN_MATERIAL_NAMES):
            raise SiemStagingError(f'{label} contains forbidden private material')
        if any(marker in value for marker in _PRIVATE_KEY_MARKERS):
            raise SiemStagingError(f'{label} contains raw private key material')


def _config_map_role(name: str) -> str | None:
    for base, role in (
        (OPENSEARCH_CONFIG_NAME, 'opensearch'),
        (COLLECTOR_CONFIG_NAME, 'collector'),
    ):
        if name == base:
            return role
        prefix = base + '-'
        if name.startswith(prefix) and _CONFIG_SUFFIX_RE.fullmatch(name[len(prefix):]):
            return role
    return None


def _validate_backup_pvc_size(value: Any) -> str:
    if type(value) is not str or not _BACKUP_SIZE_RE.fullmatch(value):
        raise SiemStagingError(
            'backup PVC size must be an explicit bounded Mi or Gi quantity'
        )
    number, unit = _BACKUP_SIZE_RE.fullmatch(value).groups()
    mib = int(number) * (1024 if unit == 'Gi' else 1)
    if not BACKUP_PVC_MIN_MIB <= mib <= BACKUP_PVC_MAX_MIB:
        raise SiemStagingError('backup PVC size is outside the reviewed bounds')
    return value


def _validate_repository_config(config: Any, *, backup: bool) -> None:
    if not isinstance(config, str):
        raise SiemStagingError('OpenSearch configuration must be text')
    lines = config.splitlines()
    occurrences = [
        index for index, line in enumerate(lines)
        if not line.lstrip().startswith('#') and 'path.repo' in line
    ]
    if not backup:
        if occurrences:
            raise SiemStagingError(
                'path.repo is only allowed with the explicit backup profile'
            )
        return
    if hashlib.sha256(config.encode('utf-8')).hexdigest() != BACKUP_OPENSEARCH_CONFIG_SHA256:
        raise SiemStagingError('backup OpenSearch configuration differs from reviewed source')
    if len(occurrences) != 1:
        raise SiemStagingError(
            'backup profile requires exactly one path.repo setting'
        )
    start = occurrences[0]
    expected = ['path.repo:', f'  - {BACKUP_REPOSITORY_PATH}']
    if lines[start:start + 2] != expected:
        raise SiemStagingError(
            'backup path.repo must exactly match the dedicated repository mount'
        )
    for line in lines[start + 2:]:
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if line[0].isspace() or line.startswith('-'):
            raise SiemStagingError(
                'backup path.repo must contain exactly one reviewed path'
            )
        break


def _validate_persistent_volume_claim(
    obj: Mapping[str, Any], expected_size: str,
) -> None:
    metadata = _require_mapping(obj.get('metadata'), 'PersistentVolumeClaim metadata')
    if set(metadata) != {'name', 'namespace'}:
        raise SiemStagingError('backup PersistentVolumeClaim metadata has unexpected fields')
    if metadata.get('name') != BACKUP_PVC_NAME or metadata.get('namespace') != NAMESPACE:
        raise SiemStagingError('unexpected backup PersistentVolumeClaim identity')
    spec = _require_mapping(obj.get('spec'), 'PersistentVolumeClaim spec')
    if set(spec) != {'accessModes', 'resources'}:
        raise SiemStagingError('backup PersistentVolumeClaim spec has unexpected fields')
    if spec.get('accessModes') != ['ReadWriteOnce']:
        raise SiemStagingError('backup PersistentVolumeClaim must be ReadWriteOnce')
    resources = _require_mapping(spec.get('resources'), 'PersistentVolumeClaim resources')
    if set(resources) != {'requests'}:
        raise SiemStagingError('backup PersistentVolumeClaim has unexpected resource fields')
    requests = _require_mapping(resources.get('requests'), 'PersistentVolumeClaim requests')
    if set(requests) != {'storage'} or requests.get('storage') != expected_size:
        raise SiemStagingError('backup PersistentVolumeClaim size does not match the reviewed size')


def _require_metadata(obj: Mapping[str, Any], kind: str) -> tuple[str, str | None]:
    metadata = _require_mapping(obj.get('metadata'), f'{kind} metadata')
    name = _require_nonempty_str(metadata.get('name'), f'{kind} metadata.name')
    namespace = metadata.get('namespace')
    if namespace is not None:
        namespace = _require_nonempty_str(namespace, f'{kind} metadata.namespace')
    if kind == 'Namespace':
        if namespace is not None:
            raise SiemStagingError('Namespace metadata.namespace must be absent')
    elif namespace is None:
        raise SiemStagingError(f'{kind} must name its namespace explicitly')
    return name, namespace


def _validate_namespace(obj: Mapping[str, Any]) -> None:
    spec = _require_mapping(obj.get('metadata'), 'Namespace metadata')
    if spec.get('name') != NAMESPACE:
        raise SiemStagingError('only the vault-siem Namespace is allowed')


def _validate_service_account(obj: Mapping[str, Any]) -> None:
    metadata = _require_mapping(obj.get('metadata'), 'ServiceAccount metadata')
    if metadata.get('name') != COLLECTOR_SERVICE_ACCOUNT:
        raise SiemStagingError('unexpected ServiceAccount name')
    if metadata.get('namespace') != NAMESPACE:
        raise SiemStagingError('ServiceAccount must be in vault-siem')


def _validate_config_map(obj: Mapping[str, Any], role: str | None, *, backup: bool = False) -> None:
    if role is None:
        raise SiemStagingError('unexpected ConfigMap')
    data = _require_mapping(obj.get('data'), 'ConfigMap data')
    expected = {'opensearch.yml'} if role == 'opensearch' else {'fluent-bit.conf', 'normalize.lua'}
    if set(data) != expected:
        raise SiemStagingError('ConfigMap has unexpected data keys')
    if obj.get('binaryData'):
        raise SiemStagingError('ConfigMap binaryData is not allowed')
    for key, value in data.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise SiemStagingError('ConfigMap data must contain text keys and values')
    if role == 'opensearch':
        _validate_repository_config(data['opensearch.yml'], backup=backup)


def _validate_role(obj: Mapping[str, Any]) -> None:
    rules = obj.get('rules')
    if not isinstance(rules, list) or len(rules) != 1:
        raise SiemStagingError('collector Role must contain exactly one pods rule')
    rule = _require_mapping(rules[0], 'Role rule')
    if set(rule) != {'apiGroups', 'resources', 'verbs'}:
        raise SiemStagingError('collector Role rule has unexpected fields')
    if rule.get('apiGroups') != ['']:
        raise SiemStagingError('collector Role must use only the core API group')
    if rule.get('resources') != ['pods']:
        raise SiemStagingError('collector Role may grant only pod metadata access')
    verbs = rule.get('verbs')
    if (
        not isinstance(verbs, list)
        or len(verbs) != 3
        or set(verbs) != {'get', 'list', 'watch'}
    ):
        raise SiemStagingError('collector Role may grant only get, list and watch on pods')


def _validate_role_binding(obj: Mapping[str, Any]) -> None:
    role_ref = _require_mapping(obj.get('roleRef'), 'RoleBinding roleRef')
    if set(role_ref) != {'apiGroup', 'kind', 'name'}:
        raise SiemStagingError('RoleBinding roleRef has unexpected fields')
    if (
        role_ref.get('apiGroup') != 'rbac.authorization.k8s.io'
        or role_ref.get('kind') != 'Role'
        or role_ref.get('name') != COLLECTOR_RBAC_NAME
    ):
        raise SiemStagingError('RoleBinding must reference the scoped collector Role')
    subjects = obj.get('subjects')
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise SiemStagingError('RoleBinding must reference exactly one ServiceAccount')
    subject = _require_mapping(subjects[0], 'RoleBinding subject')
    if not set(subject) <= {'kind', 'name', 'namespace', 'apiGroup'}:
        raise SiemStagingError('RoleBinding subject has unexpected fields')
    if subject.get('apiGroup') not in (None, ''):
        raise SiemStagingError('RoleBinding subject has an unexpected API group')
    if (
        subject.get('kind') != 'ServiceAccount'
        or subject.get('name') != COLLECTOR_SERVICE_ACCOUNT
        or subject.get('namespace') != NAMESPACE
    ):
        raise SiemStagingError('RoleBinding subject must be the vault-siem collector ServiceAccount')


def _validate_service(obj: Mapping[str, Any]) -> None:
    metadata = _require_mapping(obj.get('metadata'), 'Service metadata')
    if metadata.get('name') != OPENSEARCH_NAME or metadata.get('namespace') != NAMESPACE:
        raise SiemStagingError('unexpected Service name or namespace')
    spec = _require_mapping(obj.get('spec'), 'Service spec')
    if spec.get('type') != 'ClusterIP':
        raise SiemStagingError('SIEM Service must be ClusterIP only')
    for forbidden in (
        'externalIPs',
        'externalName',
        'loadBalancerIP',
        'loadBalancerSourceRanges',
        'allocateLoadBalancerNodePorts',
        'healthCheckNodePort',
        'clusterIP',
        'clusterIPs',
    ):
        if forbidden in spec:
            raise SiemStagingError('SIEM Service contains public or unexpected exposure fields')
    if spec.get('selector') != {'app': OPENSEARCH_NAME}:
        raise SiemStagingError('SIEM Service selector is not the reviewed OpenSearch selector')
    ports = spec.get('ports')
    if ports != [{
        'name': 'http',
        'port': 9200,
        'targetPort': 9200,
        'protocol': 'TCP',
    }]:
        raise SiemStagingError('SIEM Service may expose only TCP port 9200')


def _validate_network_policy(obj: Mapping[str, Any]) -> None:
    metadata = _require_mapping(obj.get('metadata'), 'NetworkPolicy metadata')
    if metadata.get('name') != OPENSEARCH_NAME or metadata.get('namespace') != NAMESPACE:
        raise SiemStagingError('unexpected NetworkPolicy name or namespace')
    spec = _require_mapping(obj.get('spec'), 'NetworkPolicy spec')
    if spec.get('podSelector') != {'matchLabels': {'app': OPENSEARCH_NAME}}:
        raise SiemStagingError('NetworkPolicy must select the OpenSearch Pods')
    policy_types = spec.get('policyTypes')
    if (
        not isinstance(policy_types, list)
        or len(policy_types) != 2
        or set(policy_types) != {'Ingress', 'Egress'}
    ):
        raise SiemStagingError('NetworkPolicy must default-deny Ingress and Egress')
    ingress = spec.get('ingress')
    if ingress != [{
        'from': [{'podSelector': {'matchLabels': {'app': COLLECTOR_NAME}}}],
        'ports': [{'port': 9200, 'protocol': 'TCP'}],
    }]:
        raise SiemStagingError('NetworkPolicy may admit only the collector on TCP 9200')
    if spec.get('egress') != []:
        raise SiemStagingError('NetworkPolicy must deny all egress')


def _walk_mappings(value: Any, label: str) -> Iterable[Mapping[str, Any]]:
    if isinstance(value, Mapping):
        yield value
        for child in value.values():
            yield from _walk_mappings(child, label)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_mappings(child, label)


def _validate_no_inline_secrets(obj: Mapping[str, Any], label: str) -> None:
    for mapping in _walk_mappings(obj, label):
        if 'secretKeyRef' in mapping:
            raise SiemStagingError(f'{label} must not contain an inline Secret key reference here')
        for env in (mapping.get('env', []) if isinstance(mapping.get('env'), list) else []):
            if not isinstance(env, Mapping):
                continue
            name = env.get('name')
            if (
                isinstance(name, str)
                and _SECRET_ENV_NAME_RE.search(name)
                and 'value' in env
            ):
                raise SiemStagingError(f'{label} contains a literal secret environment value')


OPENSEARCH_IMAGE = (
    'opensearchproject/opensearch:3.10.1@sha256:'
    'e4376b22e50c281676aba06a35eefcb28c6481d956ac751c71f2a4551eb4a108'
)
COLLECTOR_IMAGE = (
    'fluent/fluent-bit:4.2.2@sha256:'
    '7d727245767ae632eb296c2ff4d206bf2e205b5f244c1f37b8fdd61f9fb33985'
)
COLLECTOR_HOST_PATHS = {
    'containers': ('/var/log/containers', 'Directory', True),
    'pods': ('/var/log/pods', 'Directory', True),
    'journal-persistent': ('/var/log/journal', 'Directory', True),
    'journal-runtime': ('/run/log/journal', 'Directory', True),
    'offsets': ('/var/lib/vault-siem/offsets', 'DirectoryOrCreate', False),
}


def _validate_pod_boundary(pod_spec, *, collector, backup=False):
    """Enforce the explicitly reviewed image/privilege and host-volume scope."""
    expected = {'fluent-bit': COLLECTOR_IMAGE} if collector else {'opensearch': OPENSEARCH_IMAGE}
    init_expected = {} if collector else {'initialize-config': OPENSEARCH_IMAGE}
    all_containers = []
    for field, names in (('containers', expected), ('initContainers', init_expected)):
        containers = pod_spec.get(field, [])
        if not isinstance(containers, list) or len(containers) != len(names):
            raise SiemStagingError('unexpected workload container inventory')
        found = set()
        for item in containers:
            container = _require_mapping(item, 'workload container')
            name = container.get('name')
            if name not in names or name in found or container.get('image') != names[name]:
                raise SiemStagingError('unexpected workload container or unpinned image')
            found.add(name)
            sec = _require_mapping(container.get('securityContext'), 'container security context')
            if (sec.get('privileged', False) is not False
                    or sec.get('allowPrivilegeEscalation') is not False
                    or sec.get('readOnlyRootFilesystem') is not True
                    or sec.get('capabilities') != {'drop': ['ALL']}
                    or any(key in sec for key in ('runAsUser', 'runAsGroup', 'runAsNonRoot', 'seccompProfile'))):
                raise SiemStagingError('workload container security boundary changed')
            if container.get('envFrom') or container.get('volumeDevices'):
                raise SiemStagingError('unexpected workload envFrom or volumeDevices')
            if backup:
                if name == OPENSEARCH_NAME and (container.get('command') or container.get('args')):
                    raise SiemStagingError(
                        'backup OpenSearch must not override its launch command or args'
                    )
                env_entries = container.get('env')
                for entry in (env_entries if isinstance(env_entries, list) else []):
                    if not isinstance(entry, Mapping):
                        continue
                    env_name = entry.get('name')
                    env_value = entry.get('value')
                    if (
                        isinstance(env_name, str) and 'PATH_REPO' in env_name.upper()
                    ) or (
                        isinstance(env_value, str) and (
                            BACKUP_REPOSITORY_PATH in env_value
                            or 'path.repo' in env_value
                        )
                    ):
                        raise SiemStagingError(
                            'backup path.repo must come only from the reviewed ConfigMap'
                        )
            all_containers.append(container)
    if pod_spec.get('ephemeralContainers'):
        raise SiemStagingError('unexpected ephemeral container')
    security = _require_mapping(pod_spec.get('securityContext'), 'Pod security context')
    expected_user = 0 if collector else 1000
    if (security.get('runAsUser') != expected_user or security.get('runAsGroup') != expected_user
            or security.get('runAsNonRoot') is not (not collector)
            or security.get('seccompProfile') != {'type': 'RuntimeDefault'}):
        raise SiemStagingError('workload Pod security boundary changed')
    if backup and (collector or security.get('fsGroup') != 1000):
        raise SiemStagingError('backup profile requires the reviewed nonroot fsGroup')
    volumes = pod_spec.get('volumes')
    if not isinstance(volumes, list):
        raise SiemStagingError('workload volumes are malformed')
    seen = set()
    host_paths = {}
    backup_volumes = []
    for value in volumes:
        volume = _require_mapping(value, 'workload volume')
        name = volume.get('name')
        sources = set(volume) - {'name'}
        if not isinstance(name, str) or name in seen or len(sources) != 1:
            raise SiemStagingError('invalid workload volume identity')
        seen.add(name)
        source = next(iter(sources))
        if source == 'hostPath':
            if not collector or name not in COLLECTOR_HOST_PATHS:
                raise SiemStagingError('unexpected hostPath volume')
            path, kind, readonly = COLLECTOR_HOST_PATHS[name]
            if volume[source] != {'path': path, 'type': kind}:
                raise SiemStagingError('hostPath must match reviewed collector path')
            host_paths[name] = (path, readonly)
        elif source == 'persistentVolumeClaim':
            claim = _require_mapping(volume[source], 'backup PersistentVolumeClaim volume')
            if not (backup and not collector and name == BACKUP_VOLUME_NAME
                    and set(volume) == {'name', source}
                    and set(claim) == {'claimName'}
                    and claim.get('claimName') == BACKUP_PVC_NAME):
                raise SiemStagingError(
                    'unexpected persistentVolumeClaim volume outside the backup profile'
                )
            backup_volumes.append(name)
        elif source not in ('secret', 'configMap', 'emptyDir'):
            raise SiemStagingError('unexpected workload volume source')
    if collector and set(host_paths) != set(COLLECTOR_HOST_PATHS):
        raise SiemStagingError('collector hostPath inventory is incomplete')
    if backup and backup_volumes != [BACKUP_VOLUME_NAME]:
        raise SiemStagingError(
            'backup profile requires exactly one dedicated repository volume'
        )
    seen_mounts = set()
    backup_mounts = 0
    for container in all_containers:
        mounts = container.get('volumeMounts', [])
        if not isinstance(mounts, list):
            raise SiemStagingError('workload volumeMounts are malformed')
        for mount in mounts:
            mount = _require_mapping(mount, 'workload volumeMount')
            name = mount.get('name')
            if name in host_paths:
                path, readonly = host_paths[name]
                if (name in seen_mounts or mount.get('mountPath') != path
                        or mount.get('readOnly', False) is not readonly
                        or set(mount) - {'name', 'mountPath', 'readOnly'}):
                    raise SiemStagingError('collector hostPath mount boundary changed')
                seen_mounts.add(name)
            mount_path = mount.get('mountPath')
            backup_overlap = (
                isinstance(mount_path, str) and bool(mount_path) and (
                    mount_path.rstrip('/') == BACKUP_MOUNT_PATH
                    or mount_path.startswith(BACKUP_MOUNT_PATH + '/')
                    or BACKUP_MOUNT_PATH.startswith(mount_path.rstrip('/') + '/')
                )
            )
            if name == BACKUP_VOLUME_NAME or backup_overlap:
                if not (backup and not collector
                        and container.get('name') == OPENSEARCH_NAME):
                    raise SiemStagingError(
                        'backup repository mount is restricted to the OpenSearch container'
                    )
                if (set(mount) - {'name', 'mountPath', 'readOnly'}
                        or name != BACKUP_VOLUME_NAME
                        or mount.get('mountPath') != BACKUP_MOUNT_PATH
                        or mount.get('readOnly', False) is not False):
                    raise SiemStagingError(
                        'backup repository mount must match the reviewed writable path'
                    )
                backup_mounts += 1
    if seen_mounts != set(host_paths):
        raise SiemStagingError('collector hostPath mounts are incomplete')
    if backup and backup_mounts != 1:
        raise SiemStagingError(
            'backup profile requires exactly one repository mount'
        )


def _validate_statefulset(obj: Mapping[str, Any], config_name: str, *, backup: bool = False) -> None:
    metadata = _require_mapping(obj.get('metadata'), 'StatefulSet metadata')
    if metadata.get('name') != OPENSEARCH_NAME or metadata.get('namespace') != NAMESPACE:
        raise SiemStagingError('unexpected OpenSearch StatefulSet name or namespace')
    spec = _require_mapping(obj.get('spec'), 'StatefulSet spec')
    if spec.get('serviceName') != OPENSEARCH_NAME or spec.get('replicas') != 1:
        raise SiemStagingError('OpenSearch StatefulSet must be the single-node lab profile')
    selector = _require_mapping(spec.get('selector'), 'StatefulSet selector')
    if selector.get('matchLabels') != {'app': OPENSEARCH_NAME}:
        raise SiemStagingError('unexpected OpenSearch StatefulSet selector')
    template = _require_mapping(spec.get('template'), 'StatefulSet template')
    template_metadata = _require_mapping(template.get('metadata'), 'StatefulSet template metadata')
    labels = template_metadata.get('labels')
    if not isinstance(labels, Mapping) or labels.get('app') != OPENSEARCH_NAME:
        raise SiemStagingError('unexpected OpenSearch Pod labels')
    pod_spec = _require_mapping(template.get('spec'), 'StatefulSet pod spec')
    _validate_pod_boundary(pod_spec, collector=False, backup=backup)
    if pod_spec.get('automountServiceAccountToken') is not False:
        raise SiemStagingError('OpenSearch must not mount a ServiceAccount token')
    for forbidden in ('hostNetwork', 'hostPID', 'hostIPC'):
        if pod_spec.get(forbidden):
            raise SiemStagingError('OpenSearch must not share a host namespace')
    if any(mapping.get('secretKeyRef') for mapping in _walk_mappings(obj, 'StatefulSet')):
        raise SiemStagingError('OpenSearch must not reference collector credentials')
    for key in ('containers', 'initContainers'):
        containers = pod_spec.get(key, [])
        if not isinstance(containers, list):
            raise SiemStagingError('StatefulSet containers are malformed')
        for container in containers:
            container = _require_mapping(container, 'StatefulSet container')
            for port in (container.get('ports', []) if isinstance(container.get('ports'), list) else []):
                if isinstance(port, Mapping) and 'hostPort' in port:
                    raise SiemStagingError('OpenSearch must not bind a host port')
            security = container.get('securityContext')
            if isinstance(security, Mapping) and security.get('privileged'):
                raise SiemStagingError('OpenSearch must not be privileged')
    volumes = pod_spec.get('volumes')
    if not isinstance(volumes, list):
        raise SiemStagingError('StatefulSet volumes are malformed')
    tls_volumes = []
    config_volumes = []
    for volume in volumes:
        volume = _require_mapping(volume, 'StatefulSet volume')
        if 'secret' in volume:
            secret = _require_mapping(volume['secret'], 'StatefulSet secret volume')
            if volume.get('name') != 'tls' or secret.get('secretName') != NODE_TLS_SECRET_NAME:
                raise SiemStagingError('StatefulSet may mount only the reviewed node TLS Secret')
            if secret.get('optional') is True:
                raise SiemStagingError('node TLS Secret must not be optional')
            items = secret.get('items')
            if not isinstance(items, list) or len(items) != len(NODE_TLS_KEYS):
                raise SiemStagingError('node TLS Secret must expose exactly ca.crt, node.crt and node.key')
            expected = {(name, name) for name in NODE_TLS_KEYS}
            actual = set()
            for item in items:
                item = _require_mapping(item, 'StatefulSet secret item')
                actual.add((item.get('key'), item.get('path')))
            if actual != expected:
                raise SiemStagingError('node TLS Secret must expose exactly ca.crt, node.crt and node.key')
            tls_volumes.append(volume)
        elif 'configMap' in volume:
            config_map = _require_mapping(volume['configMap'], 'StatefulSet configMap volume')
            if config_map.get('name') != config_name:
                raise SiemStagingError('StatefulSet must mount the rendered OpenSearch ConfigMap')
            items = config_map.get('items')
            if not isinstance(items, list) or len(items) != 1:
                raise SiemStagingError('StatefulSet ConfigMap mount is malformed')
            item = _require_mapping(items[0], 'StatefulSet ConfigMap item')
            if item.get('key') != 'opensearch.yml' or item.get('path') != 'opensearch.yml':
                raise SiemStagingError('StatefulSet must mount only opensearch.yml')
            config_volumes.append(volume)
    if len(tls_volumes) != 1 or len(config_volumes) != 1:
        raise SiemStagingError('StatefulSet must mount exactly one TLS Secret and one ConfigMap')
    _validate_no_inline_secrets(obj, 'StatefulSet')


def _validate_daemonset(obj: Mapping[str, Any], config_name: str) -> None:
    metadata = _require_mapping(obj.get('metadata'), 'DaemonSet metadata')
    if metadata.get('name') != COLLECTOR_NAME or metadata.get('namespace') != NAMESPACE:
        raise SiemStagingError('unexpected collector DaemonSet name or namespace')
    spec = _require_mapping(obj.get('spec'), 'DaemonSet spec')
    template = _require_mapping(spec.get('template'), 'DaemonSet template')
    pod_spec = _require_mapping(template.get('spec'), 'DaemonSet pod spec')
    _validate_pod_boundary(pod_spec, collector=True)
    if pod_spec.get('serviceAccountName') != COLLECTOR_SERVICE_ACCOUNT:
        raise SiemStagingError('collector must use its dedicated ServiceAccount')
    if pod_spec.get('automountServiceAccountToken') is False:
        raise SiemStagingError('collector needs its ServiceAccount token for pod metadata RBAC')
    for forbidden in ('hostNetwork', 'hostPID', 'hostIPC'):
        if pod_spec.get(forbidden):
            raise SiemStagingError('collector must not share a host namespace')
    containers = pod_spec.get('containers')
    if not isinstance(containers, list) or not containers:
        raise SiemStagingError('collector containers are missing')
    expected_secret_env = {
        ('OPENSEARCH_USER', WRITER_SECRET_NAME, 'username'),
        ('OPENSEARCH_PASSWORD', WRITER_SECRET_NAME, 'password'),
    }
    actual_secret_env = set()
    for container in containers:
        container = _require_mapping(container, 'collector container')
        for port in (container.get('ports', []) if isinstance(container.get('ports'), list) else []):
            if isinstance(port, Mapping) and 'hostPort' in port:
                raise SiemStagingError('collector must not bind a host port')
        security = container.get('securityContext')
        if isinstance(security, Mapping) and security.get('privileged'):
            raise SiemStagingError('collector must not be privileged')
        env_from = container.get('envFrom')
        if env_from not in (None, []):
            raise SiemStagingError('collector must not use envFrom')
        env = container.get('env', [])
        if not isinstance(env, list):
            raise SiemStagingError('collector environment is malformed')
        for entry in env:
            entry = _require_mapping(entry, 'collector env')
            name = entry.get('name')
            if not isinstance(name, str) or not name:
                raise SiemStagingError('collector env entry is malformed')
            value_from = entry.get('valueFrom')
            if value_from is not None:
                value_from = _require_mapping(value_from, 'collector env valueFrom')
                if set(value_from) != {'secretKeyRef'}:
                    raise SiemStagingError('collector env may use only the reviewed writer Secret')
                reference = _require_mapping(value_from['secretKeyRef'], 'collector secretKeyRef')
                if set(reference) != {'name', 'key'}:
                    raise SiemStagingError('collector secretKeyRef has unexpected fields')
                actual_secret_env.add((name, reference.get('name'), reference.get('key')))
            elif name in ('OPENSEARCH_USER', 'OPENSEARCH_PASSWORD'):
                raise SiemStagingError('collector credentials must come from the writer Secret')
            elif _SECRET_ENV_NAME_RE.search(name) and 'value' in entry:
                raise SiemStagingError('collector must not contain literal secret environment values')
    if actual_secret_env != expected_secret_env:
        raise SiemStagingError('collector must reference exact writer username and password keys')
    volumes = pod_spec.get('volumes')
    if not isinstance(volumes, list):
        raise SiemStagingError('DaemonSet volumes are malformed')
    ca_volumes = []
    config_volumes = []
    for volume in volumes:
        volume = _require_mapping(volume, 'DaemonSet volume')
        if 'secret' in volume:
            secret = _require_mapping(volume['secret'], 'DaemonSet secret volume')
            if (
                volume.get('name') != 'opensearch-ca'
                or secret.get('secretName') != COLLECTOR_CA_SECRET_NAME
            ):
                raise SiemStagingError('collector may mount only the collector CA Secret')
            items = secret.get('items')
            if not isinstance(items, list) or len(items) != 1:
                raise SiemStagingError('collector CA Secret mount is malformed')
            item = _require_mapping(items[0], 'collector CA item')
            if item.get('key') != 'ca.crt' or item.get('path') != 'ca.crt':
                raise SiemStagingError('collector may mount only ca.crt')
            ca_volumes.append(volume)
        elif 'configMap' in volume:
            config_map = _require_mapping(volume['configMap'], 'DaemonSet configMap volume')
            if config_map.get('name') != config_name:
                raise SiemStagingError('collector must mount the rendered collector ConfigMap')
            items = config_map.get('items')
            if not isinstance(items, list) or len(items) != 2:
                raise SiemStagingError('collector ConfigMap mount is malformed')
            actual = set()
            for item in items:
                item = _require_mapping(item, 'collector ConfigMap item')
                actual.add((item.get('key'), item.get('path')))
            if actual != {('fluent-bit.conf', 'fluent-bit.conf'), ('normalize.lua', 'normalize.lua')}:
                raise SiemStagingError('collector ConfigMap must expose only fluent-bit.conf and normalize.lua')
            config_volumes.append(volume)
    if len(ca_volumes) != 1 or len(config_volumes) != 1:
        raise SiemStagingError('collector must mount exactly one CA Secret and one ConfigMap')


def _validate_collector_pipeline(
    config: str,
    *,
    path_namespaces: tuple[str, ...],
    filter_matches: dict[str, str],
    label: str,
) -> None:
    paths = [
        line.strip().split(None, 1)[1]
        for line in config.splitlines()
        if line.strip().startswith('Path ')
    ]
    expected_paths = {f'/var/log/containers/*_{ns}_*.log' for ns in path_namespaces}
    if len(paths) != len(expected_paths) or set(paths) != expected_paths:
        raise SiemStagingError(f'{label} tail paths do not match exact namespace allowlist')
    # Each per-namespace offset DB uses stat-based polling in this profile.
    # This prevents a one-node K3s collector restart loop when inotify
    # instances are scarce.
    tail_sections = [
        block for block in config.split('[INPUT]')[1:]
        if block.lstrip().startswith('Name tail')
    ]
    if len(tail_sections) != len(expected_paths) or any(
        len([
            line for line in block.splitlines()
            if line.strip() == 'Inotify_Watcher false'
        ]) != 1
        for block in tail_sections
    ):
        raise SiemStagingError(f'{label} tail inputs must use stat watcher')
    filters = [
        block for block in config.split('[FILTER]')[1:]
        if block.lstrip().startswith('Name kubernetes')
    ]
    matches = dict(filter_matches)
    if len(filters) != len(matches):
        raise SiemStagingError(f'{label} must isolate infrastructure label enrichment')
    for block in filters:
        lines = [line.strip() for line in block.splitlines()]
        regexes = [
            line.split(None, 1)[1]
            for line in lines
            if line.startswith('Match_Regex ')
        ]
        labels = [line for line in lines if line.startswith('Labels ')]
        if (
            len(regexes) != 1
            or regexes[0] not in matches
            or labels != [matches.pop(regexes[0])]
        ):
            raise SiemStagingError(
                f'{label} metadata scope or labels do not match review'
            )
    if matches:
        raise SiemStagingError(f'{label} metadata scope is incomplete')


def _validated_records(
    objects: Iterable[Mapping[str, Any]],
    preview: bool,
    integrated: bool = False,
    cnpg: bool = False,
    *,
    backup: bool = False,
    backup_pvc_size: str = BACKUP_PVC_DEFAULT_SIZE,
):
    if (
        not isinstance(preview, bool)
        or not isinstance(integrated, bool)
        or not isinstance(cnpg, bool)
        or not isinstance(backup, bool)
    ):
        raise SiemStagingError('preview, integrated, cnpg and backup must be explicit booleans')
    if integrated and cnpg:
        raise SiemStagingError('integrated Patroni and CNPG profiles are mutually exclusive')
    if backup and not cnpg:
        raise SiemStagingError('snapshot backup profile requires the explicit CNPG profile')
    if backup:
        pvc_size = _validate_backup_pvc_size(backup_pvc_size)
    else:
        if backup_pvc_size != BACKUP_PVC_DEFAULT_SIZE:
            raise SiemStagingError(
                'explicit backup PVC size requires the snapshot backup profile'
            )
        pvc_size = BACKUP_PVC_DEFAULT_SIZE
    if isinstance(objects, (str, bytes, Mapping)):
        raise SiemStagingError('rendered objects must be a sequence of mappings')
    try:
        items = list(objects)
    except TypeError:
        raise SiemStagingError('rendered objects must be a sequence of mappings') from None
    if not items:
        raise SiemStagingError('rendered objects are empty')

    records = []
    seen = set()
    for index, obj in enumerate(items):
        if not isinstance(obj, Mapping):
            raise SiemStagingError(f'object {index} must be a mapping')
        _reject_forbidden_material(obj, f'object {index}')
        kind = _require_nonempty_str(obj.get('kind'), f'object {index} kind')
        if kind not in ALLOWED_KINDS:
            raise SiemStagingError(f'unexpected Kubernetes kind: {kind}')
        api_version = _require_nonempty_str(obj.get('apiVersion'), f'object {index} apiVersion')
        if api_version != _API_VERSIONS[kind]:
            raise SiemStagingError(f'unexpected apiVersion for {kind}')
        name, namespace = _require_metadata(obj, kind)
        identity = (kind, namespace, name)
        if identity in seen:
            raise SiemStagingError(f'duplicate resource: {kind} {namespace or ""} {name}')
        seen.add(identity)
        records.append((kind, namespace, name, obj))

    fixed_namespaces = [CHAT_NAMESPACE, EDGE_NAMESPACE]
    if integrated:
        fixed_namespaces.extend(INTEGRATED_NAMESPACES)
    if cnpg:
        fixed_namespaces.extend(CNPG_SCOPED_NAMESPACES)
    if preview:
        fixed_namespaces.append(PREVIEW_NAMESPACE)
    expected = {
        ('Namespace', None, NAMESPACE),
        ('ServiceAccount', NAMESPACE, COLLECTOR_SERVICE_ACCOUNT),
        ('StatefulSet', NAMESPACE, OPENSEARCH_NAME),
        ('Service', NAMESPACE, OPENSEARCH_NAME),
        ('NetworkPolicy', NAMESPACE, OPENSEARCH_NAME),
        ('DaemonSet', NAMESPACE, COLLECTOR_NAME),
    }
    for namespace in fixed_namespaces:
        expected.add(('Role', namespace, COLLECTOR_RBAC_NAME))
        expected.add(('RoleBinding', namespace, COLLECTOR_RBAC_NAME))
    if backup:
        expected.add(('PersistentVolumeClaim', NAMESPACE, BACKUP_PVC_NAME))

    config_map_names: dict[str, str] = {}
    non_config_identities = set()
    for kind, namespace, name, obj in records:
        if kind == 'ConfigMap':
            if namespace != NAMESPACE:
                raise SiemStagingError('ConfigMap must be in vault-siem')
            role = _config_map_role(name)
            if role is None:
                raise SiemStagingError('unexpected ConfigMap name')
            if role in config_map_names:
                raise SiemStagingError('duplicate ConfigMap for a reviewed role')
            config_map_names[role] = name
            _validate_config_map(obj, role, backup=backup)
            if cnpg and role == 'collector':
                app_namespaces = (CHAT_NAMESPACE, EDGE_NAMESPACE, PREVIEW_NAMESPACE) if preview else (CHAT_NAMESPACE, EDGE_NAMESPACE)
                app_regex = '|'.join(app_namespaces)
                infra_regex = '|'.join(CNPG_SCOPED_NAMESPACES)
                _validate_collector_pipeline(
                    obj['data']['fluent-bit.conf'],
                    path_namespaces=(*app_namespaces, *CNPG_SCOPED_NAMESPACES),
                    filter_matches={
                        r'^kube\.var\.log\.containers\.[^_]+_(' + app_regex + r')_[^_]+\.log$': 'Labels Off',
                        r'^kube\.var\.log\.containers\.[^_]+_(' + infra_regex + r')_[^_]+\.log$': 'Labels On',
                    },
                    label='CNPG collector',
                )
            if integrated and role == 'collector':
                paths = [line.strip().split(None, 1)[1] for line in obj['data']['fluent-bit.conf'].splitlines() if line.strip().startswith('Path ')]
                expected_paths = {f'/var/log/containers/*_{ns}_*.log' for ns in (CHAT_NAMESPACE, EDGE_NAMESPACE, PREVIEW_NAMESPACE, *INTEGRATED_NAMESPACES)}
                if len(paths) != len(expected_paths) or set(paths) != expected_paths:
                    raise SiemStagingError('integrated collector tail paths do not match exact namespace allowlist')
                # Each unchanged per-namespace offset DB uses stat-based
                # polling in the integrated profile. This prevents a one-node
                # K3s collector restart loop when inotify instances are scarce.
                config = obj['data']['fluent-bit.conf']
                tail_sections = [block for block in config.split('[INPUT]')[1:]
                                 if block.lstrip().startswith('Name tail')]
                if len(tail_sections) != len(expected_paths) or any(
                    len([line for line in block.splitlines() if line.strip() == 'Inotify_Watcher false']) != 1
                    for block in tail_sections
                ):
                    raise SiemStagingError('integrated tail inputs must use stat watcher')
                filters = [block for block in config.split('[FILTER]')[1:]
                           if block.lstrip().startswith('Name kubernetes')]
                matches = {
                    r'^kube\.var\.log\.containers\.[^_]+_(vault-chat|vault-chat-edge|vault-chat-preview)_[^_]+\.log$': 'Labels Off',
                    r'^kube\.var\.log\.containers\.[^_]+_(vault-patroni-auth|vault-patroni-chat|vault-patroni-media|vault-patroni-calls|vault-chat-monitoring|kube-system)_[^_]+\.log$': 'Labels On',
                }
                if len(filters) != 2:
                    raise SiemStagingError('integrated collector must isolate infrastructure label enrichment')
                for block in filters:
                    lines = [line.strip() for line in block.splitlines()]
                    regexes = [line.split(None, 1)[1] for line in lines if line.startswith('Match_Regex ')]
                    labels = [line for line in lines if line.startswith('Labels ')]
                    if len(regexes) != 1 or regexes[0] not in matches or labels != [matches.pop(regexes[0])]:
                        raise SiemStagingError('integrated collector metadata scope or labels do not match review')
                if matches:
                    raise SiemStagingError('integrated collector metadata scope is incomplete')
        else:
            non_config_identities.add((kind, namespace, name))

    unexpected = non_config_identities - expected
    if unexpected:
        kind, namespace, name = sorted(unexpected, key=lambda item: (item[0], item[1] or '', item[2]))[0]
        raise SiemStagingError(f'unexpected or out-of-scope resource: {kind} {namespace or ""} {name}')
    missing = expected - non_config_identities
    if missing:
        kind, namespace, name = sorted(missing, key=lambda item: (item[0], item[1] or '', item[2]))[0]
        raise SiemStagingError(f'missing required resource: {kind} {namespace or ""} {name}')
    if set(config_map_names) != {'opensearch', 'collector'}:
        raise SiemStagingError('missing required ConfigMap')

    by_identity = {(kind, namespace, name): obj for kind, namespace, name, obj in records}
    _validate_namespace(by_identity[('Namespace', None, NAMESPACE)])
    _validate_service_account(by_identity[('ServiceAccount', NAMESPACE, COLLECTOR_SERVICE_ACCOUNT)])
    for namespace in fixed_namespaces:
        role = by_identity[('Role', namespace, COLLECTOR_RBAC_NAME)]
        binding = by_identity[('RoleBinding', namespace, COLLECTOR_RBAC_NAME)]
        metadata = _require_mapping(role.get('metadata'), 'Role metadata')
        if metadata.get('name') != COLLECTOR_RBAC_NAME or metadata.get('namespace') != namespace:
            raise SiemStagingError('Role name or namespace does not match the scoped grant')
        metadata = _require_mapping(binding.get('metadata'), 'RoleBinding metadata')
        if metadata.get('name') != COLLECTOR_RBAC_NAME or metadata.get('namespace') != namespace:
            raise SiemStagingError('RoleBinding name or namespace does not match the scoped grant')
        _validate_role(role)
        _validate_role_binding(binding)
    _validate_service(by_identity[('Service', NAMESPACE, OPENSEARCH_NAME)])
    _validate_network_policy(by_identity[('NetworkPolicy', NAMESPACE, OPENSEARCH_NAME)])
    if backup:
        _validate_persistent_volume_claim(
            by_identity[('PersistentVolumeClaim', NAMESPACE, BACKUP_PVC_NAME)],
            pvc_size,
        )
    _validate_statefulset(by_identity[('StatefulSet', NAMESPACE, OPENSEARCH_NAME)],
                          config_map_names['opensearch'], backup=backup)
    _validate_daemonset(by_identity[('DaemonSet', NAMESPACE, COLLECTOR_NAME)],
                        config_map_names['collector'])
    return records, config_map_names, pvc_size


def validate_rendered(objects: Iterable[Mapping[str, Any]], *, preview: bool = False, integrated: bool = False, cnpg: bool = False, backup: bool = False, backup_pvc_size: str = BACKUP_PVC_DEFAULT_SIZE) -> tuple[dict[str, Any], ...]:
    """Validate exact compact profile scope and return detached parsed objects."""
    records, _, _ = _validated_records(
        objects, preview, integrated, cnpg,
        backup=backup, backup_pvc_size=backup_pvc_size,
    )
    return tuple(_copy_object(obj) for _, _, _, obj in records)


def _copy_object(obj: Mapping[str, Any]) -> dict[str, Any]:
    # Objects are already validated to contain only plain mappings/lists/scalars.
    if isinstance(obj, Mapping):
        return {key: _copy_object(value) for key, value in obj.items()}
    if isinstance(obj, list):
        return [_copy_object(value) for value in obj]
    return obj


def build_plan(objects: Iterable[Mapping[str, Any]], *, preview: bool = False, integrated: bool = False, cnpg: bool = False, backup: bool = False, backup_pvc_size: str = BACKUP_PVC_DEFAULT_SIZE, dcs_observation: Any = None) -> InstallationPlan:
    """Validate rendered objects and split them into ordered staged apply lists."""
    records, config_map_names, pvc_size = _validated_records(
        objects, preview, integrated, cnpg,
        backup=backup, backup_pvc_size=backup_pvc_size,
    )
    if not (integrated or cnpg) and dcs_observation is not None:
        raise SiemStagingError('collector DCS observation is for integrated profile only')
    by_identity = {
        (kind, namespace, name): _copy_object(obj)
        for kind, namespace, name, obj in records
    }
    rbac_namespaces = [CHAT_NAMESPACE, EDGE_NAMESPACE]
    if integrated:
        rbac_namespaces.extend(INTEGRATED_NAMESPACES)
    if cnpg:
        rbac_namespaces.extend(CNPG_SCOPED_NAMESPACES)
    if preview:
        rbac_namespaces.append(PREVIEW_NAMESPACE)

    foundation = [
        by_identity[('Namespace', None, NAMESPACE)],
        by_identity[('ServiceAccount', NAMESPACE, COLLECTOR_SERVICE_ACCOUNT)],
        by_identity[('ConfigMap', NAMESPACE, config_map_names['opensearch'])],
        by_identity[('ConfigMap', NAMESPACE, config_map_names['collector'])],
    ]
    for namespace in sorted(rbac_namespaces):
        foundation.append(by_identity[('Role', namespace, COLLECTOR_RBAC_NAME)])
        foundation.append(by_identity[('RoleBinding', namespace, COLLECTOR_RBAC_NAME)])
    foundation.append(by_identity[('NetworkPolicy', NAMESPACE, OPENSEARCH_NAME)])
    if integrated or cnpg:
        foundation.append(build_collector_egress(dcs_observation))

    opensearch = []
    if backup:
        opensearch.append(by_identity[('PersistentVolumeClaim', NAMESPACE, BACKUP_PVC_NAME)])
    opensearch.extend([
        by_identity[('Service', NAMESPACE, OPENSEARCH_NAME)],
        by_identity[('StatefulSet', NAMESPACE, OPENSEARCH_NAME)],
    ])
    collector = [by_identity[('DaemonSet', NAMESPACE, COLLECTOR_NAME)]]

    return InstallationPlan(
        preview=preview, integrated=integrated, cnpg=cnpg,
        backup=backup,
        backup_pvc_size=pvc_size if backup else None,
        stages=(
            ApplyStage(FOUNDATION_STAGE, tuple(foundation)),
            ApplyStage(
                OPENSEARCH_STAGE,
                tuple(opensearch),
                required_secrets=(NODE_TLS_SECRET_NAME,),
            ),
            ApplyStage(
                COLLECTOR_STAGE,
                tuple(collector),
                required_secrets=(COLLECTOR_CA_SECRET_NAME, WRITER_SECRET_NAME),
                blocked_until=COLLECTOR_BLOCKED_UNTIL,
            ),
        ),
    )



def build_collector_egress(observation: Any) -> dict[str, Any]:
    """Strict collector traffic: OpenSearch TLS, DNS and verified single-node API.
    No internet, other application service, database or monitoring ports.
    Trusted local Kubernetes observations required; no API IO here.
    """
    import ipaddress
    from scripts.vps import patroni_four_profile as pg
    try:
        if not isinstance(observation, Mapping) or set(observation) != {'service','endpoints','nodes'}:
            raise ValueError
        svc, ep, nodes = (observation[k] for k in ('service','endpoints','nodes'))
        node, = nodes['items']
        subset, = ep['subsets']
        address, = subset['addresses']
        port, = subset['ports']
        service_port, = svc['spec']['ports']
        pod_cidr = pg._validated_pod_cidr(node['spec']['podCIDR'])
        service_cidr = pg._validated_dcs_cidr(svc['spec']['clusterIP']+'/32')
        sp = pg._validated_port(service_port['port'])
        bp = pg._validated_port(port['port'])
        backend = pg._verified_backend(address['ip']+'/32',bp,service_cidr,sp,observation)
        if backend == service_cidr or any(ipaddress.IPv4Network(x).overlaps(ipaddress.IPv4Network(pod_cidr)) for x in (service_cidr,backend)):
            raise ValueError
    except (ValueError,TypeError,KeyError,AttributeError) as exc:
        raise SiemStagingError('integrated collector requires exact verified API Service and node backend') from exc
    return {
        'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy',
        'metadata':{'name':'vault-siem-collector-egress','namespace':NAMESPACE},
        'spec':{'podSelector':{'matchLabels':{'app':COLLECTOR_NAME}},'policyTypes':['Ingress','Egress'],'ingress':[],
          'egress':[
            {'to':[{'podSelector':{'matchLabels':{'app':OPENSEARCH_NAME}}}],'ports':[{'port':9200,'protocol':'TCP'}]},
            {'to':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'kube-system'}},'podSelector':{'matchLabels':{'k8s-app':'kube-dns'}}}],'ports':[{'port':53,'protocol':'TCP'},{'port':53,'protocol':'UDP'}]},
            {'to':[{'ipBlock':{'cidr':service_cidr}}],'ports':[{'port':sp,'protocol':'TCP'}]},
            {'to':[{'ipBlock':{'cidr':backend}}],'ports':[{'port':bp,'protocol':'TCP'}]},
          ]},
    }


def _exact_byte_mapping(
    mapping: Mapping[str, bytes],
    expected_keys: tuple[str, ...],
    label: str,
) -> dict[str, bytes]:
    if not isinstance(mapping, Mapping):
        raise SiemStagingError(f'{label} material must be a mapping')
    keys = set(mapping)
    if keys != set(expected_keys):
        raise SiemStagingError(f'{label} material must contain exactly the reviewed keys')
    values = {}
    for key in expected_keys:
        value = mapping[key]
        if type(value) is not bytes:
            raise SiemStagingError(f'{label} material values must be explicit bytes')
        if not value:
            raise SiemStagingError(f'{label} material values must not be empty')
        values[key] = value
    return values


def _secret_object(name: str, values: Mapping[str, bytes]) -> dict[str, Any]:
    return {
        'apiVersion': 'v1',
        'kind': 'Secret',
        'metadata': {'name': name, 'namespace': NAMESPACE},
        'type': 'Opaque',
        'data': {
            key: base64.b64encode(value).decode('ascii')
            for key, value in values.items()
        },
    }


def node_tls_secret(mapping: Mapping[str, bytes]) -> dict[str, Any]:
    """Return the separate node TLS Secret with exact ca.crt, node.crt, node.key bytes."""
    values = _exact_byte_mapping(mapping, NODE_TLS_KEYS, 'node TLS')
    return _secret_object(NODE_TLS_SECRET_NAME, values)


def collector_ca_secret(mapping: Mapping[str, bytes]) -> dict[str, Any]:
    """Return the separate collector CA Secret with only ca.crt bytes."""
    values = _exact_byte_mapping(mapping, COLLECTOR_CA_KEYS, 'collector CA')
    return _secret_object(COLLECTOR_CA_SECRET_NAME, values)


def writer_secret(mapping: Mapping[str, bytes]) -> dict[str, Any]:
    """Return the separate writer credential Secret with only username and password bytes."""
    values = _exact_byte_mapping(mapping, WRITER_KEYS, 'writer credential')
    return _secret_object(WRITER_SECRET_NAME, values)
