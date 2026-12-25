"""Pure source-only draft for four independent CloudNativePG 1.31 clusters.

This module is deliberately unactivated and is an isolated draft that is not
safe to deploy standalone. It performs no I/O, reads no files, environment
variables or credentials, starts no subprocesses, uses no network, and renders
no Secrets. It only returns a Kubernetes ``List`` of four Namespaces and four
CloudNativePG ``Cluster`` custom resources when the caller supplies an
explicitly pinned official PostgreSQL 16 image.

The fixed per-domain database, owner and runtime role identities match the
existing mapping in ``scripts/vps/patroni_four_profile.py``. Each cluster must
reference separately pre-provisioned owner and runtime Secrets by name only.
The HBA requires TLS for the two domain-specific SQL identities and denies
all other network authentication after CNPG fixed replication rules.
No operator installation, NetworkPolicy activation, client TLS wiring, SQL grants, role or
migration provisioning, native metrics, SIEM forwarding, backup/restore or
cutover is rendered or claimed here. Grants, restore, monitoring and network
invariants remain pending acceptance. Production use requires a verified
CloudNativePG operator, NetworkPolicy, TLS, roles/migrations, native metrics,
SIEM forwarding, backups and rollback with separate acceptance evidence.

References (documentation only; not fetched):
- https://cloudnative-pg.io/documentation/1.31/cloudnative-pg.v1/
- https://cloudnative-pg.io/documentation/1.31/replication/
- https://cloudnative-pg.io/documentation/1.31/networking/
- https://cloudnative-pg.io/documentation/1.31/declarative_role_management/
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from types import MappingProxyType
from typing import Any, Mapping

APP_NAMESPACE = 'vault-chat'
DOMAINS = ('auth', 'chat', 'media', 'calls')
NAMESPACE_PREFIX = 'vault-cnpg-'
CLUSTER_SUFFIX = 'postgres-ha'
STORAGE_CLASS = 'vault-retain'
STORAGE_SIZE = '1Gi'
INSTANCES = 3
POSTGRES_IMAGE_REPOSITORY = 'ghcr.io/cloudnative-pg/postgresql'
CANDIDATE_POSTGRES_TAG = '16.16-system-trixie'
ALLOWED_MAX_CONNECTIONS = (20, 100)
CPU_MILLICORES_BOUNDS = (10, 2000)
MEMORY_MIB_BOUNDS = (32, 4096)
DEFAULT_CPU_REQUEST = '40m'
DEFAULT_MEMORY_REQUEST = '80Mi'
DEFAULT_CPU_LIMIT = '300m'
DEFAULT_MEMORY_LIMIT = '320Mi'
DRAFT_STATUS = 'isolated draft; not safe to deploy standalone'
PENDING_ACCEPTANCE = ('grants', 'restore', 'monitoring', 'network')
DOCS_URLS = (
    'https://cloudnative-pg.io/documentation/1.31/cloudnative-pg.v1/',
    'https://cloudnative-pg.io/documentation/1.31/replication/',
    'https://cloudnative-pg.io/documentation/1.31/networking/',
    'https://cloudnative-pg.io/documentation/1.31/declarative_role_management/',
)


class CnpgProfileError(ValueError):
    """Explicit input or fixed domain mapping is invalid; never echoes secrets."""


# Keep both conventional spellings available to callers of this draft.
CNPGProfileError = CnpgProfileError


@dataclass(frozen=True)
class DomainProfile:
    domain: str
    namespace: str
    base: str
    database: str
    owner: str
    runtime: str
    owner_secret_name: str
    runtime_secret_name: str

    @property
    def cluster_name(self) -> str:
        return self.base

    @property
    def primary_fqdn(self) -> str:
        """Primary RW service endpoint created by the CNPG operator."""
        return f'{self.base}-rw.{self.namespace}.svc.cluster.local'

    @property
    def primary_endpoint(self) -> str:
        return self.primary_fqdn

    @property
    def owner_secret(self) -> str:
        return self.owner_secret_name

    @property
    def runtime_secret(self) -> str:
        return self.runtime_secret_name


_PROFILES = (
    DomainProfile(
        domain='auth',
        namespace='vault-cnpg-auth',
        base='auth-postgres-ha',
        database='auth_db',
        owner='auth',
        runtime='auth_app',
        owner_secret_name='auth-postgres-ha-owner',
        runtime_secret_name='auth-postgres-ha-runtime',
    ),
    DomainProfile(
        domain='chat',
        namespace='vault-cnpg-chat',
        base='chat-postgres-ha',
        database='chat_db',
        owner='chat',
        runtime='chat_app',
        owner_secret_name='chat-postgres-ha-owner',
        runtime_secret_name='chat-postgres-ha-runtime',
    ),
    DomainProfile(
        domain='media',
        namespace='vault-cnpg-media',
        base='media-postgres-ha',
        database='media_db',
        owner='media',
        runtime='media_app',
        owner_secret_name='media-postgres-ha-owner',
        runtime_secret_name='media-postgres-ha-runtime',
    ),
    DomainProfile(
        domain='calls',
        namespace='vault-cnpg-calls',
        base='calls-postgres-ha',
        database='calls_db',
        owner='calls',
        runtime='calls_app',
        owner_secret_name='calls-postgres-ha-owner',
        runtime_secret_name='calls-postgres-ha-runtime',
    ),
)

DOMAIN_PROFILES: Mapping[str, DomainProfile] = MappingProxyType(
    {profile.domain: profile for profile in _PROFILES}
)

_IMAGE_RE = re.compile(
    r'ghcr\.io/cloudnative-pg/postgresql:16\.(?:0|[1-9][0-9]*)-system-trixie'
    r'@sha256:[0-9a-f]{64}'
)
_CPU_RE = re.compile(r'([1-9][0-9]*)m')
_MEMORY_RE = re.compile(r'([1-9][0-9]*)(Mi|Gi)')


def domain_profiles() -> tuple[DomainProfile, ...]:
    """Return the fixed four-domain mapping in declaration order."""
    _validate_fixed_mapping()
    return _PROFILES


def _validate_fixed_mapping() -> None:
    if tuple(DOMAIN_PROFILES) != DOMAINS or len(_PROFILES) != 4:
        raise CnpgProfileError('fixed CNPG domain mapping must contain exactly four domains')
    for attribute in (
        'namespace', 'base', 'database', 'owner', 'runtime',
        'owner_secret_name', 'runtime_secret_name',
    ):
        values = [getattr(profile, attribute) for profile in _PROFILES]
        if len(set(values)) != len(values):
            raise CnpgProfileError(f'fixed CNPG domain mapping has duplicate {attribute}')
    for profile in _PROFILES:
        if profile.namespace != f'{NAMESPACE_PREFIX}{profile.domain}':
            raise CnpgProfileError('fixed CNPG namespace does not match its domain')
        if profile.base != f'{profile.domain}-{CLUSTER_SUFFIX}':
            raise CnpgProfileError('fixed CNPG cluster name does not match its domain')
        if profile.owner == profile.runtime:
            raise CnpgProfileError('CNPG runtime role must differ from the database owner')
        if 'postgres' in (profile.owner, profile.runtime):
            raise CnpgProfileError('CNPG owner/runtime roles must not be the postgres superuser')
        if profile.owner_secret_name == profile.runtime_secret_name:
            raise CnpgProfileError('CNPG owner and runtime Secrets must be separate')
    if APP_NAMESPACE in {profile.namespace for profile in _PROFILES}:
        raise CnpgProfileError('CNPG namespaces must be separate from the application namespace')


def _validated_image(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise CnpgProfileError('image must be an explicitly supplied digest-pinned reference')
    if not _IMAGE_RE.fullmatch(value):
        raise CnpgProfileError(
            'image must be ghcr.io/cloudnative-pg/postgresql:16.<x>-system-trixie'
            '@sha256:<64 lowercase hex>'
        )
    return value


def _validated_max_connections(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or value not in ALLOWED_MAX_CONNECTIONS:
        raise CnpgProfileError('max_connections must be explicitly 20 or 100')
    return str(value)


def _validated_cpu(value: Any, label: str) -> tuple[str, int]:
    if not isinstance(value, str) or len(value) > 16:
        raise CnpgProfileError(f'{label} must be an explicit millicore CPU quantity')
    match = _CPU_RE.fullmatch(value)
    if not match:
        raise CnpgProfileError(f'{label} must be an explicit millicore CPU quantity')
    millicores = int(match.group(1))
    minimum, maximum = CPU_MILLICORES_BOUNDS
    if not minimum <= millicores <= maximum:
        raise CnpgProfileError(
            f'{label} must stay within {minimum}m to {maximum}m for this draft'
        )
    return value, millicores


def _validated_memory(value: Any, label: str) -> tuple[str, int]:
    if not isinstance(value, str) or len(value) > 16:
        raise CnpgProfileError(f'{label} must be an explicit Mi or Gi memory quantity')
    match = _MEMORY_RE.fullmatch(value)
    if not match:
        raise CnpgProfileError(f'{label} must be an explicit Mi or Gi memory quantity')
    amount = int(match.group(1))
    mebibytes = amount * (1024 if match.group(2) == 'Gi' else 1)
    minimum, maximum = MEMORY_MIB_BOUNDS
    if not minimum <= mebibytes <= maximum:
        raise CnpgProfileError(
            f'{label} must stay within {minimum}Mi to {maximum}Mi for this draft'
        )
    return value, mebibytes


def _validated_resources(
    cpu_request: Any,
    memory_request: Any,
    cpu_limit: Any,
    memory_limit: Any,
) -> dict[str, dict[str, str]]:
    validated_cpu_request, cpu_request_m = _validated_cpu(cpu_request, 'cpu_request')
    validated_memory_request, memory_request_mib = _validated_memory(
        memory_request, 'memory_request',
    )
    validated_cpu_limit, cpu_limit_m = _validated_cpu(cpu_limit, 'cpu_limit')
    validated_memory_limit, memory_limit_mib = _validated_memory(
        memory_limit, 'memory_limit',
    )
    if cpu_request_m > cpu_limit_m:
        raise CnpgProfileError('cpu_request must not exceed cpu_limit')
    if memory_request_mib > memory_limit_mib:
        raise CnpgProfileError('memory_request must not exceed memory_limit')
    return {
        'requests': {'cpu': validated_cpu_request, 'memory': validated_memory_request},
        'limits': {'cpu': validated_cpu_limit, 'memory': validated_memory_limit},
    }


def _cluster(
    profile: DomainProfile,
    image: str,
    max_connections: str,
    resources: dict[str, dict[str, str]],
) -> dict[str, Any]:
    return {
        'apiVersion': 'postgresql.cnpg.io/v1',
        'kind': 'Cluster',
        'metadata': {'name': profile.base, 'namespace': profile.namespace},
        'spec': {
            'instances': INSTANCES,
            'imageName': image,
            'enableSuperuserAccess': False,
            'certificates': {'serverAltDNSNames': [profile.primary_fqdn]},
            'storage': {
                'size': STORAGE_SIZE,
                'storageClass': STORAGE_CLASS,
            },
            'resources': {
                'requests': dict(resources['requests']),
                'limits': dict(resources['limits']),
            },
            'affinity': {
                'enablePodAntiAffinity': True,
                'podAntiAffinityType': 'preferred',
                'topologyKey': 'kubernetes.io/hostname',
            },
            'postgresql': {
                # CNPG fixed local and TLS replication authentication precedes
                # these custom rules; its permissive fallback comes after them.
                'pg_hba': [
                    f'hostssl {profile.database} {profile.owner},{profile.runtime} all scram-sha-256',
                    'host all all all reject',
                ],
                'synchronous': {
                    'method': 'any',
                    'number': 1,
                    'dataDurability': 'required',
                    'failoverQuorum': True,
                },
                'parameters': {
                    'max_connections': max_connections,
                    'shared_buffers': '16MB',
                    'work_mem': '2MB',
                    'maintenance_work_mem': '32MB',
                    'wal_buffers': '1MB',
                },
            },
            'bootstrap': {
                'initdb': {
                    'database': profile.database,
                    'owner': profile.owner,
                    'dataChecksums': True,
                    'secret': {'name': profile.owner_secret_name},
                },
            },
            'managed': {
                'roles': [
                    {
                        'name': profile.runtime,
                        'ensure': 'present',
                        'login': True,
                        'superuser': False,
                        'createdb': False,
                        'createrole': False,
                        'passwordSecret': {'name': profile.runtime_secret_name},
                    },
                ],
            },
        },
    }


def build_manifests(
    image: str,
    *,
    max_connections: int = 20,
    cpu_request: str = DEFAULT_CPU_REQUEST,
    memory_request: str = DEFAULT_MEMORY_REQUEST,
    cpu_limit: str = DEFAULT_CPU_LIMIT,
    memory_limit: str = DEFAULT_MEMORY_LIMIT,
) -> dict[str, Any]:
    """Build an isolated draft Kubernetes ``List``; not safe to deploy standalone.

    ``image`` must be explicitly supplied and pinned as
    ``ghcr.io/cloudnative-pg/postgresql:16.<x>-system-trixie@sha256:<64 hex>``;
    there is no default image. The resource values are a benchmark-only starting
    point and can vary only inside the validated bounds. Replica count, sync
    durability, owner/runtime identity, storage class and storage size are fixed.

    The output references pre-provisioned owner and runtime Secrets by name only
    and contains no credential values, Secrets, operator installation,
    NetworkPolicy activation, client certificate distribution, backups/restore, monitoring or cutover. Grants,
    restore, monitoring and network invariants remain pending acceptance.
    Production use requires a verified operator, NetworkPolicy, TLS,
    roles/migrations, native metrics, SIEM forwarding, backups and rollback.
    """
    validated_image = _validated_image(image)
    validated_max_connections = _validated_max_connections(max_connections)
    resources = _validated_resources(
        cpu_request, memory_request, cpu_limit, memory_limit,
    )
    _validate_fixed_mapping()
    items: list[dict[str, Any]] = []
    for profile in _PROFILES:
        items.append({
            'apiVersion': 'v1',
            'kind': 'Namespace',
            'metadata': {'name': profile.namespace},
        })
        items.append(
            _cluster(profile, validated_image, validated_max_connections, resources)
        )
    return {'apiVersion': 'v1', 'kind': 'List', 'items': items}


__all__ = [
    'ALLOWED_MAX_CONNECTIONS',
    'APP_NAMESPACE',
    'CANDIDATE_POSTGRES_TAG',
    'CNPGProfileError',
    'CPU_MILLICORES_BOUNDS',
    'DEFAULT_CPU_LIMIT',
    'DEFAULT_CPU_REQUEST',
    'DEFAULT_MEMORY_LIMIT',
    'DEFAULT_MEMORY_REQUEST',
    'DOCS_URLS',
    'DOMAIN_PROFILES',
    'DOMAINS',
    'DomainProfile',
    'DRAFT_STATUS',
    'INSTANCES',
    'MEMORY_MIB_BOUNDS',
    'NAMESPACE_PREFIX',
    'PENDING_ACCEPTANCE',
    'POSTGRES_IMAGE_REPOSITORY',
    'STORAGE_CLASS',
    'STORAGE_SIZE',
    'build_manifests',
    'domain_profiles',
]
