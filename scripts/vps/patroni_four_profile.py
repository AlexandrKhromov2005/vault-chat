"""Pure source-only draft for four independent Patroni PostgreSQL clusters.

This module is deliberately unactivated: it reads no files, secrets or
environment variables, runs no subprocesses, uses no network, writes nothing,
and has no installer, marker or cutover code.  It returns a Kubernetes ``List``
of objects for Auth, Chat, Media and Calls only when the caller supplies an
explicitly digest-pinned Patroni image plus the verified pod CIDR and
Kubernetes DCS endpoint parameters.

The workload shape follows the reviewed canonical Patroni lab manifest in
``deployments/k8s/ha-lab/patroni-chat.yaml`` and the Patroni template in
``deployments/patroni/patroni.yaml``, while fixing its lab-only assumptions:
four separate namespaces and scopes, soft anti-affinity on one accepted host
failure domain, namespaced DCS RBAC, selectorless primary-only Services,
per-domain bounded pg_hba, and least-privilege ingress/egress policies.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import re
from types import MappingProxyType
from typing import Any, Mapping

APP_NAMESPACE = 'vault-chat'
STORAGE_CLASS = 'vault-retain'
IMAGE_PULL_POLICY = 'IfNotPresent'
REPLICAS = 3
SYNC_STANDBYS = 1
POD_SECURITY_PROFILE = 'restricted'
STANDBY_LABEL = 'application'
CLUSTER_LABEL = 'cluster-name'
PATRONI_APP_LABEL = 'patroni'

DOMAINS = ('auth', 'chat', 'media', 'calls')

_IMAGE_NAME_RE = re.compile(
    r'^(?:[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?/)?'
    r'[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*'
    r'(?:/[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*)*'
    r'(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?$'
)

_RESOURCES = {
    'requests': {'cpu': '30m', 'memory': '64Mi'},
    'limits': {'cpu': '200m', 'memory': '256Mi'},
}
_PVC_STORAGE = '1Gi'


class PatroniProfileError(ValueError):
    """Explicit input or fixed domain mapping is invalid; never echoes secrets."""


@dataclass(frozen=True)
class DomainProfile:
    domain: str
    namespace: str
    base: str
    rbac_name: str
    secret_name: str
    database: str
    owner: str
    runtime: str
    superuser: str
    replication: str
    rewind: str

    @property
    def service_account(self) -> str:
        return self.rbac_name

    @property
    def config_map(self) -> str:
        return f'patroni-{self.domain}-config'

    @property
    def peer_service(self) -> str:
        return f'{self.base}-peer'

    @property
    def pdb_name(self) -> str:
        return f'{self.base}-quorum'

    def labels(self) -> dict[str, str]:
        return {STANDBY_LABEL: PATRONI_APP_LABEL, CLUSTER_LABEL: self.base}

    @property
    def primary_fqdn(self) -> str:
        return f'{self.base}.{self.namespace}.svc.cluster.local'

    def app_selector(self) -> dict[str, Any]:
        return {'matchExpressions': [{
            'key': 'app', 'operator': 'In', 'values': [self.domain, f'{self.domain}-migrate'],
        }]}

    def primary_selector(self) -> dict[str, Any]:
        return {'matchLabels': {**self.labels(), 'spilo-role': 'primary'}}


_PROFILES = (
    DomainProfile(
        domain='auth',
        namespace='vault-patroni-auth',
        base='auth-postgres-ha',
        rbac_name='patroni-auth',
        secret_name='patroni-auth-credentials',
        database='auth_db',
        owner='auth',
        runtime='auth_app',
        superuser='patroni_auth_admin',
        replication='patroni_auth_replication',
        rewind='patroni_auth_rewind',
    ),
    DomainProfile(
        domain='chat',
        namespace='vault-patroni-chat',
        base='chat-postgres-ha',
        rbac_name='patroni-chat',
        secret_name='patroni-chat-credentials',
        database='chat_db',
        owner='chat',
        runtime='chat_app',
        superuser='patroni_chat_admin',
        replication='patroni_chat_replication',
        rewind='patroni_chat_rewind',
    ),
    DomainProfile(
        domain='media',
        namespace='vault-patroni-media',
        base='media-postgres-ha',
        rbac_name='patroni-media',
        secret_name='patroni-media-credentials',
        database='media_db',
        owner='media',
        runtime='media_app',
        superuser='patroni_media_admin',
        replication='patroni_media_replication',
        rewind='patroni_media_rewind',
    ),
    DomainProfile(
        domain='calls',
        namespace='vault-patroni-calls',
        base='calls-postgres-ha',
        rbac_name='patroni-calls',
        secret_name='patroni-calls-credentials',
        database='calls_db',
        owner='calls',
        runtime='calls_app',
        superuser='patroni_calls_admin',
        replication='patroni_calls_replication',
        rewind='patroni_calls_rewind',
    ),
)

DOMAIN_PROFILES: Mapping[str, DomainProfile] = MappingProxyType(
    {profile.domain: profile for profile in _PROFILES}
)


def domain_profiles() -> tuple[DomainProfile, ...]:
    """Return the fixed four-domain mapping in declaration order."""
    _validate_fixed_mapping()
    return _PROFILES


def _validate_fixed_mapping() -> None:
    if tuple(DOMAIN_PROFILES) != DOMAINS or len(_PROFILES) != 4:
        raise PatroniProfileError('fixed Patroni domain mapping must contain exactly four domains')
    for attribute in (
        'namespace', 'base', 'rbac_name', 'secret_name', 'database', 'owner',
        'runtime', 'superuser', 'replication', 'rewind',
    ):
        values = [getattr(profile, attribute) for profile in _PROFILES]
        if len(set(values)) != len(values):
            raise PatroniProfileError(f'fixed Patroni domain mapping has duplicate {attribute}')
    if APP_NAMESPACE in {profile.namespace for profile in _PROFILES}:
        raise PatroniProfileError('Patroni namespaces must be separate from the application namespace')


def _validated_image(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 512:
        raise PatroniProfileError('image must be an explicitly supplied digest-pinned reference')
    if any(ord(character) <= 32 or ord(character) == 127 for character in value):
        raise PatroniProfileError('image reference contains whitespace or control characters')
    name, separator, digest = value.rpartition('@sha256:')
    if not separator or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise PatroniProfileError('image must include a lowercase sha256 content digest')
    if not name or not _IMAGE_NAME_RE.fullmatch(name):
        raise PatroniProfileError('image repository or tag is invalid')
    return value


_RFC1918 = tuple(ipaddress.IPv4Network(cidr) for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))


def _private_network(value: Any, label: str) -> ipaddress.IPv4Network:
    # The current Patroni listen/connect config and K3s profile are IPv4.
    # ipaddress.is_private includes documentation/non-routable ranges; use
    # actual RFC1918 and reject unsupported IPv6 rather than silently misroute.
    if not isinstance(value, str) or not value or value != value.strip():
        raise PatroniProfileError(f'{label} must be an explicit RFC1918 IPv4 CIDR')
    try:
        network = ipaddress.IPv4Network(value, strict=True)
    except ValueError as exc:
        raise PatroniProfileError(f'{label} must be a canonical IPv4 CIDR') from exc
    if not any(network.subnet_of(private) for private in _RFC1918):
        raise PatroniProfileError(f'{label} must be an RFC1918 network')
    return network


def _validated_pod_cidr(value: Any) -> str:
    network = _private_network(value, 'pod_cidr')
    if not 16 <= network.prefixlen <= 24:
        raise PatroniProfileError('pod_cidr must be a bounded /16 to /24 cluster Pod network')
    return network.with_prefixlen


def _validated_dcs_cidr(value: Any) -> str:
    network = _private_network(value, 'dcs_cidr')
    if network.prefixlen != 32:
        raise PatroniProfileError('dcs_cidr must name one verified Kubernetes service or endpoint address')
    return network.with_prefixlen


def _validated_port(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise PatroniProfileError('dcs_port must be an explicit TCP port')
    return value



def _verified_backend(
    cidr: Any, port: int, service_cidr: str, service_port: int,
    observation: Any,
) -> str:
    """A public-addressed single node is allowed only with matching API evidence.

    The caller must obtain these three observations read-only from the exact
    trusted Kubernetes cluster; this pure check cannot authenticate them.
    No public IP can be admitted solely by a string argument.
    """
    try:
        private = _validated_dcs_cidr(cidr)
    except PatroniProfileError:
        private = None
    if private is not None and observation is None:
        return private
    try:
        if not isinstance(cidr, str) or cidr != cidr.strip():
            raise ValueError
        network = ipaddress.IPv4Network(cidr, strict=True)
        if network.prefixlen != 32 or not (private or network.network_address.is_global):
            raise ValueError
        if not isinstance(observation, Mapping) or set(observation) != {'service', 'endpoints', 'nodes'}:
            raise ValueError
        svc, ep, nodes = (observation[x] for x in ('service', 'endpoints', 'nodes'))
        for obj, kind in ((svc, 'Service'), (ep, 'Endpoints')):
            if obj['apiVersion'] != 'v1' or obj['kind'] != kind:
                raise ValueError
            meta = obj['metadata']
            if meta['namespace'] != 'default' or meta['name'] != 'kubernetes' or meta.get('deletionTimestamp'):
                raise ValueError
        spec = svc['spec']
        svc_ip = str(ipaddress.IPv4Network(service_cidr).network_address)
        if (spec.get('type') != 'ClusterIP' or spec['clusterIP'] != svc_ip
                or spec.get('selector') or spec.get('externalIPs')
                or len(spec['ports']) != 1 or spec['ports'][0]['port'] != service_port
                or spec['ports'][0]['protocol'] != 'TCP'):
            raise ValueError
        subset, = ep['subsets']
        address, = subset['addresses']
        target_port, = subset['ports']
        node_ip = str(network.network_address)
        if (subset.get('notReadyAddresses') or address['ip'] != node_ip
                or target_port['port'] != port or target_port['protocol'] != 'TCP'
                or target_port.get('name') != 'https'):
            raise ValueError
        if nodes['apiVersion'] != 'v1' or nodes['kind'] not in ('List', 'NodeList'):
            raise ValueError
        node, = nodes['items']
        if node['kind'] != 'Node' or node['apiVersion'] != 'v1' or node['metadata'].get('deletionTimestamp'):
            raise ValueError
        internal = [a['address'] for a in node['status']['addresses'] if a['type']=='InternalIP']
        ready = [c['status'] for c in node['status']['conditions'] if c['type']=='Ready']
        if internal != [node_ip] or ready != ['True']:
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise PatroniProfileError('DCS backend must be a verified single-node API InternalIP /32') from exc
    return network.with_prefixlen


def _pg_hba(profile: DomainProfile, pod_cidr: str) -> list[str]:
    admin_roles = f'{profile.superuser},{profile.rewind}'
    app_roles = f'{profile.owner},{profile.runtime}'
    return [
        'local all all peer',
        f'host postgres {admin_roles} 127.0.0.1/32 scram-sha-256',
        f'host replication {profile.replication} 127.0.0.1/32 scram-sha-256',
        f'host postgres {admin_roles} ::1/128 scram-sha-256',
        f'host replication {profile.replication} ::1/128 scram-sha-256',
        f'host postgres {admin_roles} {pod_cidr} scram-sha-256',
        f'host replication {profile.replication} {pod_cidr} scram-sha-256',
        f'host {profile.database} {app_roles} {pod_cidr} scram-sha-256',
    ]


def _patroni_config(profile: DomainProfile, pod_cidr: str) -> dict[str, Any]:
    return {
        'name': '__REQUIRED_PATRONI_NAME__',
        'scope': profile.base,
        'namespace': f'/{profile.namespace}/',
        'restapi': {
            'listen': '0.0.0.0:8008',
            'connect_address': '__REQUIRED_POD_IP__:8008',
        },
        'kubernetes': {
            'namespace': profile.namespace,
            'pod_ip': '__REQUIRED_POD_IP__',
            'use_endpoints': True,
            'labels': {STANDBY_LABEL: PATRONI_APP_LABEL},
            'scope_label': CLUSTER_LABEL,
            'role_label': 'spilo-role',
            'leader_label_value': 'primary',
            'follower_label_value': 'replica',
        },
        'postgresql': {
            'listen': '0.0.0.0:5432',
            'connect_address': '__REQUIRED_POD_IP__:5432',
            'data_dir': '/var/lib/postgresql/data/pgdata',
            'bin_dir': '/usr/local/bin',
            'pg_hba': _pg_hba(profile, pod_cidr),
        },
        'bootstrap': {
            'dcs': {
                'ttl': 30,
                'loop_wait': 10,
                'retry_timeout': 10,
                'synchronous_mode': True,
                'synchronous_mode_strict': True,
                'synchronous_node_count': SYNC_STANDBYS,
                'check_timeline': True,
                'postgresql': {
                    'use_pg_rewind': True,
                    'use_slots': True,
                    'parameters': {
                        'wal_level': 'replica',
                        'max_connections': 20,
                        'shared_buffers': '16MB',
                        'work_mem': '2MB',
                        'maintenance_work_mem': '32MB',
                        'wal_buffers': '1MB',
                    },
                },
            },
            'initdb': [
                {'encoding': 'UTF8'},
                'data-checksums',
            ],
        },
    }


def _secret_env(name: str, profile: DomainProfile, key: str) -> dict[str, Any]:
    return {
        'name': name,
        'valueFrom': {
            'secretKeyRef': {
                'name': profile.secret_name,
                'key': key,
            },
        },
    }


def _field_env(name: str, field_path: str) -> dict[str, Any]:
    return {
        'name': name,
        'valueFrom': {
            'fieldRef': {'fieldPath': field_path},
        },
    }


def _patroni_container(profile: DomainProfile, image: str) -> dict[str, Any]:
    return {
        'name': 'patroni',
        'image': image,
        'imagePullPolicy': IMAGE_PULL_POLICY,
        'ports': [
            {'name': 'postgresql', 'containerPort': 5432, 'protocol': 'TCP'},
        ],
        'env': [
            _field_env('POD_IP', 'status.podIP'),
            _field_env('PATRONI_NAME', 'metadata.name'),
            {'name': 'PATRONI_SCOPE', 'value': profile.base},
            _field_env('PATRONI_NAMESPACE', 'metadata.namespace'),
            _field_env('PATRONI_KUBERNETES_NAMESPACE', 'metadata.namespace'),
            _field_env('PATRONI_KUBERNETES_POD_IP', 'status.podIP'),
            {'name': 'PATRONI_RESTAPI_CONNECT_ADDRESS', 'value': '$(POD_IP):8008'},
            {'name': 'PATRONI_POSTGRESQL_CONNECT_ADDRESS', 'value': '$(POD_IP):5432'},
            {'name': 'PATRONI_KUBERNETES_PORTS', 'value': '[{"name":"postgresql","port":5432}]'},
            {'name': 'PATRONI_POSTGRESQL_PGPASS', 'value': '/var/run/postgresql/.pgpass'},
            {'name': 'PATRONI_SUPERUSER_USERNAME', 'value': profile.superuser},
            _secret_env('PATRONI_SUPERUSER_PASSWORD', profile, 'superuser-password'),
            {'name': 'PATRONI_REPLICATION_USERNAME', 'value': profile.replication},
            _secret_env('PATRONI_REPLICATION_PASSWORD', profile, 'replication-password'),
            {'name': 'PATRONI_REWIND_USERNAME', 'value': profile.rewind},
            _secret_env('PATRONI_REWIND_PASSWORD', profile, 'rewind-password'),
        ],
        'readinessProbe': {
            'httpGet': {'path': '/readiness', 'port': 8008},
            'initialDelaySeconds': 10,
            'periodSeconds': 10,
            'timeoutSeconds': 5,
            'failureThreshold': 6,
        },
        'startupProbe': {
            'httpGet': {'path': '/liveness', 'port': 8008},
            'periodSeconds': 10,
            'timeoutSeconds': 5,
            'failureThreshold': 60,
        },
        'livenessProbe': {
            'httpGet': {'path': '/liveness', 'port': 8008},
            'initialDelaySeconds': 30,
            'periodSeconds': 10,
            'timeoutSeconds': 5,
            'failureThreshold': 6,
        },
        'resources': {
            'requests': dict(_RESOURCES['requests']),
            'limits': dict(_RESOURCES['limits']),
        },
        'securityContext': {
            'allowPrivilegeEscalation': False,
            'readOnlyRootFilesystem': True,
            'capabilities': {'drop': ['ALL']},
        },
        'volumeMounts': [
            {'name': 'config', 'mountPath': '/etc/patroni/patroni.yml', 'subPath': 'patroni.yml', 'readOnly': True},
            {'name': 'data', 'mountPath': '/var/lib/postgresql/data'},
            {'name': 'run', 'mountPath': '/var/run/postgresql'},
            {'name': 'tmp', 'mountPath': '/tmp'},
            {'name': 'dshm', 'mountPath': '/dev/shm'},
        ],
    }


def _statefulset(profile: DomainProfile, image: str) -> dict[str, Any]:
    labels = profile.labels()
    return {
        'apiVersion': 'apps/v1',
        'kind': 'StatefulSet',
        'metadata': {'name': profile.base, 'namespace': profile.namespace},
        'spec': {
            'serviceName': profile.peer_service,
            'podManagementPolicy': 'Parallel',
            'replicas': REPLICAS,
            'persistentVolumeClaimRetentionPolicy': {
                'whenDeleted': 'Retain',
                'whenScaled': 'Retain',
            },
            'selector': {'matchLabels': profile.labels()},
            'template': {
                'metadata': {'labels': dict(labels)},
                'spec': {
                    'serviceAccountName': profile.service_account,
                    'automountServiceAccountToken': True,
                    'enableServiceLinks': False,
                    'terminationGracePeriodSeconds': 30,
                    'securityContext': {
                        'runAsNonRoot': True,
                        'runAsUser': 70,
                        'runAsGroup': 70,
                        'fsGroup': 70,
                        'seccompProfile': {'type': 'RuntimeDefault'},
                    },
                    'affinity': {
                        'podAntiAffinity': {
                            'preferredDuringSchedulingIgnoredDuringExecution': [
                                {
                                    'weight': 100,
                                    'podAffinityTerm': {
                                        'labelSelector': {'matchLabels': profile.labels()},
                                        'topologyKey': 'kubernetes.io/hostname',
                                    },
                                },
                            ],
                        },
                    },
                    'containers': [_patroni_container(profile, image)],
                    'volumes': [
                        {
                            'name': 'config',
                            'configMap': {'name': profile.config_map, 'defaultMode': 0o444},
                        },
                        {'name': 'run', 'emptyDir': {'sizeLimit': '16Mi'}},
                        {'name': 'tmp', 'emptyDir': {'sizeLimit': '64Mi'}},
                        {
                            'name': 'dshm',
                            'emptyDir': {'medium': 'Memory', 'sizeLimit': '64Mi'},
                        },
                    ],
                },
            },
            'volumeClaimTemplates': [
                {
                    'metadata': {'name': 'data'},
                    'spec': {
                        'accessModes': ['ReadWriteOnce'],
                        'storageClassName': STORAGE_CLASS,
                        'resources': {'requests': {'storage': _PVC_STORAGE}},
                    },
                },
            ],
        },
    }


def _domain_objects(
    profile: DomainProfile,
    image: str,
    pod_cidr: str,
    dcs_cidr: str,
    dcs_port: int,
    dcs_backend_cidr: str,
    dcs_backend_port: int,
) -> list[dict[str, Any]]:
    namespace = profile.namespace
    labels = profile.labels()
    patroni_selector = {'matchLabels': profile.labels()}
    app_namespace_selector = {
        'matchLabels': {'kubernetes.io/metadata.name': APP_NAMESPACE},
    }
    objects: list[dict[str, Any]] = [
        {
            'apiVersion': 'v1',
            'kind': 'Namespace',
            'metadata': {
                'name': namespace,
                'labels': {
                    'pod-security.kubernetes.io/enforce': POD_SECURITY_PROFILE,
                },
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'ServiceAccount',
            'metadata': {'name': profile.service_account, 'namespace': namespace},
        },
        {
            'apiVersion': 'rbac.authorization.k8s.io/v1',
            'kind': 'Role',
            'metadata': {'name': profile.rbac_name, 'namespace': namespace},
            'rules': [
                {
                    'apiGroups': [''],
                    'resources': ['endpoints'],
                    'verbs': ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete'],
                },
                {
                    'apiGroups': [''],
                    'resources': ['pods'],
                    'verbs': ['get', 'list', 'watch', 'patch', 'update'],
                },
                {
                    'apiGroups': [''],
                    'resources': ['configmaps'],
                    'verbs': ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete'],
                },
            ],
        },
        {
            'apiVersion': 'rbac.authorization.k8s.io/v1',
            'kind': 'RoleBinding',
            'metadata': {'name': profile.rbac_name, 'namespace': namespace},
            'subjects': [
                {
                    'kind': 'ServiceAccount',
                    'name': profile.service_account,
                    'namespace': namespace,
                },
            ],
            'roleRef': {
                'apiGroup': 'rbac.authorization.k8s.io',
                'kind': 'Role',
                'name': profile.rbac_name,
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'ConfigMap',
            'metadata': {'name': profile.config_map, 'namespace': namespace},
            'data': {
                'patroni.yml': json.dumps(
                    _patroni_config(profile, pod_cidr),
                    indent=2,
                    sort_keys=True,
                ) + '\n',
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': profile.peer_service, 'namespace': namespace},
            'spec': {
                'clusterIP': 'None',
                'publishNotReadyAddresses': True,
                'selector': dict(labels),
                'ports': [
                    {'name': 'postgresql', 'port': 5432, 'targetPort': 5432, 'protocol': 'TCP'},
                ],
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': profile.base, 'namespace': namespace},
            'spec': {
                'type': 'ClusterIP',
                'ports': [
                    {'name': 'postgresql', 'port': 5432, 'targetPort': 5432, 'protocol': 'TCP'},
                ],
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'{profile.domain}-default-deny-ingress', 'namespace': namespace},
            'spec': {
                'podSelector': {},
                'policyTypes': ['Ingress'],
                'ingress': [],
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'{profile.domain}-default-deny-egress', 'namespace': namespace},
            'spec': {
                'podSelector': {},
                'policyTypes': ['Egress'],
                'egress': [],
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'{profile.domain}-peer-ingress', 'namespace': namespace},
            'spec': {
                'podSelector': patroni_selector,
                'policyTypes': ['Ingress'],
                'ingress': [
                    {
                        'from': [{'podSelector': patroni_selector}],
                        'ports': [
                            {'port': 5432, 'protocol': 'TCP'},
                            {'port': 8008, 'protocol': 'TCP'},
                        ],
                    },
                ],
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'{profile.domain}-app-ingress', 'namespace': namespace},
            'spec': {
                'podSelector': profile.primary_selector(),
                'policyTypes': ['Ingress'],
                'ingress': [
                    {
                        'from': [
                            {
                                'namespaceSelector': app_namespace_selector,
                                'podSelector': profile.app_selector(),
                            },
                        ],
                        'ports': [{'port': 5432, 'protocol': 'TCP'}],
                    },
                ],
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'{profile.domain}-peer-egress', 'namespace': namespace},
            'spec': {
                'podSelector': patroni_selector,
                'policyTypes': ['Egress'],
                'egress': [
                    {
                        'to': [{'podSelector': patroni_selector}],
                        'ports': [
                            {'port': 5432, 'protocol': 'TCP'},
                            {'port': 8008, 'protocol': 'TCP'},
                        ],
                    },
                ],
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'{profile.domain}-dns-egress', 'namespace': namespace},
            'spec': {
                'podSelector': patroni_selector,
                'policyTypes': ['Egress'],
                'egress': [
                    {
                        'to': [
                            {
                                'namespaceSelector': {
                                    'matchLabels': {'kubernetes.io/metadata.name': 'kube-system'},
                                },
                                'podSelector': {'matchLabels': {'k8s-app': 'kube-dns'}},
                            },
                        ],
                        'ports': [
                            {'port': 53, 'protocol': 'UDP'},
                            {'port': 53, 'protocol': 'TCP'},
                        ],
                    },
                ],
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'{profile.domain}-dcs-egress', 'namespace': namespace},
            'spec': {
                'podSelector': patroni_selector,
                'policyTypes': ['Egress'],
                'egress': [
                    {
                        'to': [{'ipBlock': {'cidr': dcs_cidr}}],
                        'ports': [{'port': dcs_port, 'protocol': 'TCP'}],
                    },
                    {
                        'to': [{'ipBlock': {'cidr': dcs_backend_cidr}}],
                        'ports': [{'port': dcs_backend_port, 'protocol': 'TCP'}],
                    },
                ],
            },
        },
        _statefulset(profile, image),
        {
            'apiVersion': 'policy/v1',
            'kind': 'PodDisruptionBudget',
            'metadata': {'name': profile.pdb_name, 'namespace': namespace},
            'spec': {
                'maxUnavailable': 1,
                'selector': {'matchLabels': profile.labels()},
            },
        },
    ]
    return objects


def build_manifests(
    image: str,
    *,
    pod_cidr: str,
    dcs_cidr: str,
    dcs_port: int,
    dcs_backend_cidr: str,
    dcs_backend_port: int,
    dcs_backend_observation: Any = None,
) -> dict[str, Any]:
    """Build the four independent clusters as a Kubernetes ``List`` object.

    ``image`` must be an explicit digest-pinned reference verified by the
    operator before applying.  ``pod_cidr`` must be the verified private Pod
    network; ``dcs_cidr`` and ``dcs_port`` must be the verified private
    Kubernetes API Service address and TCP port; the separate verified
    backend /32 and port cover the post-DNAT endpoint seen by K3s CNI.
    A globally routed backend requires exact trusted Service, Endpoints and
    single Ready Node InternalIP observations; never a general Internet allow.
    The returned objects reference pre-created Secrets by name/key only and
    never contain credential values.
    """
    validated_image = _validated_image(image)
    validated_pod_cidr = _validated_pod_cidr(pod_cidr)
    validated_dcs_cidr = _validated_dcs_cidr(dcs_cidr)
    validated_dcs_port = _validated_port(dcs_port)
    backend_port = _validated_port(dcs_backend_port)
    backend = _verified_backend(dcs_backend_cidr, backend_port, validated_dcs_cidr, validated_dcs_port, dcs_backend_observation)
    if backend == validated_dcs_cidr or ipaddress.IPv4Network(backend).overlaps(ipaddress.IPv4Network(validated_pod_cidr)):
        raise PatroniProfileError('DCS backend must be distinct and outside workload Pod CIDR')
    if ipaddress.IPv4Network(validated_dcs_cidr).overlaps(ipaddress.IPv4Network(validated_pod_cidr)):
        raise PatroniProfileError('DCS API endpoint must be outside workload Pod CIDR')
    _validate_fixed_mapping()
    items: list[dict[str, Any]] = []
    for profile in _PROFILES:
        items.extend(
            _domain_objects(
                profile,
                validated_image,
                validated_pod_cidr,
                validated_dcs_cidr,
                validated_dcs_port,
                backend,
                backend_port,
            )
        )
    return {'apiVersion': 'v1', 'kind': 'List', 'items': items}


def build_app_egress() -> dict[str, Any]:
    """Return separate opt-in application-side policies, not the staging List.

    Apply only as part of the future explicitly reviewed application cutover.
    Does not remove the old policy or change any Database URL. Each rule is
    additive, scoped to the matching runtime/migration Pod and current primary.
    """
    _validate_fixed_mapping()
    return {'apiVersion': 'v1', 'kind': 'List', 'items': [
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'{profile.domain}-patroni-egress', 'namespace': APP_NAMESPACE},
            'spec': {
                'podSelector': profile.app_selector(),
                'policyTypes': ['Egress'],
                'egress': [{
                    'to': [{
                        'namespaceSelector': {
                            'matchLabels': {'kubernetes.io/metadata.name': profile.namespace},
                        },
                        'podSelector': profile.primary_selector(),
                    }],
                    'ports': [{'port': 5432, 'protocol': 'TCP'}],
                }],
            },
        }
        for profile in _PROFILES
    ]}


__all__ = [
    'APP_NAMESPACE',
    'DOMAINS',
    'DOMAIN_PROFILES',
    'DomainProfile',
    'PatroniProfileError',
    'STORAGE_CLASS',
    'build_app_egress',
    'build_manifests',
    'domain_profiles',
]
