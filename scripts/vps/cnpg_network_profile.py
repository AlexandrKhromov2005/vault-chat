"""Pure source-only CNPG NetworkPolicy draft for four independent clusters.

This module is deliberately unactivated and is an isolated draft that is not
safe to deploy standalone. It performs no I/O, reads no files, environment
variables or credentials, starts no subprocesses, uses no network, and renders
no Secrets, workload changes, application URL/TLS changes or role grants. It
returns a Kubernetes ``List`` of NetworkPolicies for the four distinct
``vault-cnpg-{auth,chat,media,calls}`` namespaces defined by the accepted
``scripts/vps/cnpg_four_profile.py`` draft.

The fixed cluster names, namespaces and domain identities come from that
accepted draft. Every CNPG pod selector matches the exact ``cnpg.io/cluster``
name, and primary-only application access additionally requires
``cnpg.io/instanceRole=primary``. The official CloudNativePG 1.31 networking
and security guidance expects the operator to reach each instance on TCP 8000
and TCP 5432, and instance Pod metrics on TCP 9187. No backup/superuser,
operator-wide, webhook or shared-database policy is guessed here.

The CNPG operator ingress uses the reviewed official namespace ``cnpg-system``
and pod label ``app.kubernetes.io/name=cloudnative-pg``; that live label must
still be verified before any activation. The monitoring label is the existing
source-verified ``vault-chat-monitoring`` namespace with pod label
``app=monitoring`` from ``scripts/monitoring/k3s_workloads.py`` (not a wider or
non-existent selector).

Kubernetes NetworkPolicy is additive. These default-deny and allow objects do
not remove or override unrelated pre-existing allows, and isolation is not
claimed until real CNI enforcement is verified. Future separately scoped
backup client policies, operator namespace egress and webhook API server access
remain explicitly pending acceptance; no such policy is rendered here.

References (documentation only; not fetched):
- https://cloudnative-pg.io/documentation/1.31/networking/
- https://cloudnative-pg.io/documentation/1.31/security/
- https://cloudnative-pg.io/documentation/1.31/monitoring/
"""
from __future__ import annotations

import ipaddress
from typing import Any

from scripts.vps import cnpg_four_profile as profiles

APP_NAMESPACE = profiles.APP_NAMESPACE
DOMAINS = profiles.DOMAINS
DOMAIN_PROFILES = profiles.DOMAIN_PROFILES
MONITOR_NAMESPACE = 'vault-chat-monitoring'
MONITOR_APP_LABEL = 'monitoring'
OPERATOR_NAMESPACE = 'cnpg-system'
OPERATOR_POD_LABEL_KEY = 'app.kubernetes.io/name'
OPERATOR_POD_LABEL_VALUE = 'cloudnative-pg'
CLUSTER_LABEL = 'cnpg.io/cluster'
INSTANCE_ROLE_LABEL = 'cnpg.io/instanceRole'
PRIMARY_INSTANCE_ROLE = 'primary'
DNS_NAMESPACE = 'kube-system'
DNS_POD_LABEL_KEY = 'k8s-app'
DNS_POD_LABEL_VALUE = 'kube-dns'
POSTGRES_PORT = 5432
INSTANCE_MANAGER_PORT = 8000
METRICS_PORT = 9187
DNS_PORT = 53
DRAFT_STATUS = 'isolated draft; not safe to deploy standalone'
PENDING_ACCEPTANCE = (
    'real CNI enforcement',
    'operator live label verification',
    'roles/migrations',
    'TLS',
    'failover',
    'SIEM',
    'backup/restore',
    'future separately scoped backup client and operator namespace egress',
    'future webhook API server access',
)
DOCS_URLS = (
    'https://cloudnative-pg.io/documentation/1.31/networking/',
    'https://cloudnative-pg.io/documentation/1.31/security/',
    'https://cloudnative-pg.io/documentation/1.31/monitoring/',
)

_RFC1918 = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
)


class CnpgNetworkProfileError(ValueError):
    """Explicit input or fixed domain mapping is invalid; never echoes secrets."""


CNPGNetworkProfileError = CnpgNetworkProfileError


def domain_profiles():
    """Return the fixed four-domain mapping from the accepted CNPG draft."""
    _validate_fixed_mapping()
    return profiles.domain_profiles()


def _validate_fixed_mapping() -> None:
    try:
        mapping = profiles.domain_profiles()
    except profiles.CnpgProfileError as exc:
        raise CnpgNetworkProfileError('fixed CNPG domain mapping is invalid') from exc
    if len(mapping) != 4 or tuple(profile.domain for profile in mapping) != DOMAINS:
        raise CnpgNetworkProfileError(
            'fixed CNPG domain mapping must contain exactly four domains'
        )
    for profile in mapping:
        if profile.namespace != f'vault-cnpg-{profile.domain}':
            raise CnpgNetworkProfileError('fixed CNPG namespace does not match its domain')
        if profile.base != f'{profile.domain}-postgres-ha':
            raise CnpgNetworkProfileError('fixed CNPG cluster name does not match its domain')
    if APP_NAMESPACE in {profile.namespace for profile in mapping}:
        raise CnpgNetworkProfileError(
            'CNPG namespaces must be separate from the application namespace'
        )


def _private_network(value: Any, label: str) -> ipaddress.IPv4Network:
    # The reviewed K3s profile is IPv4 and its API Service/backend addresses
    # are actual RFC1918 addresses. ipaddress.is_private also accepts
    # documentation and other non-routable ranges, so require exact RFC1918.
    if not isinstance(value, str) or not value or value != value.strip():
        raise CnpgNetworkProfileError(f'{label} must be an explicit RFC1918 IPv4 CIDR')
    try:
        network = ipaddress.IPv4Network(value, strict=True)
    except (ValueError, TypeError) as exc:
        raise CnpgNetworkProfileError(f'{label} must be a canonical IPv4 CIDR') from exc
    if not any(network.subnet_of(private) for private in _RFC1918):
        raise CnpgNetworkProfileError(f'{label} must be an RFC1918 network')
    return network


def _validated_pod_cidr(value: Any) -> str:
    network = _private_network(value, 'pod_cidr')
    if not 16 <= network.prefixlen <= 24:
        raise CnpgNetworkProfileError(
            'pod_cidr must be a bounded /16 to /24 cluster Pod network'
        )
    return network.with_prefixlen


def _validated_api_cidr(value: Any, label: str) -> str:
    network = _private_network(value, label)
    if network.prefixlen != 32:
        raise CnpgNetworkProfileError(
            f'{label} must name one verified private Kubernetes API service or backend address'
        )
    return network.with_prefixlen


def _validated_port(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise CnpgNetworkProfileError(f'{label} must be an explicit TCP port')
    return value


def _namespace_selector(namespace: str) -> dict[str, Any]:
    return {'matchLabels': {'kubernetes.io/metadata.name': namespace}}


def _cluster_selector(profile: profiles.DomainProfile) -> dict[str, Any]:
    return {'matchLabels': {CLUSTER_LABEL: profile.base}}


def _primary_selector(profile: profiles.DomainProfile) -> dict[str, Any]:
    return {
        'matchLabels': {
            CLUSTER_LABEL: profile.base,
            INSTANCE_ROLE_LABEL: PRIMARY_INSTANCE_ROLE,
        },
    }


def _app_selector(domain: str) -> dict[str, Any]:
    return {
        'matchExpressions': [{
            'key': 'app',
            'operator': 'In',
            'values': [domain, f'{domain}-migrate'],
        }],
    }


def _tcp(port: int) -> dict[str, Any]:
    return {'port': port, 'protocol': 'TCP'}


def _dns_ports() -> list[dict[str, Any]]:
    return [
        {'port': DNS_PORT, 'protocol': 'UDP'},
        {'port': DNS_PORT, 'protocol': 'TCP'},
    ]


def _policy(
    name: str,
    namespace: str,
    pod_selector: dict[str, Any],
    policy_types: list[str],
    rules_key: str,
    rules: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        'apiVersion': 'networking.k8s.io/v1',
        'kind': 'NetworkPolicy',
        'metadata': {'name': name, 'namespace': namespace},
        'spec': {
            'podSelector': pod_selector,
            'policyTypes': policy_types,
            rules_key: rules,
        },
    }


def _domain_policies(
    profile: profiles.DomainProfile,
    api_cidr: str,
    api_port: int,
    api_backend_cidr: str,
    api_backend_port: int,
) -> list[dict[str, Any]]:
    namespace = profile.namespace
    domain = profile.domain
    peer_source = {'podSelector': _cluster_selector(profile)}
    app_peer = {
        'namespaceSelector': _namespace_selector(APP_NAMESPACE),
        'podSelector': _app_selector(domain),
    }
    operator_peer = {
        'namespaceSelector': _namespace_selector(OPERATOR_NAMESPACE),
        'podSelector': {'matchLabels': {
            OPERATOR_POD_LABEL_KEY: OPERATOR_POD_LABEL_VALUE,
        }},
    }
    metrics_peer = {
        'namespaceSelector': _namespace_selector(MONITOR_NAMESPACE),
        'podSelector': {'matchLabels': {'app': MONITOR_APP_LABEL}},
    }
    dns_peer = {
        'namespaceSelector': _namespace_selector(DNS_NAMESPACE),
        'podSelector': {'matchLabels': {
            DNS_POD_LABEL_KEY: DNS_POD_LABEL_VALUE,
        }},
    }

    return [
        _policy(
            f'{domain}-default-deny-ingress',
            namespace,
            {},
            ['Ingress'],
            'ingress',
            [],
        ),
        _policy(
            f'{domain}-default-deny-egress',
            namespace,
            {},
            ['Egress'],
            'egress',
            [],
        ),
        _policy(
            f'{domain}-peer-ingress',
            namespace,
            _cluster_selector(profile),
            ['Ingress'],
            'ingress',
            [{
                'from': [peer_source],
                'ports': [_tcp(POSTGRES_PORT), _tcp(INSTANCE_MANAGER_PORT)],
            }],
        ),
        _policy(
            f'{domain}-peer-egress',
            namespace,
            _cluster_selector(profile),
            ['Egress'],
            'egress',
            [{
                'to': [{'podSelector': _cluster_selector(profile)}],
                'ports': [_tcp(POSTGRES_PORT), _tcp(INSTANCE_MANAGER_PORT)],
            }],
        ),
        _policy(
            f'{domain}-operator-ingress',
            namespace,
            _cluster_selector(profile),
            ['Ingress'],
            'ingress',
            [{
                'from': [operator_peer],
                'ports': [_tcp(POSTGRES_PORT), _tcp(INSTANCE_MANAGER_PORT)],
            }],
        ),
        _policy(
            f'{domain}-app-ingress',
            namespace,
            _primary_selector(profile),
            ['Ingress'],
            'ingress',
            [{
                'from': [app_peer],
                'ports': [_tcp(POSTGRES_PORT)],
            }],
        ),
        _policy(
            f'{domain}-metrics-ingress',
            namespace,
            _cluster_selector(profile),
            ['Ingress'],
            'ingress',
            [{
                'from': [metrics_peer],
                'ports': [_tcp(METRICS_PORT)],
            }],
        ),
        _policy(
            f'{domain}-dns-egress',
            namespace,
            _cluster_selector(profile),
            ['Egress'],
            'egress',
            [{
                'to': [dns_peer],
                'ports': _dns_ports(),
            }],
        ),
        _policy(
            f'{domain}-api-egress',
            namespace,
            _cluster_selector(profile),
            ['Egress'],
            'egress',
            [
                {
                    'to': [{'ipBlock': {'cidr': api_cidr}}],
                    'ports': [_tcp(api_port)],
                },
                {
                    'to': [{'ipBlock': {'cidr': api_backend_cidr}}],
                    'ports': [_tcp(api_backend_port)],
                },
            ],
        ),
    ]


def _build_manifests(
    *,
    pod_cidr: str,
    api_cidr: str,
    api_port: int,
    api_backend_cidr: str,
    api_backend_port: int,
    verified_global_backend: bool = False,
) -> dict[str, Any]:
    """Build source-only per-domain CNPG NetworkPolicies as a Kubernetes List.

    ``pod_cidr`` must be the verified RFC1918 cluster Pod network (bounded
    /16 to /24). ``api_cidr``/``api_port`` and
    ``api_backend_cidr``/``api_backend_port`` must be the verified private
    /32 Kubernetes (K3s) API Service address and the post-DNAT backend node
    /32 with explicit TCP ports. Public, documentation, wide, overlapping or
    equal API addresses are rejected; no public IP is admitted. The caller
    must verify these values against the trusted cluster, and this pure module
    cannot authenticate them.

    The result contains only NetworkPolicies in the four distinct
    ``vault-cnpg-*`` namespaces. It contains no Namespace, Cluster, Secret,
    workload, role/grant, TLS, application URL or backup/operator policy. The
    application and monitoring opt-in policies are returned separately by
    ``build_app_egress`` and ``build_monitor_egress``. This is an isolated draft;
    not safe to deploy standalone. NetworkPolicy is additive and real CNI
    enforcement plus role, TLS, failover, SIEM and backup acceptance remain
    pending.
    """
    validated_pod_cidr = _validated_pod_cidr(pod_cidr)
    validated_api_cidr = _validated_api_cidr(api_cidr, 'api_cidr')
    validated_api_port = _validated_port(api_port, 'api_port')
    if verified_global_backend:
        try:
            backend = ipaddress.IPv4Network(api_backend_cidr, strict=True)
        except (ValueError, TypeError):
            raise CnpgNetworkProfileError('verified API backend is not canonical IPv4') from None
        if backend.prefixlen != 32 or not backend.network_address.is_global:
            raise CnpgNetworkProfileError('verified global API backend must be one routable /32')
        validated_api_backend_cidr = backend.with_prefixlen
    else:
        validated_api_backend_cidr = _validated_api_cidr(api_backend_cidr, 'api_backend_cidr')
    validated_api_backend_port = _validated_port(
        api_backend_port, 'api_backend_port',
    )
    pod_network = ipaddress.IPv4Network(validated_pod_cidr)
    api_network = ipaddress.IPv4Network(validated_api_cidr)
    backend_network = ipaddress.IPv4Network(validated_api_backend_cidr)
    if api_network == backend_network:
        raise CnpgNetworkProfileError(
            'Kubernetes API service and backend must be distinct /32 addresses'
        )
    if api_network.overlaps(pod_network):
        raise CnpgNetworkProfileError(
            'Kubernetes API service address must be outside workload Pod CIDR'
        )
    if backend_network.overlaps(pod_network):
        raise CnpgNetworkProfileError(
            'Kubernetes API backend address must be outside workload Pod CIDR'
        )
    _validate_fixed_mapping()
    items: list[dict[str, Any]] = []
    for profile in profiles.domain_profiles():
        items.extend(_domain_policies(
            profile,
            validated_api_cidr,
            validated_api_port,
            validated_api_backend_cidr,
            validated_api_backend_port,
        ))
    return {'apiVersion': 'v1', 'kind': 'List', 'items': items}


def build_manifests(
    *, pod_cidr: str, api_cidr: str, api_port: int,
    api_backend_cidr: str, api_backend_port: int,
) -> dict[str, Any]:
    """Original RFC1918-only interface, isolated draft; not safe to deploy standalone."""
    return _build_manifests(
        pod_cidr=pod_cidr, api_cidr=api_cidr, api_port=api_port,
        api_backend_cidr=api_backend_cidr, api_backend_port=api_backend_port,
    )


def build_manifests_from_cluster_observations(
    *, nodes: Any, service: Any, endpoints: Any, endpoint_slices: Any,
) -> dict[str, Any]:
    """Render from exact read-only K3s API observations, including a public InternalIP.

    On a single-host public VPS K3s may advertise the node's routable InternalIP
    as the API backend. Permit only that one confirmed /32 at TCP 6443, never an
    arbitrary public destination or CIDR. Require matching live Service,
    Endpoints, EndpointSlice and Ready Node observations; the caller must read
    these via the existing authenticated Kubernetes API immediately before apply.
    """
    def require(condition: bool) -> None:
        if not condition:
            raise CnpgNetworkProfileError('Kubernetes API backend observations do not agree')
    def singleton(items: Any) -> Any:
        require(isinstance(items, list) and len(items) == 1)
        return items[0]
    def metadata(obj: Any, kind: str, namespace: str | None = None) -> Any:
        require(isinstance(obj, dict) and obj.get('kind') == kind)
        m = obj['metadata']
        require(isinstance(m, dict) and isinstance(m.get('uid'), str) and bool(m['uid']))
        if namespace is not None:
            require(m.get('namespace') == namespace)
        return m
    try:
        require(nodes.get('kind') in ('List', 'NodeList'))
        node = singleton(nodes['items'])
        nm = metadata(node, 'Node')
        require(isinstance(nm.get('name'), str) and bool(nm['name']))
        require([c.get('status') for c in node['status']['conditions'] if c.get('type') == 'Ready'] == ['True'])
        pod_cidr = _validated_pod_cidr(node['spec']['podCIDR'])
        sm = metadata(service, 'Service', 'default')
        require(sm.get('name') == 'kubernetes')
        spec = service['spec']
        require(spec.get('type') == 'ClusterIP')
        service_address = ipaddress.IPv4Address(spec['clusterIP'])
        _validated_api_cidr(str(service_address) + '/32', 'api_cidr')
        port = singleton(spec['ports'])
        require(port.get('name') == 'https' and port.get('protocol') == 'TCP'
                and type(port.get('port')) is int and port['port'] == 443
                and type(port.get('targetPort')) is int and port['targetPort'] == 6443)
        em = metadata(endpoints, 'Endpoints', 'default')
        require(em.get('name') == 'kubernetes')
        subset = singleton(endpoints['subsets'])
        require(not subset.get('notReadyAddresses'))
        address = singleton(subset['addresses'])
        backend = ipaddress.IPv4Address(address['ip'])
        require([item.get('address') for item in node['status']['addresses']
                 if item.get('type') == 'InternalIP'] == [str(backend)])
        if address.get('nodeName') is not None:
            require(address['nodeName'] == nm['name'])
        backend_port = singleton(subset['ports'])
        require(backend_port.get('name') == 'https' and backend_port.get('protocol') == 'TCP'
                and type(backend_port.get('port')) is int and backend_port['port'] == 6443)
        require(endpoint_slices.get('kind') in ('List', 'EndpointSliceList'))
        es = singleton(endpoint_slices['items'])
        esm = metadata(es, 'EndpointSlice', 'default')
        require(esm['labels'].get('kubernetes.io/service-name') == 'kubernetes')
        require(es.get('addressType') == 'IPv4')
        for owner in esm.get('ownerReferences', []):
            require(owner.get('kind') != 'Service' or owner.get('uid') == sm['uid'])
        slice_port = singleton(es['ports'])
        require(slice_port.get('name') == 'https' and slice_port.get('protocol') == 'TCP'
                and type(slice_port.get('port')) is int and slice_port['port'] == 6443)
        ep = singleton(es['endpoints'])
        require(ep.get('addresses') == [str(backend)])
        conditions = ep['conditions']
        require(conditions.get('ready') is True and conditions.get('terminating') is not True
                and conditions.get('serving') is not False)
        if ep.get('nodeName') is not None:
            require(ep['nodeName'] == nm['name'])
        is_private = any(backend in network for network in _RFC1918)
        require(is_private or backend.is_global)
    except (AttributeError, KeyError, TypeError, ValueError, IndexError):
        raise CnpgNetworkProfileError('Kubernetes API backend observations are invalid or disagree') from None
    return _build_manifests(
        pod_cidr=pod_cidr, api_cidr=str(service_address) + '/32', api_port=443,
        api_backend_cidr=str(backend) + '/32', api_backend_port=6443,
        verified_global_backend=not is_private,
    )


def build_app_egress() -> dict[str, Any]:
    """Return separate opt-in application-side policies, not the main List.

    Apply only as part of a future reviewed application cutover. Each policy
    selects only the matching runtime/migration workload in ``vault-chat`` and
    allows only TCP 5432 to the matching cluster's actual primary.
    """
    _validate_fixed_mapping()
    items: list[dict[str, Any]] = []
    for profile in profiles.domain_profiles():
        items.append({
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {
                'name': f'{profile.domain}-cnpg-egress',
                'namespace': APP_NAMESPACE,
            },
            'spec': {
                'podSelector': _app_selector(profile.domain),
                'policyTypes': ['Egress'],
                'egress': [{
                    'to': [{
                        'namespaceSelector': _namespace_selector(profile.namespace),
                        'podSelector': _primary_selector(profile),
                    }],
                    'ports': [_tcp(POSTGRES_PORT)],
                }],
            },
        })
    return {'apiVersion': 'v1', 'kind': 'List', 'items': items}


def build_monitor_egress() -> dict[str, Any]:
    """Return separate opt-in monitor egress to exact CNPG clusters' port 9187.

    Kubernetes NetworkPolicy is additive, so the existing monitoring egress
    policy is unchanged. This separate policy allows only the existing
    ``app=monitoring`` Pods in ``vault-chat-monitoring`` to reach each exact
    ``cnpg.io/cluster`` on TCP 9187.
    """
    _validate_fixed_mapping()
    peers = [{
        'namespaceSelector': _namespace_selector(profile.namespace),
        'podSelector': _cluster_selector(profile),
    } for profile in profiles.domain_profiles()]
    return {
        'apiVersion': 'v1',
        'kind': 'List',
        'items': [{
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {
                'name': 'cnpg-metrics-egress',
                'namespace': MONITOR_NAMESPACE,
            },
            'spec': {
                'podSelector': {'matchLabels': {'app': MONITOR_APP_LABEL}},
                'policyTypes': ['Egress'],
                'egress': [{
                    'to': peers,
                    'ports': [_tcp(METRICS_PORT)],
                }],
            },
        }],
    }


__all__ = [
    'APP_NAMESPACE',
    'CLUSTER_LABEL',
    'CNPGNetworkProfileError',
    'CnpgNetworkProfileError',
    'DNS_NAMESPACE',
    'DNS_POD_LABEL_KEY',
    'DNS_POD_LABEL_VALUE',
    'DNS_PORT',
    'DOCS_URLS',
    'DOMAIN_PROFILES',
    'DOMAINS',
    'DRAFT_STATUS',
    'INSTANCE_MANAGER_PORT',
    'INSTANCE_ROLE_LABEL',
    'METRICS_PORT',
    'MONITOR_APP_LABEL',
    'MONITOR_NAMESPACE',
    'OPERATOR_NAMESPACE',
    'OPERATOR_POD_LABEL_KEY',
    'OPERATOR_POD_LABEL_VALUE',
    'PENDING_ACCEPTANCE',
    'POSTGRES_PORT',
    'PRIMARY_INSTANCE_ROLE',
    'build_app_egress',
    'build_manifests',
    'build_manifests_from_cluster_observations',
    'build_monitor_egress',
    'domain_profiles',
]
