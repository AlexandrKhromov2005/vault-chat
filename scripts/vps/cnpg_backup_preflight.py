"""Pure source-only primary-aware backup/restore preflight for CNPG domains.

This unactivated module reads no files, environment variables or credentials,
runs no subprocesses, executes no SQL, calls no Kubernetes API, writes no
markers, and uses no shell or network.  Callers supply already-parsed local
observations and remain responsible for obtaining them through trusted,
authenticated mechanisms.

A plan is a bounded description of the one fixed per-domain CloudNativePG
``<cluster>-rw`` Service address, verified ready primary Pod identity from a
unique ready EndpointSlice target, authenticated owner/backup role, database
and TLS state permitted for a future ``pg_dump``/``pg_restore`` executor.  It
is not an executor and is not permission derived from a label or one
observation: the caller must pass the exact CNPG ``-rw`` Service with selector
``cnpg.io/cluster=<fixed base>`` and ``cnpg.io/instanceRole=primary``, a unique
ready EndpointSlice target, the labeled primary Pod and separate SQL
observations, and repeat the check before and after the operation.

The future executor must independently quiesce all writers, produce and
authenticate an encrypted backup stream, compare database fingerprints, track
original pre-cutover PVCs, and allow rollback after new writes only through a
separately verified reverse transfer.  No destructive DDL, drop/clean option, partial
restore recovery, migration executor, cutover, activation, Patroni fallback
change or production claim is implemented here.  NATS remains standalone and
SIEM is not activated.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import ipaddress
from typing import Any

from scripts.vps import cnpg_four_profile as _profiles

PRIMARY_PORT = 5432
PRIMARY_PORT_NAME = 'postgres'
PRIMARY_PORT_NAMES = ('postgres', 'postgresql')
SERVICE_SUFFIX = '-rw'
CLUSTER_LABEL = 'cnpg.io/cluster'
INSTANCE_ROLE_LABEL = 'cnpg.io/instanceRole'
PRIMARY_ROLE_VALUE = 'primary'
REPLICA_ROLE_VALUE = 'replica'
SERVICE_NAME_LABEL = 'kubernetes.io/service-name'
ALLOWED_OPERATIONS = ('pg_dump', 'pg_restore')

_MAX_PODS = 64
_MAX_SLICES = 32
_MAX_ENDPOINTS = 16
_MAX_ADDRESSES = 8
_MAX_TEXT = 253
_MAX_UID = 128

_RFC1918 = (
    ipaddress.IPv4Network('10.0.0.0/8'),
    ipaddress.IPv4Network('172.16.0.0/12'),
    ipaddress.IPv4Network('192.168.0.0/16'),
)
_SQL_OBSERVATION_KEYS = frozenset({
    'database',
    'authenticated_role',
    'pg_is_in_recovery',
    'server_ip',
    'server_port',
    'ssl',
})

_UNSET = object()


class CnpgBackupPreflightError(ValueError):
    """An observation is invalid, ambiguous or changed; never echoes secrets."""


CNPGBackupPreflightError = CnpgBackupPreflightError


def _fail(message: str) -> None:
    raise CnpgBackupPreflightError(message)


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(f'{label} must be a parsed JSON object')
    return value


def _integer(value: Any) -> bool:
    return type(value) is int


def _text(value: Any, label: str, limit: int = _MAX_TEXT) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > limit
        or value != value.strip()
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        _fail(f'{label} must be a bounded non-empty string')
    return value


def _uid(value: Any, label: str = 'Pod UID') -> str:
    return _text(value, label, _MAX_UID)


def _private_ipv4(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        _fail(f'{label} must be an explicit IPv4 address')
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError as error:
        raise CnpgBackupPreflightError(f'{label} must be an IPv4 address') from error
    if str(address) != value:
        _fail(f'{label} must be a canonical IPv4 address')
    if not any(address in network for network in _RFC1918):
        _fail(f'{label} must be an RFC1918 Pod address')
    return value


def _profile(domain: Any) -> _profiles.DomainProfile:
    if not isinstance(domain, str) or domain not in _profiles.DOMAINS:
        _fail('domain must be one fixed CNPG domain')
    try:
        fixed = _profiles.domain_profiles()
    except _profiles.CnpgProfileError as error:
        raise CnpgBackupPreflightError('fixed CNPG domain mapping is invalid') from error
    if len(fixed) != 4 or tuple(profile.domain for profile in fixed) != _profiles.DOMAINS:
        _fail('fixed CNPG domain mapping is inconsistent')
    matches = [profile for profile in fixed if profile.domain == domain]
    if len(matches) != 1:
        _fail('fixed CNPG domain mapping is inconsistent')
    profile = matches[0]
    mapped = _profiles.DOMAIN_PROFILES.get(domain)
    if mapped != profile:
        _fail('fixed CNPG domain mapping is inconsistent')
    if profile.primary_fqdn != (
        f'{profile.base}{SERVICE_SUFFIX}.{profile.namespace}.svc.cluster.local'
    ):
        _fail('fixed CNPG primary Service FQDN is inconsistent')
    return profile


def _metadata(value: Mapping[str, Any], label: str) -> Mapping[str, Any]:
    return _mapping(value.get('metadata'), f'{label} metadata')


def _reject_deleting(metadata: Mapping[str, Any], label: str) -> None:
    if metadata.get('deletionTimestamp') is not None:
        _fail(f'{label} is being deleted')


def _service_name(profile: _profiles.DomainProfile) -> str:
    return f'{profile.base}{SERVICE_SUFFIX}'


def _validate_service(profile: _profiles.DomainProfile, service: Any) -> tuple[str,str]:
    obj = _mapping(service, 'Service observation')
    if obj.get('apiVersion') != 'v1' or obj.get('kind') != 'Service':
        _fail('primary Service observation must be core/v1 Service')
    metadata = _metadata(obj, 'Service')
    if metadata.get('name') != _service_name(profile):
        _fail('Service is not the fixed domain primary -rw Service')
    if metadata.get('namespace') != profile.namespace:
        _fail('Service is outside the fixed domain namespace')
    _reject_deleting(metadata, 'primary Service')
    service_uid = _uid(metadata.get('uid'), 'Service UID')
    spec = _mapping(obj.get('spec'), 'Service spec')
    if spec.get('type') != 'ClusterIP':
        _fail('primary Service must be ClusterIP')
    expected_selector = {
        CLUSTER_LABEL: profile.base,
        INSTANCE_ROLE_LABEL: PRIMARY_ROLE_VALUE,
    }
    selector = spec.get('selector')
    if not isinstance(selector, Mapping) or dict(selector) != expected_selector:
        _fail('primary Service selector must match only the exact CNPG primary labels')
    if spec.get('externalName') is not None:
        _fail('primary Service must not be an ExternalName Service')
    external_ips = spec.get('externalIPs')
    if external_ips not in (None, []):
        _fail('primary Service must not have externalIPs')
    publish_not_ready = spec.get('publishNotReadyAddresses')
    if publish_not_ready is not None and publish_not_ready is not False:
        _fail('primary Service must not publish not-ready addresses')
    cluster_ip = _private_ipv4(spec.get('clusterIP'), 'primary Service ClusterIP')
    if spec.get('clusterIPs') != [cluster_ip] or spec.get('ipFamilies') != ['IPv4']:
        _fail('primary Service needs one exact IPv4 ClusterIP')
    ports = spec.get('ports')
    if not isinstance(ports, list) or len(ports) != 1:
        _fail('primary Service must expose exactly one PostgreSQL port')
    port = _mapping(ports[0], 'Service port')
    target_port = port.get('targetPort')
    target_port_ok = (
        (_integer(target_port) and target_port == PRIMARY_PORT)
        or target_port in PRIMARY_PORT_NAMES
    )
    if (
        port.get('name') not in PRIMARY_PORT_NAMES
        or not _integer(port.get('port'))
        or port.get('port') != PRIMARY_PORT
        or not target_port_ok
        or port.get('protocol') != 'TCP'
    ):
        _fail('primary Service port must be TCP postgres 5432 to 5432')
    if port.get('nodePort') is not None:
        _fail('primary Service must not publish a nodePort')
    return service_uid, cluster_ip


def _endpoint_slice_items(slices: Any) -> list[Any]:
    if isinstance(slices, Mapping):
        kind = slices.get('kind')
        if kind == 'EndpointSlice':
            return [slices]
        if kind == 'EndpointSliceList':
            if slices.get('apiVersion') != 'discovery.k8s.io/v1':
                _fail('EndpointSliceList must be discovery.k8s.io/v1')
            items = slices.get('items')
        elif kind == 'List':
            if slices.get('apiVersion') not in ('v1', 'discovery.k8s.io/v1'):
                _fail('EndpointSlice List has an invalid apiVersion')
            items = slices.get('items')
        elif kind in ('Endpoints', 'EndpointsList'):
            _fail('EndpointSlice observations are required; core/v1 Endpoints are rejected')
        else:
            _fail('EndpointSlice observation must be EndpointSlice, EndpointSliceList or List')
    elif isinstance(slices, (list, tuple)):
        items = slices
    else:
        _fail('EndpointSlice observation must be a bounded EndpointSlice list')
    if not isinstance(items, (list, tuple)) or not items or len(items) > _MAX_SLICES:
        _fail('EndpointSlice list must contain a bounded non-empty set of slices')
    return list(items)


def _validate_endpoint_ports(ports: Any) -> None:
    if not isinstance(ports, list) or len(ports) != 1:
        _fail('EndpointSlice must expose exactly one PostgreSQL port')
    port = _mapping(ports[0], 'EndpointSlice port')
    if (
        port.get('name') not in PRIMARY_PORT_NAMES
        or not _integer(port.get('port'))
        or port.get('port') != PRIMARY_PORT
        or port.get('protocol', 'TCP') != 'TCP'
    ):
        _fail('EndpointSlice port must be TCP postgres 5432')


def _endpoint_slice_target(
    profile: _profiles.DomainProfile,
    value: Any,
) -> tuple[str, str, str]:
    endpoint = _mapping(value, 'EndpointSlice endpoint')
    addresses = endpoint.get('addresses')
    if not isinstance(addresses, list) or len(addresses) != 1:
        _fail('EndpointSlice endpoint must publish exactly one Pod address')
    ip = _private_ipv4(addresses[0], 'EndpointSlice endpoint IP')
    conditions = _mapping(endpoint.get('conditions'), 'EndpointSlice endpoint conditions')
    if conditions.get('ready') is not True:
        _fail('EndpointSlice endpoint is not ready')
    terminating = conditions.get('terminating')
    if terminating is not None and terminating is not False:
        _fail('EndpointSlice endpoint is terminating')
    if 'serving' in conditions and conditions.get('serving') is not True:
        _fail('EndpointSlice endpoint is not serving')
    target = _mapping(endpoint.get('targetRef'), 'EndpointSlice targetRef')
    if target.get('kind') != 'Pod':
        _fail('EndpointSlice targetRef kind must be Pod')
    if target.get('namespace') != profile.namespace:
        _fail('EndpointSlice targetRef is outside the fixed domain namespace')
    if 'apiVersion' in target and target.get('apiVersion') != 'v1':
        _fail('EndpointSlice targetRef apiVersion must be v1')
    name = _text(target.get('name'), 'EndpointSlice targetRef name')
    uid = _uid(target.get('uid'), 'EndpointSlice targetRef UID')
    return ip, name, uid


def _validate_endpoint_slices(
    profile: _profiles.DomainProfile,
    slices: Any,
    service_uid: str,
) -> tuple[str, str, str]:
    items = _endpoint_slice_items(slices)
    expected_service = _service_name(profile)
    ready: list[tuple[str, str, str]] = []
    for item in items:
        obj = _mapping(item, 'EndpointSlice observation')
        if obj.get('apiVersion') != 'discovery.k8s.io/v1' or obj.get('kind') != 'EndpointSlice':
            _fail('primary EndpointSlice observation must be discovery.k8s.io/v1 EndpointSlice')
        metadata = _metadata(obj, 'EndpointSlice')
        _text(metadata.get('name'), 'EndpointSlice name')
        if metadata.get('namespace') != profile.namespace:
            _fail('EndpointSlice is outside the fixed domain namespace')
        _reject_deleting(metadata, 'primary EndpointSlice')
        labels = _mapping(metadata.get('labels'), 'EndpointSlice labels')
        if labels.get(SERVICE_NAME_LABEL) != expected_service or labels.get('endpointslice.kubernetes.io/managed-by') != 'endpointslice-controller.k8s.io':
            _fail('EndpointSlice is not for the fixed controller-managed primary -rw Service')
        owners=metadata.get('ownerReferences')
        if not isinstance(owners,list) or len(owners)!=1:
            _fail('EndpointSlice must have one exact Service owner')
        owner=_mapping(owners[0], 'EndpointSlice Service owner')
        if (owner.get('apiVersion')!='v1' or owner.get('kind')!='Service' or owner.get('name')!=expected_service or owner.get('uid')!=service_uid or owner.get('controller') is not True):
            _fail('EndpointSlice owner does not match verified Service UID')
        if obj.get('addressType') != 'IPv4':
            _fail('EndpointSlice must use the IPv4 addressType')
        _validate_endpoint_ports(obj.get('ports'))
        endpoints_value = obj.get('endpoints')
        if (
            not isinstance(endpoints_value, list)
            or not endpoints_value
            or len(endpoints_value) > _MAX_ENDPOINTS
        ):
            _fail('EndpointSlice must contain a bounded non-empty endpoints list')
        for endpoint in endpoints_value:
            ready.append(_endpoint_slice_target(profile, endpoint))
    if not ready:
        _fail('EndpointSlice has no routable ready target')
    if len(ready) != 1:
        _fail('EndpointSlice must have exactly one ready primary target')
    return ready[0]


@dataclass(frozen=True)
class _PodSnapshot:
    name: str
    uid: str
    role: str
    deleting: bool
    status: Any


def _pod_items(pods: Any) -> list[Any]:
    if isinstance(pods, Mapping):
        if pods.get('apiVersion') != 'v1':
            _fail('Pod list must be core/v1')
        if pods.get('kind') not in ('List', 'PodList'):
            _fail('Pod observation mapping must be a List or PodList')
        items = pods.get('items')
    elif isinstance(pods, (list, tuple)):
        items = pods
    else:
        _fail('Pod observation must be a bounded Pod list')
    if not isinstance(items, (list, tuple)) or not items or len(items) > _MAX_PODS:
        _fail('Pod list must contain a bounded non-empty set of Pods')
    return list(items)


def _validate_pods(
    profile: _profiles.DomainProfile,
    pods: Any,
    endpoint_target: tuple[str, str, str],
) -> _PodSnapshot:
    endpoint_ip, endpoint_name, endpoint_uid = endpoint_target
    names: set[str] = set()
    uids: set[str] = set()
    primaries: list[_PodSnapshot] = []
    for item in _pod_items(pods):
        pod = _mapping(item, 'Pod observation')
        if pod.get('apiVersion') != 'v1' or pod.get('kind') != 'Pod':
            _fail('Pod observation must be core/v1 Pod')
        metadata = _metadata(pod, 'Pod')
        name = _text(metadata.get('name'), 'Pod name')
        uid = _uid(metadata.get('uid'))
        if metadata.get('namespace') != profile.namespace:
            _fail('Pod is outside the fixed domain namespace')
        if name in names or uid in uids:
            _fail('Pod list contains duplicate Pod identity')
        names.add(name)
        uids.add(uid)
        labels = _mapping(metadata.get('labels'), 'Pod labels')
        if labels.get(CLUSTER_LABEL) != profile.base:
            _fail('Pod labels have the wrong CNPG cluster identity')
        role = labels.get(INSTANCE_ROLE_LABEL)
        if role not in (PRIMARY_ROLE_VALUE, REPLICA_ROLE_VALUE):
            _fail('Pod labels must have a valid cnpg.io/instanceRole')
        snapshot = _PodSnapshot(
            name=name,
            uid=uid,
            role=role,
            deleting=metadata.get('deletionTimestamp') is not None,
            status=pod.get('status'),
        )
        if role == PRIMARY_ROLE_VALUE:
            primaries.append(snapshot)
    if not primaries:
        _fail('Pod list has no primary label')
    if len(primaries) != 1:
        _fail('Pod list has multiple primary labels')
    primary = primaries[0]
    if primary.deleting:
        _fail('primary Pod is being deleted')
    if primary.name != endpoint_name or primary.uid != endpoint_uid:
        _fail('EndpointSlice target does not match the labeled primary Pod identity')
    status = _mapping(primary.status, 'primary Pod status')
    if status.get('phase') != 'Running':
        _fail('primary Pod is not Running')
    conditions = status.get('conditions')
    if not isinstance(conditions, list) or not conditions:
        _fail('primary Pod has no readiness conditions')
    ready_values: list[Any] = []
    for condition_value in conditions:
        condition = _mapping(condition_value, 'Pod condition')
        if condition.get('type') == 'Ready':
            ready_values.append(condition.get('status'))
    if len(ready_values) != 1 or ready_values[0] != 'True':
        _fail('primary Pod is not Ready')
    pod_ip = _private_ipv4(status.get('podIP'), 'primary Pod IP')
    if pod_ip != endpoint_ip:
        _fail('EndpointSlice address does not match the live primary Pod IP')
    if 'podIPs' in status:
        pod_ips = status.get('podIPs')
        if not isinstance(pod_ips, list) or not pod_ips or len(pod_ips) > _MAX_ADDRESSES:
            _fail('primary Pod podIPs must be a bounded non-empty list')
        seen_ips = []
        for entry_value in pod_ips:
            entry = _mapping(entry_value, 'primary Pod podIPs entry')
            seen_ips.append(_private_ipv4(entry.get('ip'), 'primary Pod podIPs IP'))
        if pod_ip not in seen_ips:
            _fail('primary Pod IP is not listed in podIPs')
    return primary


@dataclass(frozen=True)
class PrimaryRouting:
    """Verified Kubernetes primary-only routing target for one fixed domain."""

    domain: str
    namespace: str
    service_name: str
    service_address: str
    service_uid: str
    service_cluster_ip: str
    pod_name: str
    pod_uid: str
    pod_ip: str
    port: int


def _resolve_slices(endpoint_slices: Any, endpoints: Any) -> Any:
    if endpoint_slices is _UNSET and endpoints is _UNSET:
        _fail('EndpointSlice observation is required')
    if endpoint_slices is not _UNSET and endpoints is not _UNSET:
        _fail('supply exactly one EndpointSlice observation')
    return endpoints if endpoint_slices is _UNSET else endpoint_slices


def verify_primary_routing(
    domain: str,
    *,
    service: Any,
    pods: Any,
    endpoint_slices: Any = _UNSET,
    endpoints: Any = _UNSET,
) -> PrimaryRouting:
    """Validate pure Kubernetes observations for one fixed CNPG domain.

    The Service must be the exact per-domain ``<cluster>-rw`` ClusterIP
    Service selecting only ``cnpg.io/cluster`` and ``cnpg.io/instanceRole``
    primary labels.  One or more discovery.k8s.io/v1 EndpointSlices must
    publish exactly one ready, non-terminating Pod target whose namespace,
    name, UID and RFC1918 IPv4 address match the single labeled primary Pod in
    the same namespace; core/v1 Endpoints are rejected.  Pod names may use any
    increasing CNPG ordinal, without assuming a fixed ordinal.  No API call or
    live verification occurs here.
    """
    profile = _profile(domain)
    slices = _resolve_slices(endpoint_slices, endpoints)
    service_uid,service_cluster_ip = _validate_service(profile, service)
    endpoint_target = _validate_endpoint_slices(profile, slices, service_uid)
    primary = _validate_pods(profile, pods, endpoint_target)
    return PrimaryRouting(
        domain=profile.domain,
        namespace=profile.namespace,
        service_name=_service_name(profile),
        service_address=profile.primary_fqdn,
        service_uid=service_uid,
        service_cluster_ip=service_cluster_ip,
        pod_name=primary.name,
        pod_uid=primary.uid,
        pod_ip=endpoint_target[0],
        port=PRIMARY_PORT,
    )


@dataclass(frozen=True)
class SqlObservation:
    """Narrow, pre-parsed SQL identity observation; no query or secret value."""

    database: str
    authenticated_role: str
    pg_is_in_recovery: bool
    server_ip: str
    server_port: int
    ssl: bool


def verify_sql_observation(domain: str, observation: Any) -> SqlObservation:
    """Require the exact domain database/owner role, primary recovery and TLS.

    The caller must have obtained the observation from an authenticated SQL
    session.  This function never connects to PostgreSQL, executes SQL or
    accepts credential/query fields; mapping input must contain only the six
    documented observation fields.  ``pg_is_in_recovery`` must be false and
    ``ssl`` must be true, so there is no TLS downgrade path.
    """
    profile = _profile(domain)
    if isinstance(observation, SqlObservation):
        database = observation.database
        role = observation.authenticated_role
        in_recovery = observation.pg_is_in_recovery
        server_ip, server_port = observation.server_ip, observation.server_port
        ssl = observation.ssl
    elif isinstance(observation, Mapping):
        if set(observation) != _SQL_OBSERVATION_KEYS:
            _fail('SQL observation must contain exact identity, recovery, SSL and address fields')
        database = observation.get('database')
        role = observation.get('authenticated_role')
        in_recovery = observation.get('pg_is_in_recovery')
        server_ip, server_port = observation.get('server_ip'), observation.get('server_port')
        ssl = observation.get('ssl')
    else:
        _fail('SQL observation must be a narrow parsed observation object')
    if not isinstance(database, str) or database != profile.database:
        _fail('SQL database does not match the fixed domain database')
    if not isinstance(role, str) or role != profile.owner:
        _fail('authenticated SQL role is not the fixed domain owner/backup role')
    if in_recovery is not False:
        _fail('SQL observation must confirm pg_is_in_recovery=false')
    if ssl is not True:
        _fail('SQL observation must confirm SSL=true without downgrade')
    server_ip = _private_ipv4(server_ip, 'SQL server IP')
    if not _integer(server_port) or server_port != PRIMARY_PORT:
        _fail('SQL server must use the exact PostgreSQL port')
    return SqlObservation(
        database=profile.database,
        authenticated_role=profile.owner,
        pg_is_in_recovery=False,
        server_ip=server_ip,
        server_port=server_port,
        ssl=True,
    )


@dataclass(frozen=True)
class BackupRestorePlan:
    """Bounded source-only description of the permitted primary target."""

    domain: str
    namespace: str
    service_name: str
    service_address: str
    service_uid: str
    service_cluster_ip: str
    pod_name: str
    pod_uid: str
    pod_ip: str
    port: int
    database: str
    role: str
    recheck_before_and_after: bool = True
    source_only: bool = True

    @property
    def allowed_operations(self) -> tuple[str, ...]:
        return ALLOWED_OPERATIONS

    def as_dict(self) -> dict[str, Any]:
        return {
            'domain': self.domain,
            'namespace': self.namespace,
            'service_name': self.service_name,
            'service_address': self.service_address,
            'service_uid': self.service_uid,
            'service_cluster_ip': self.service_cluster_ip,
            'pod_name': self.pod_name,
            'pod_uid': self.pod_uid,
            'pod_ip': self.pod_ip,
            'port': self.port,
            'database': self.database,
            'role': self.role,
            'allowed_operations': list(ALLOWED_OPERATIONS),
            'recheck_before_and_after': self.recheck_before_and_after,
            'source_only': self.source_only,
        }


def build_backup_restore_plan(
    domain: str,
    *,
    service: Any,
    pods: Any,
    sql_observation: Any,
    endpoint_slices: Any = _UNSET,
    endpoints: Any = _UNSET,
) -> BackupRestorePlan:
    """Build a bounded plan from both Kubernetes routing and SQL observations.

    A CNPG label, one observation family or mixed objects from different
    domains cannot produce a plan.  The plan is source-only: it authorizes
    nothing by itself and still requires a fresh check before and after the
    future opt-in ``pg_dump``/``pg_restore`` operation.
    """
    routing = verify_primary_routing(
        domain,
        service=service,
        pods=pods,
        endpoint_slices=endpoint_slices,
        endpoints=endpoints,
    )
    sql = verify_sql_observation(domain, sql_observation)
    if sql.server_ip != routing.pod_ip or sql.server_port != routing.port:
        _fail('SQL server address does not match verified primary Pod')
    return BackupRestorePlan(
        domain=routing.domain,
        namespace=routing.namespace,
        service_name=routing.service_name,
        service_address=routing.service_address,
        service_uid=routing.service_uid,
        service_cluster_ip=routing.service_cluster_ip,
        pod_name=routing.pod_name,
        pod_uid=routing.pod_uid,
        pod_ip=routing.pod_ip,
        port=routing.port,
        database=sql.database,
        role=sql.authenticated_role,
        recheck_before_and_after=True,
        source_only=True,
    )


def build_backup_plan(
    domain: str,
    *,
    service: Any,
    pods: Any,
    sql_observation: Any,
    endpoint_slices: Any = _UNSET,
    endpoints: Any = _UNSET,
) -> BackupRestorePlan:
    """Backup preflight wrapper for the shared bounded backup/restore plan."""
    return build_backup_restore_plan(
        domain,
        service=service,
        pods=pods,
        sql_observation=sql_observation,
        endpoint_slices=endpoint_slices,
        endpoints=endpoints,
    )


def build_restore_plan(
    domain: str,
    *,
    service: Any,
    pods: Any,
    sql_observation: Any,
    endpoint_slices: Any = _UNSET,
    endpoints: Any = _UNSET,
) -> BackupRestorePlan:
    """Restore preflight wrapper for the shared bounded backup/restore plan."""
    return build_backup_restore_plan(
        domain,
        service=service,
        pods=pods,
        sql_observation=sql_observation,
        endpoint_slices=endpoint_slices,
        endpoints=endpoints,
    )


def recheck_backup_restore_plan(
    plan: BackupRestorePlan,
    *,
    service: Any,
    pods: Any,
    sql_observation: Any,
    endpoint_slices: Any = _UNSET,
    endpoints: Any = _UNSET,
) -> BackupRestorePlan:
    """Repeat all preflight observations and reject leader/identity changes.

    The caller must run this check immediately before and after each future
    pg_dump/restore operation.  A different primary Pod, UID, IP, Service,
    role, database, recovery or TLS state is rejected; this function cannot
    stop writes or failover that occurred before the check.
    """
    if not isinstance(plan, BackupRestorePlan):
        _fail('expected a source-only backup/restore preflight plan')
    if plan.recheck_before_and_after is not True or plan.source_only is not True:
        _fail('invalid preflight plan flags')
    observed = build_backup_restore_plan(
        plan.domain,
        service=service,
        pods=pods,
        sql_observation=sql_observation,
        endpoint_slices=endpoint_slices,
        endpoints=endpoints,
    )
    if observed != plan:
        _fail('primary leader or identity changed during backup/restore')
    return plan


def recheck_backup_plan(
    plan: BackupRestorePlan,
    *,
    service: Any,
    pods: Any,
    sql_observation: Any,
    endpoint_slices: Any = _UNSET,
    endpoints: Any = _UNSET,
) -> BackupRestorePlan:
    """Backup recheck wrapper for the shared repeated preflight check."""
    return recheck_backup_restore_plan(
        plan,
        service=service,
        pods=pods,
        sql_observation=sql_observation,
        endpoint_slices=endpoint_slices,
        endpoints=endpoints,
    )


def recheck_restore_plan(
    plan: BackupRestorePlan,
    *,
    service: Any,
    pods: Any,
    sql_observation: Any,
    endpoint_slices: Any = _UNSET,
    endpoints: Any = _UNSET,
) -> BackupRestorePlan:
    """Restore recheck wrapper for the shared repeated preflight check."""
    return recheck_backup_restore_plan(
        plan,
        service=service,
        pods=pods,
        sql_observation=sql_observation,
        endpoint_slices=endpoint_slices,
        endpoints=endpoints,
    )


__all__ = [
    'ALLOWED_OPERATIONS',
    'BackupRestorePlan',
    'CLUSTER_LABEL',
    'CNPGBackupPreflightError',
    'CnpgBackupPreflightError',
    'INSTANCE_ROLE_LABEL',
    'PRIMARY_PORT',
    'PRIMARY_PORT_NAME',
    'PRIMARY_PORT_NAMES',
    'PRIMARY_ROLE_VALUE',
    'PrimaryRouting',
    'REPLICA_ROLE_VALUE',
    'SERVICE_NAME_LABEL',
    'SERVICE_SUFFIX',
    'SqlObservation',
    'build_backup_plan',
    'build_backup_restore_plan',
    'build_restore_plan',
    'recheck_backup_plan',
    'recheck_backup_restore_plan',
    'recheck_restore_plan',
    'verify_primary_routing',
    'verify_sql_observation',
]
