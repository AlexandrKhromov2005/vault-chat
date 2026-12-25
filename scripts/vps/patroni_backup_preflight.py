"""Pure source-only primary-aware backup/restore preflight for Patroni domains.

This unactivated module reads no files, environment variables or credentials,
runs no subprocesses, executes no SQL, calls no Kubernetes API, writes no
markers, and uses no shell or network.  Callers supply already-parsed local
observations and remain responsible for obtaining them through trusted,
authenticated mechanisms.

A plan is a bounded description of the one primary-only Service address,
verified Pod identity, authenticated owner/backup role and database permitted
for a future ``pg_dump``/``pg_restore`` executor.  It is not an executor and is
not permission derived from a label or one observation: the caller must pass
the exact selectorless Service, Endpoint, Pod and separate SQL observations,
and repeat the check before and after the operation.  No cross-domain atomic
freeze, failover handling, backup authentication or restore/rollback workflow
is implemented here.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import ipaddress
from typing import Any

from scripts.vps import patroni_four_profile as _profiles

PRIMARY_PORT = 5432
PRIMARY_PORT_NAME = 'postgresql'
PRIMARY_ROLE_LABEL = 'spilo-role'
PRIMARY_ROLE_VALUE = 'primary'
REPLICA_ROLE_VALUE = 'replica'
ALLOWED_OPERATIONS = ('pg_dump', 'pg_restore')

_MAX_PODS = 64
_MAX_SUBSETS = 16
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
})


class PatroniBackupPreflightError(ValueError):
    """An observation is invalid, ambiguous or changed; never echoes secrets."""


def _fail(message: str) -> None:
    raise PatroniBackupPreflightError(message)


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
        raise PatroniBackupPreflightError(f'{label} must be an IPv4 address') from error
    if str(address) != value:
        _fail(f'{label} must be a canonical IPv4 address')
    if not any(address in network for network in _RFC1918):
        _fail(f'{label} must be an RFC1918 Pod address')
    return value


def _profile(domain: Any) -> _profiles.DomainProfile:
    if not isinstance(domain, str) or domain not in _profiles.DOMAINS:
        _fail('domain must be one fixed Patroni domain')
    try:
        fixed = _profiles.domain_profiles()
    except _profiles.PatroniProfileError as error:
        raise PatroniBackupPreflightError('fixed Patroni domain mapping is invalid') from error
    matches = [profile for profile in fixed if profile.domain == domain]
    if len(matches) != 1:
        _fail('fixed Patroni domain mapping is inconsistent')
    profile = matches[0]
    mapped = _profiles.DOMAIN_PROFILES.get(domain)
    if mapped != profile:
        _fail('fixed Patroni domain mapping is inconsistent')
    return profile


def _metadata(value: Mapping[str, Any], label: str) -> Mapping[str, Any]:
    return _mapping(value.get('metadata'), f'{label} metadata')


def _reject_deleting(metadata: Mapping[str, Any], label: str) -> None:
    if metadata.get('deletionTimestamp') is not None:
        _fail(f'{label} is being deleted')


def _validate_service(profile: _profiles.DomainProfile, service: Any) -> None:
    obj = _mapping(service, 'Service observation')
    if obj.get('apiVersion') != 'v1' or obj.get('kind') != 'Service':
        _fail('primary Service observation must be core/v1 Service')
    metadata = _metadata(obj, 'Service')
    if metadata.get('name') != profile.base:
        _fail('Service is not the fixed domain primary Service')
    if metadata.get('namespace') != profile.namespace:
        _fail('Service is outside the fixed domain namespace')
    _reject_deleting(metadata, 'primary Service')
    spec = _mapping(obj.get('spec'), 'Service spec')
    if spec.get('type') != 'ClusterIP':
        _fail('primary Service must be ClusterIP')
    if 'selector' in spec and spec.get('selector') is not None:
        _fail('primary Service must be selectorless')
    if spec.get('externalName') is not None:
        _fail('primary Service must not be an ExternalName Service')
    external_ips = spec.get('externalIPs')
    if external_ips not in (None, []):
        _fail('primary Service must not have externalIPs')
    cluster_ip = _private_ipv4(spec.get('clusterIP'), 'primary Service ClusterIP')
    if spec.get('clusterIPs') != [cluster_ip] or spec.get('ipFamilies') != ['IPv4']:
        _fail('primary Service needs one exact IPv4 ClusterIP')
    ports = spec.get('ports')
    if not isinstance(ports, list) or len(ports) != 1:
        _fail('primary Service must expose exactly one PostgreSQL port')
    port = _mapping(ports[0], 'Service port')
    if (
        port.get('name') != PRIMARY_PORT_NAME
        or not _integer(port.get('port'))
        or port.get('port') != PRIMARY_PORT
        or not _integer(port.get('targetPort'))
        or port.get('targetPort') != PRIMARY_PORT
        or port.get('protocol') != 'TCP'
    ):
        _fail('primary Service port must be TCP postgresql 5432 to 5432')
    if port.get('nodePort') is not None:
        _fail('primary Service must not publish a nodePort')


def _validate_endpoint_ports(ports: Any) -> None:
    if not isinstance(ports, list):
        _fail('Endpoint subset ports must be a list')
    if len(ports) != 1:
        _fail('Endpoint subset must expose one PostgreSQL port')
    port = _mapping(ports[0], 'Endpoint port')
    if (
        port.get('name') != PRIMARY_PORT_NAME
        or not _integer(port.get('port'))
        or port.get('port') != PRIMARY_PORT
        or port.get('protocol', 'TCP') != 'TCP'
    ):
        _fail('Endpoint port must be TCP postgresql 5432')


def _endpoint_target(profile: _profiles.DomainProfile, value: Any) -> tuple[str, str, str]:
    address = _mapping(value, 'Endpoint address')
    ip = _private_ipv4(address.get('ip'), 'Endpoint address IP')
    target = _mapping(address.get('targetRef'), 'Endpoint targetRef')
    if target.get('kind') != 'Pod':
        _fail('Endpoint targetRef kind must be Pod')
    if target.get('namespace') != profile.namespace:
        _fail('Endpoint targetRef is outside the fixed domain namespace')
    if 'apiVersion' in target and target.get('apiVersion') != 'v1':
        _fail('Endpoint targetRef apiVersion must be v1')
    name = _text(target.get('name'), 'Endpoint targetRef name')
    uid = _uid(target.get('uid'), 'Endpoint targetRef UID')
    return ip, name, uid


def _validate_endpoints(profile: _profiles.DomainProfile, endpoints: Any) -> tuple[str, str, str]:
    obj = _mapping(endpoints, 'Endpoints observation')
    if obj.get('kind') == 'EndpointSlice':
        _fail('EndpointSlice observations are not supported; supply core/v1 Endpoints')
    if obj.get('apiVersion') != 'v1' or obj.get('kind') != 'Endpoints':
        _fail('primary Endpoints observation must be core/v1 Endpoints')
    metadata = _metadata(obj, 'Endpoints')
    if metadata.get('name') != profile.base:
        _fail('Endpoints is not the fixed domain primary Service')
    if metadata.get('namespace') != profile.namespace:
        _fail('Endpoints is outside the fixed domain namespace')
    _reject_deleting(metadata, 'primary Endpoints')
    subsets_value = obj.get('subsets')
    if not isinstance(subsets_value, list) or not subsets_value or len(subsets_value) > _MAX_SUBSETS:
        _fail('Endpoints must contain a bounded non-empty subsets list')
    ready: list[tuple[str, str, str]] = []
    for subset_value in subsets_value:
        subset = _mapping(subset_value, 'Endpoint subset')
        not_ready = subset.get('notReadyAddresses')
        if not_ready is not None:
            if not isinstance(not_ready, list):
                _fail('Endpoint notReadyAddresses must be a list')
            if not_ready:
                _fail('Endpoints contains a not-ready target')
        _validate_endpoint_ports(subset.get('ports'))
        addresses_value = subset.get('addresses', [])
        if not isinstance(addresses_value, list):
            _fail('Endpoint addresses must be a list')
        if len(addresses_value) > _MAX_ADDRESSES:
            _fail('Endpoint addresses exceed the bounded list')
        for address in addresses_value:
            ready.append(_endpoint_target(profile, address))
    if not ready:
        _fail('Endpoints has no routable ready target')
    if len(ready) != 1:
        _fail('Endpoints must have exactly one ready target')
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
        if labels.get('application') != _profiles.PATRONI_APP_LABEL:
            _fail('Pod labels must have application=patroni')
        if labels.get(_profiles.CLUSTER_LABEL) != profile.base:
            _fail('Pod labels have the wrong Patroni scope')
        role = labels.get(PRIMARY_ROLE_LABEL)
        if role not in (PRIMARY_ROLE_VALUE, REPLICA_ROLE_VALUE):
            _fail('Pod labels must have a valid spilo-role')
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
        _fail('Endpoint target does not match the labeled primary Pod identity')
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
        _fail('Endpoint address does not match the live primary Pod IP')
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
    pod_name: str
    pod_uid: str
    pod_ip: str
    port: int


def verify_primary_routing(
    domain: str,
    *,
    service: Any,
    endpoints: Any,
    pods: Any,
) -> PrimaryRouting:
    """Validate pure Kubernetes observations for one fixed Patroni domain.

    The Service must be the exact selectorless per-domain primary Service;
    Endpoints must publish exactly one ready, non-deleting Pod target whose
    namespace, scope, labels, IP, UID and readiness match the single primary
    Pod in the same namespace.  No API call or live verification occurs here.
    """
    profile = _profile(domain)
    _validate_service(profile, service)
    endpoint_target = _validate_endpoints(profile, endpoints)
    primary = _validate_pods(profile, pods, endpoint_target)
    return PrimaryRouting(
        domain=profile.domain,
        namespace=profile.namespace,
        service_name=profile.base,
        service_address=profile.primary_fqdn,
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


def verify_sql_observation(domain: str, observation: Any) -> SqlObservation:
    """Require the exact domain database/owner role at pg_is_in_recovery=false.

    The caller must have obtained the observation from an authenticated SQL
    session.  This function never connects to PostgreSQL, executes SQL or
    accepts credential/query fields; mapping input must contain only the three
    documented observation fields.
    """
    profile = _profile(domain)
    if isinstance(observation, SqlObservation):
        database = observation.database
        role = observation.authenticated_role
        in_recovery = observation.pg_is_in_recovery
        server_ip, server_port = observation.server_ip, observation.server_port
    elif isinstance(observation, Mapping):
        if set(observation) != _SQL_OBSERVATION_KEYS:
            _fail('SQL observation must contain exact identity, recovery and network address fields')
        database = observation.get('database')
        role = observation.get('authenticated_role')
        in_recovery = observation.get('pg_is_in_recovery')
        server_ip, server_port = observation.get('server_ip'), observation.get('server_port')
    else:
        _fail('SQL observation must be a narrow parsed observation object')
    if not isinstance(database, str) or database != profile.database:
        _fail('SQL database does not match the fixed domain database')
    if not isinstance(role, str) or role != profile.owner:
        _fail('authenticated SQL role is not the fixed domain owner/backup role')
    if in_recovery is not False:
        _fail('SQL observation must confirm pg_is_in_recovery=false')
    server_ip = _private_ipv4(server_ip, 'SQL server IP')
    if not _integer(server_port) or server_port != PRIMARY_PORT:
        _fail('SQL server must use the exact PostgreSQL port')
    return SqlObservation(
        database=profile.database,
        authenticated_role=profile.owner,
        pg_is_in_recovery=False,
        server_ip=server_ip,
        server_port=server_port,
    )


@dataclass(frozen=True)
class BackupRestorePlan:
    """Bounded source-only description of the permitted primary target."""

    domain: str
    namespace: str
    service_name: str
    service_address: str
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
    endpoints: Any,
    pods: Any,
    sql_observation: Any,
) -> BackupRestorePlan:
    """Build a bounded plan from both Kubernetes routing and SQL observations.

    A label or either observation family alone is insufficient.  The plan is
    source-only: it authorizes nothing by itself and still requires a fresh
    check before and after the future opt-in pg_dump/restore operation.
    """
    routing = verify_primary_routing(
        domain,
        service=service,
        endpoints=endpoints,
        pods=pods,
    )
    sql = verify_sql_observation(domain, sql_observation)
    if sql.server_ip != routing.pod_ip or sql.server_port != routing.port:
        _fail('SQL server address does not match verified primary Pod')
    return BackupRestorePlan(
        domain=routing.domain,
        namespace=routing.namespace,
        service_name=routing.service_name,
        service_address=routing.service_address,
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
    endpoints: Any,
    pods: Any,
    sql_observation: Any,
) -> BackupRestorePlan:
    """Backup preflight wrapper for the shared bounded backup/restore plan."""
    return build_backup_restore_plan(
        domain,
        service=service,
        endpoints=endpoints,
        pods=pods,
        sql_observation=sql_observation,
    )


def build_restore_plan(
    domain: str,
    *,
    service: Any,
    endpoints: Any,
    pods: Any,
    sql_observation: Any,
) -> BackupRestorePlan:
    """Restore preflight wrapper for the shared bounded backup/restore plan."""
    return build_backup_restore_plan(
        domain,
        service=service,
        endpoints=endpoints,
        pods=pods,
        sql_observation=sql_observation,
    )


def recheck_backup_restore_plan(
    plan: BackupRestorePlan,
    *,
    service: Any,
    endpoints: Any,
    pods: Any,
    sql_observation: Any,
) -> BackupRestorePlan:
    """Repeat all preflight observations and reject leader/identity changes.

    The caller must run this check immediately before and after the future
    pg_dump/restore operation.  A different primary Pod, UID, IP, Service,
    role, database or recovery state is rejected; this function cannot stop
    writes or failover that occurred before the check.
    """
    if not isinstance(plan, BackupRestorePlan):
        _fail('expected a source-only backup/restore preflight plan')
    if plan.recheck_before_and_after is not True or plan.source_only is not True:
        _fail('invalid preflight plan flags')
    observed = build_backup_restore_plan(
        plan.domain,
        service=service,
        endpoints=endpoints,
        pods=pods,
        sql_observation=sql_observation,
    )
    if observed != plan:
        _fail('primary leader or identity changed during backup/restore')
    return plan


def recheck_backup_plan(
    plan: BackupRestorePlan,
    *,
    service: Any,
    endpoints: Any,
    pods: Any,
    sql_observation: Any,
) -> BackupRestorePlan:
    """Backup recheck wrapper for the shared repeated preflight check."""
    return recheck_backup_restore_plan(
        plan,
        service=service,
        endpoints=endpoints,
        pods=pods,
        sql_observation=sql_observation,
    )


def recheck_restore_plan(
    plan: BackupRestorePlan,
    *,
    service: Any,
    endpoints: Any,
    pods: Any,
    sql_observation: Any,
) -> BackupRestorePlan:
    """Restore recheck wrapper for the shared repeated preflight check."""
    return recheck_backup_restore_plan(
        plan,
        service=service,
        endpoints=endpoints,
        pods=pods,
        sql_observation=sql_observation,
    )


__all__ = [
    'ALLOWED_OPERATIONS',
    'BackupRestorePlan',
    'PRIMARY_PORT',
    'PatroniBackupPreflightError',
    'PrimaryRouting',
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
