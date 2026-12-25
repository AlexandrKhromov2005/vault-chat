"""Source-only, unactivated CloudNativePG 1.31 native metrics adapter.

This module is deliberately pure and isolated: it reads no files, environment,
Secrets, certificates or cluster state, performs no network or Kubernetes API
call, starts no child process and writes nothing.  Every function returns new
objects and leaves caller-supplied manifests unchanged.

The adapter is the CNPG counterpart of the reviewed ``patroni_metrics.py``
draft.  It accepts the exact four-domain CNPG draft resources from
``cnpg_four_profile.py`` and produces only narrow staged data:

* per-domain headless ``clusterIP: None`` metrics Services selecting the exact
  ``cnpg.io/cluster`` identity, with ``publishNotReadyAddresses: false``;
* per-domain custom query ConfigMaps for the single aggregate
  ``cnpg_vault_connections_numbackends`` gauge (the default collector does not
  expose ``numbackends`` and its default per-backend aggregate carries
  user/application labels which are never ingested);
* deep-copied Cluster resources with ``spec.monitoring.tls.enabled: true`` and
  the custom query ConfigMap reference;
* Prometheus DNS SD jobs using HTTPS with explicit public CA ``ca_file`` and
  exact ``server_name`` equal to the existing primary FQDN, strict metric and
  label allowlists, and bounded sample/body/target limits;
* per-domain public-CA ConfigMap metadata in the monitoring namespace (no
  certificate data), read-only ``ca.crt`` mounts at distinct Prometheus paths,
  and only the existing ``cnpg_network_profile.build_monitor_egress()`` policy;
* replacement of only the four reviewed legacy singleton PostgreSQL jobs,
  legacy TCP probes and their presence rules in a rendered monitoring dict;
* replacement of the same legacy elements in rendered monitoring workloads,
  plus a narrow Services dashboard adaptation of existing panels 22, 23 and 34.

Nothing here applies or activates anything.  The monitoring workload
Deployment still needs a reviewed integration; TLS/CA lifecycle, certificate
rotation, endpoint DNS resolution, live scrape and Prometheus rule evaluation,
correct/wrong CA acceptance, dashboard verification and SIEM acceptance remain
explicitly pending separate evidence.  Metric names follow the official pinned
CloudNativePG 1.31 documentation/default exporter schema; no additional metric
families or label values are guessed.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
import json
import re
from typing import Any

from scripts.vps import cnpg_four_profile as profiles
from scripts.vps import cnpg_network_profile as network
from scripts.monitoring import k3s as monitoring
from scripts.monitoring import k3s_workloads as monitoring_workloads

DOMAINS = profiles.DOMAINS
DOMAIN_PROFILES = profiles.DOMAIN_PROFILES
MONITOR_NAMESPACE = network.MONITOR_NAMESPACE
CLUSTER_LABEL = network.CLUSTER_LABEL
METRICS_PORT = network.METRICS_PORT
SERVICE_SUFFIX = '-postgres-ha-metrics'
SERVICE_PORT_NAME = 'metrics'
QUERY_CONFIGMAP_SUFFIX = '-postgres-ha-metrics-queries'
QUERY_KEY = 'queries.yaml'
CA_CONFIGMAP_SUFFIX = '-cnpg-metrics-ca'
CA_KEY = 'ca.crt'
CA_MOUNT_ROOT = '/etc/vault-cnpg-metrics-ca'
PROMETHEUS_CONTAINER = 'prometheus'
PROMETHEUS_DEPLOYMENT = monitoring_workloads.DEPLOYMENT_NAME
PROMETHEUS_CONFIGMAP = monitoring_workloads.CONFIG_MAP_PROMETHEUS
CNPG_ALERT_GROUP = 'vault-chat-cnpg-metrics'
CNPG_ALERT_NAME = 'CNPGDomainTopologyInvalid'
LEGACY_ALERT_NAME = 'PostgresMetricsUnavailable'

SAMPLE_LIMIT = 15000
BODY_SIZE_LIMIT = '8MB'
TARGET_LIMIT = 3
REFRESH_INTERVAL = '15s'

# Official pinned CNPG 1.31 native exporter families and metric names.
CNPG_METRIC_NAMES = (
    'cnpg_collector_up',
    'cnpg_pg_replication_in_recovery',
    'cnpg_pg_replication_lag',
    'cnpg_pg_replication_streaming_replicas',
    'cnpg_pg_replication_is_wal_receiver_up',
    'cnpg_collector_sync_replicas',
    'cnpg_pg_stat_database_xact_commit',
    'cnpg_pg_stat_database_xact_rollback',
    'cnpg_pg_stat_database_blks_read',
    'cnpg_pg_stat_database_blks_hit',
    'cnpg_pg_stat_database_deadlocks',
    'cnpg_vault_connections_numbackends',
)
METRIC_NAMES = CNPG_METRIC_NAMES
CNPG_METRIC_KEEP_REGEX = '^(?:' + '|'.join(CNPG_METRIC_NAMES) + ')$'
# Keep only stable target identity plus the two reviewed dynamic labels:
# datname for the fixed application database families and value for the
# expected/observed synchronous-replica series.  No pod/namespace/user labels.
CNPG_LABEL_KEEP_REGEX = (
    '^(?:__name__|job|instance|service|domain|datname|value)$'
)
APP_DATNAME_METRICS = (
    'cnpg_pg_stat_database_xact_commit',
    'cnpg_pg_stat_database_xact_rollback',
    'cnpg_pg_stat_database_blks_read',
    'cnpg_pg_stat_database_blks_hit',
    'cnpg_pg_stat_database_deadlocks',
    'cnpg_vault_connections_numbackends',
)
SYNC_REPLICAS_METRIC = 'cnpg_collector_sync_replicas'
SYNC_REPLICAS_LABEL = 'value'
SYNC_REPLICAS_VALUES = ('expected', 'observed')
CUSTOM_QUERY_NAME = 'vault_connections'
CUSTOM_QUERY_TARGET_DATABASE = 'postgres'

ACTIVATION_PERFORMED = False
ROLLOUT_PENDING = True
DRAFT_STATUS = (
    'source-only unactivated CNPG native metrics draft; '
    'acceptance pending; not safe to deploy standalone'
)
PENDING_ACCEPTANCE = (
    'external DNS resolution of headless metrics Services from Prometheus',
    'live endpoint scrape and metric/label schema verification',
    'Prometheus configuration and rule syntax/evaluation',
    'correct certificate authority and wrong certificate authority checks',
    'CA public certificate copy, validation and rotation lifecycle',
    'monitoring workload integration and installation',
    'CNPG monitoring rollout after operator/Cluster update',
    'dashboard verification against live series',
    'SIEM forwarding and alert delivery acceptance',
)
CA_LIFECYCLE_PENDING = (
    'copy only the verified public domain CA certificate into each '
    'per-domain monitoring ConfigMap key ca.crt in a reviewed operator step',
    'validate the CA certificate constraints and CNPG shared server '
    'certificate chain against the exact primary FQDN before installation',
    'rotate the monitoring CA ConfigMap and CNPG server certificate together '
    'in a reviewed lifecycle without insecure TLS verification bypass or extra '
    'trust bundles',
    'mount only ca.crt read-only at distinct Prometheus paths and install '
    'the rendered resources only in a separate reviewed rollout; this module '
    'performs no installation or activation',
)


class CnpgMetricsError(ValueError):
    """Explicit input or fixed mapping is invalid; never echoes credentials."""


CNPGMetricsError = CnpgMetricsError


def _domain_profiles() -> tuple[profiles.DomainProfile, ...]:
    try:
        fixed = profiles.domain_profiles()
    except profiles.CnpgProfileError as exc:
        raise CnpgMetricsError('fixed CNPG domain mapping is invalid') from exc
    if len(fixed) != 4 or tuple(profile.domain for profile in fixed) != DOMAINS:
        raise CnpgMetricsError(
            'fixed CNPG domain mapping must contain exactly four domains'
        )
    for profile in fixed:
        if profile.namespace != f'vault-cnpg-{profile.domain}':
            raise CnpgMetricsError('fixed CNPG namespace does not match its domain')
        if profile.base != f'{profile.domain}-postgres-ha':
            raise CnpgMetricsError('fixed CNPG cluster name does not match its domain')
        if not profile.database or not profile.database.replace('_', '').isalnum():
            raise CnpgMetricsError('fixed CNPG database identity is invalid')
    return fixed


def job_name(domain: str) -> str:
    return f'postgres-{domain}'


def service_name(domain: str) -> str:
    return f'{domain}{SERVICE_SUFFIX}'


def service_fqdn(profile: profiles.DomainProfile) -> str:
    return f'{service_name(profile.domain)}.{profile.namespace}.svc.cluster.local'


def query_configmap_name(domain: str) -> str:
    return f'{domain}{QUERY_CONFIGMAP_SUFFIX}'


def ca_configmap_name(domain: str) -> str:
    return f'{domain}{CA_CONFIGMAP_SUFFIX}'


def ca_mount_path(domain: str) -> str:
    return f'{CA_MOUNT_ROOT}/{domain}'


def ca_cert_path(domain: str) -> str:
    return f'{ca_mount_path(domain)}/{CA_KEY}'


def ca_volume_name(domain: str) -> str:
    return f'cnpg-metrics-ca-{domain}'


def _validated_domain(domain: Any) -> profiles.DomainProfile:
    if not isinstance(domain, str):
        raise CnpgMetricsError('domain must be a fixed string')
    for profile in _domain_profiles():
        if profile.domain == domain:
            return profile
    raise CnpgMetricsError('unknown CNPG domain')


def _selector(profile: profiles.DomainProfile) -> str:
    return (
        f'{{job="{job_name(profile.domain)}",domain="{profile.domain}",'
        f'service="postgres"}}'
    )


def _datname_keep_regex(database: str) -> str:
    if not isinstance(database, str) or not database or not re.fullmatch(
        r'[A-Za-z_][A-Za-z0-9_]*', database,
    ):
        raise CnpgMetricsError('database identity must be a fixed identifier')
    datname_names = '|'.join(APP_DATNAME_METRICS)
    other_names = '|'.join(
        name for name in CNPG_METRIC_NAMES if name not in APP_DATNAME_METRICS
    )
    return (
        f'^(?:(?:{other_names});.*|'
        f'(?:{datname_names});{re.escape(database)})$'
    )


def custom_query_document(profile: profiles.DomainProfile) -> str:
    """Render the bounded CNPG custom query YAML for one fixed domain DB."""
    if not isinstance(profile, profiles.DomainProfile):
        raise CnpgMetricsError('expected fixed CNPG DomainProfile')
    database = profile.database
    if not isinstance(database, str) or not re.fullmatch(
        r'[A-Za-z_][A-Za-z0-9_]*', database,
    ):
        raise CnpgMetricsError('database identity must be a fixed identifier')
    query = (
        'SELECT datname,numbackends FROM pg_catalog.pg_stat_database '
        f"WHERE datname = '{database}'"
    )
    return (
        f'{CUSTOM_QUERY_NAME}:\n'
        f'  query: "{query}"\n'
        '  target_databases:\n'
        f'    - {CUSTOM_QUERY_TARGET_DATABASE}\n'
        '  metrics:\n'
        '    - datname:\n'
        '        usage: "LABEL"\n'
        '        description: "Database name"\n'
        '    - numbackends:\n'
        '        usage: "GAUGE"\n'
        '        description: "Number of client backends"\n'
    )


def metrics_service(profile: profiles.DomainProfile) -> dict[str, Any]:
    if not isinstance(profile, profiles.DomainProfile):
        raise CnpgMetricsError('expected fixed CNPG DomainProfile')
    return {
        'apiVersion': 'v1',
        'kind': 'Service',
        'metadata': {
            'name': service_name(profile.domain),
            'namespace': profile.namespace,
        },
        'spec': {
            'clusterIP': 'None',
            'publishNotReadyAddresses': False,
            'selector': {CLUSTER_LABEL: profile.base},
            'ports': [{
                'name': SERVICE_PORT_NAME,
                'port': METRICS_PORT,
                'protocol': 'TCP',
                'targetPort': METRICS_PORT,
            }],
        },
    }


def custom_query_configmap(profile: profiles.DomainProfile) -> dict[str, Any]:
    if not isinstance(profile, profiles.DomainProfile):
        raise CnpgMetricsError('expected fixed CNPG DomainProfile')
    return {
        'apiVersion': 'v1',
        'kind': 'ConfigMap',
        'metadata': {
            'name': query_configmap_name(profile.domain),
            'namespace': profile.namespace,
            'annotations': {
                'vault-chat/cnpg-metrics-status': (
                    'pending-operator-install-validation-rollout'
                ),
            },
        },
        'data': {QUERY_KEY: custom_query_document(profile)},
    }


def public_ca_configmap(profile: profiles.DomainProfile) -> dict[str, Any]:
    """Metadata-only pending public CA ConfigMap; never contains CA bytes."""
    if not isinstance(profile, profiles.DomainProfile):
        raise CnpgMetricsError('expected fixed CNPG DomainProfile')
    return {
        'apiVersion': 'v1',
        'kind': 'ConfigMap',
        'metadata': {
            'name': ca_configmap_name(profile.domain),
            'namespace': MONITOR_NAMESPACE,
            'annotations': {
                'vault-chat/cnpg-metrics-ca-status': (
                    'pending-operator-public-ca-copy-validation-rotation'
                ),
            },
        },
    }


def ca_configmaps() -> list[dict[str, Any]]:
    return [public_ca_configmap(profile) for profile in _domain_profiles()]


def _ca_volume(profile: profiles.DomainProfile) -> dict[str, Any]:
    return {
        'name': ca_volume_name(profile.domain),
        'configMap': {
            'name': ca_configmap_name(profile.domain),
            'defaultMode': 0o444,
            'items': [{'key': CA_KEY, 'path': CA_KEY}],
        },
    }


def _ca_volume_mount(profile: profiles.DomainProfile) -> dict[str, Any]:
    return {
        'name': ca_volume_name(profile.domain),
        'mountPath': ca_mount_path(profile.domain),
        'readOnly': True,
    }


def scrape_jobs() -> list[dict[str, Any]]:
    """Per-domain DNS SD jobs over headless Services; no ordinal identities."""
    jobs: list[dict[str, Any]] = []
    for profile in _domain_profiles():
        jobs.append({
            'job_name': job_name(profile.domain),
            'sample_limit': SAMPLE_LIMIT,
            'body_size_limit': BODY_SIZE_LIMIT,
            'target_limit': TARGET_LIMIT,
            'scheme': 'https',
            'dns_sd_configs': [{
                'names': [service_fqdn(profile)],
                'type': 'A',
                'port': METRICS_PORT,
                'refresh_interval': REFRESH_INTERVAL,
            }],
            'tls_config': {
                'ca_file': ca_cert_path(profile.domain),
                'server_name': profile.primary_fqdn,
            },
            'relabel_configs': [
                {'target_label': 'service', 'replacement': 'postgres'},
                {'target_label': 'domain', 'replacement': profile.domain},
            ],
            'metric_relabel_configs': [
                {
                    'source_labels': ['__name__'],
                    'regex': CNPG_METRIC_KEEP_REGEX,
                    'action': 'keep',
                },
                {
                    'source_labels': ['__name__', 'datname'],
                    'separator': ';',
                    'regex': _datname_keep_regex(profile.database),
                    'action': 'keep',
                },
                {
                    'regex': CNPG_LABEL_KEEP_REGEX,
                    'action': 'labelkeep',
                },
            ],
        })
    return jobs


def _validated_source(source: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    fixed = _domain_profiles()
    if isinstance(source, Mapping):
        if (
            source.get('apiVersion') != 'v1'
            or source.get('kind') != 'List'
            or not isinstance(source.get('items'), list)
        ):
            raise CnpgMetricsError('CNPG resources must be a v1 List')
        raw_items: Any = source['items']
    elif isinstance(source, Sequence) and not isinstance(
        source, (str, bytes, bytearray),
    ):
        raw_items = source
    else:
        raise CnpgMetricsError('CNPG resources must be a List or sequence')

    if len(raw_items) > 64:
        raise CnpgMetricsError('CNPG resource list exceeds bound')
    if any(not isinstance(item, Mapping) for item in raw_items):
        raise CnpgMetricsError('invalid CNPG resource object')
    items = [copy.deepcopy(dict(item)) for item in raw_items]
    if any(not isinstance(item.get('metadata'), Mapping) for item in items):
        raise CnpgMetricsError('invalid CNPG resource metadata')

    allowed_namespaces = {profile.namespace for profile in fixed}
    namespace_names: list[str] = []
    clusters: list[dict[str, Any]] = []
    for item in items:
        kind = item.get('kind')
        if kind == 'Namespace':
            name = item['metadata'].get('name')
            if not isinstance(name, str) or name not in allowed_namespaces:
                raise CnpgMetricsError('unexpected CNPG Namespace resource')
            if name in namespace_names:
                raise CnpgMetricsError('duplicate CNPG Namespace resource')
            namespace_names.append(name)
            continue
        if kind != 'Cluster':
            raise CnpgMetricsError('unexpected CNPG resource kind')
        if (
            item.get('apiVersion') != 'postgresql.cnpg.io/v1'
            or item['metadata'].get('namespace') not in allowed_namespaces
        ):
            raise CnpgMetricsError('unexpected CNPG Cluster identity')
        clusters.append(item)

    expected = {(profile.namespace, profile.base): profile for profile in fixed}
    seen = set()
    for cluster in clusters:
        metadata = cluster['metadata']
        namespace = metadata.get('namespace')
        name = metadata.get('name')
        key = (namespace, name)
        if key not in expected or key in seen:
            raise CnpgMetricsError('exact four fixed CNPG Clusters are required')
        seen.add(key)
        profile = expected[key]
        spec = cluster.get('spec')
        if not isinstance(spec, Mapping):
            raise CnpgMetricsError('CNPG Cluster spec must be a mapping')
        if spec.get('instances') != profiles.INSTANCES:
            raise CnpgMetricsError('CNPG Cluster instances must equal three')
        certificates = spec.get('certificates')
        alt_names = certificates.get('serverAltDNSNames') if isinstance(
            certificates, Mapping,
        ) else None
        if (
            not isinstance(alt_names, list)
            or any(not isinstance(value, str) or not value for value in alt_names)
            or profile.primary_fqdn not in alt_names
        ):
            raise CnpgMetricsError(
                'CNPG Cluster server certificate must include exact primary FQDN'
            )
    if seen != set(expected):
        raise CnpgMetricsError('exact four validated CNPG Clusters are required')
    return items, clusters


def _configure_cluster(cluster: dict[str, Any], profile: profiles.DomainProfile) -> None:
    spec = cluster['spec']
    existing = spec.get('monitoring')
    if existing is None:
        monitoring_spec: dict[str, Any] = {}
    elif isinstance(existing, Mapping):
        monitoring_spec = dict(existing)
    else:
        raise CnpgMetricsError('CNPG monitoring spec must be a mapping')
    tls = monitoring_spec.get('tls')
    if tls is None:
        tls_spec: dict[str, Any] = {}
    elif isinstance(tls, Mapping):
        tls_spec = dict(tls)
    else:
        raise CnpgMetricsError('CNPG monitoring TLS spec must be a mapping')
    tls_spec['enabled'] = True
    monitoring_spec['tls'] = tls_spec
    references = [{
        'name': query_configmap_name(profile.domain),
        'key': QUERY_KEY,
    }]
    if (
        'customQueriesConfigMap' in monitoring_spec
        and monitoring_spec['customQueriesConfigMap'] != references
    ):
        raise CnpgMetricsError('unexpected existing CNPG customQueriesConfigMap')
    monitoring_spec['customQueriesConfigMap'] = references
    spec['monitoring'] = monitoring_spec


def configure_clusters(source: Any) -> dict[str, Any]:
    """Return deep-copied exact four Clusters with monitoring configured."""
    items, _clusters = _validated_source(source)
    fixed = {profile.domain: profile for profile in _domain_profiles()}
    result = []
    for item in items:
        if item.get('kind') != 'Cluster':
            continue
        domain = item['metadata']['namespace'].removeprefix('vault-cnpg-')
        _configure_cluster(item, fixed[domain])
        result.append(item)
    return {'apiVersion': 'v1', 'kind': 'List', 'items': result}


def updated_clusters(source: Any) -> list[dict[str, Any]]:
    return configure_clusters(source)['items']


def build_monitored_manifests(source: Any) -> dict[str, Any]:
    """Return deep copy with configured Clusters, metrics Services and queries.

    Input namespaces (from the exact CNPG draft) are preserved unchanged.
    Per-domain headless Services and custom query ConfigMaps are appended in
    fixed domain order.  No Secret, CA certificate content, RBAC or workload
    mutation is produced by this function.
    """
    items, clusters = _validated_source(source)
    fixed = _domain_profiles()
    by_key = {(profile.namespace, profile.base): profile for profile in fixed}
    configured = []
    for cluster in clusters:
        key = (
            cluster['metadata']['namespace'],
            cluster['metadata']['name'],
        )
        _configure_cluster(cluster, by_key[key])
        configured.append(cluster)

    result_items: list[dict[str, Any]] = []
    cluster_iter = iter(configured)
    for item in items:
        if item.get('kind') == 'Cluster':
            result_items.append(next(cluster_iter))
        else:
            result_items.append(item)
    for profile in fixed:
        result_items.append(metrics_service(profile))
        result_items.append(custom_query_configmap(profile))
    return {'apiVersion': 'v1', 'kind': 'List', 'items': result_items}


# Conventional aliases used by the reviewed draft modules.
build_manifests = build_monitored_manifests
build_plan = build_monitored_manifests
build_cluster_manifests = build_monitored_manifests
build_native_manifests = build_monitored_manifests
enable_monitoring = build_monitored_manifests
enable_native_monitoring = build_monitored_manifests


def metrics_services() -> list[dict[str, Any]]:
    return [metrics_service(profile) for profile in _domain_profiles()]


def custom_query_configmaps() -> list[dict[str, Any]]:
    return [
        custom_query_configmap(profile) for profile in _domain_profiles()
    ]


build_ca_configmaps = ca_configmaps


def build_monitor_egress() -> dict[str, Any]:
    """Use only the existing exact CNPG monitor egress policy paths."""
    return network.build_monitor_egress()


def _sync_selector(profile: profiles.DomainProfile, value: str) -> str:
    return (
        f'{SYNC_REPLICAS_METRIC}{{job="{job_name(profile.domain)}",'
        f'domain="{profile.domain}",service="postgres",'
        f'{SYNC_REPLICAS_LABEL}="{value}"}}'
    )


def _domain_alert_terms(profile: profiles.DomainProfile) -> list[str]:
    selector = _selector(profile)
    primary = f'cnpg_pg_replication_in_recovery{selector} == 0'
    standby = f'cnpg_pg_replication_in_recovery{selector} == 1'
    in_recovery = f'cnpg_pg_replication_in_recovery{selector}'

    up = f'up{selector}'
    up_healthy = f'{up} == 1'
    collector_up = f'cnpg_collector_up{selector}'
    collector_healthy = f'{collector_up} == 1'
    healthy_endpoint = (
        f'({up_healthy}) and on(job, instance) ({collector_healthy})'
    )
    streaming = f'cnpg_pg_replication_streaming_replicas{selector}'
    streaming_on_primary = (
        f'({streaming} and on(job, instance) ({primary}))'
    )
    streaming_two_on_primary = (
        f'(({streaming} == 2) and on(job, instance) ({primary}))'
    )
    sync_observed = _sync_selector(profile, 'observed')
    sync_on_primary = (
        f'(({sync_observed} >= 1) and on(job, instance) ({primary}))'
    )
    sync_on_standby = (
        f'(({sync_observed} >= 1) and on(job, instance) ({standby}))'
    )
    return [
        # Explicit absence/down checks avoid an empty vector looking healthy.
        f'absent({up})',
        f'absent({collector_up})',
        f'{up} == 0',
        f'{collector_up} == 0',
        f'count({up}) != 3',
        f'count({up_healthy}) != 3',
        f'absent({up_healthy})',
        f'count({collector_up}) != 3',
        f'count({collector_healthy}) != 3',
        f'absent({collector_healthy})',
        f'count({healthy_endpoint}) != 3',
        f'absent({healthy_endpoint})',
        # Exactly one primary and two standbys.
        f'count({in_recovery}) != 3',
        f'absent({in_recovery})',
        f'count({primary}) != 1',
        f'absent({primary})',
        f'count({standby}) != 2',
        f'absent({standby})',
        # Exactly two actual streaming replicas on the primary.
        f'absent({streaming})',
        f'count({streaming_on_primary}) != 1',
        f'absent({streaming_on_primary})',
        f'count({streaming_two_on_primary}) != 1',
        f'absent({streaming_two_on_primary})',
        # Observed synchronous replicas >= 1 on the primary and nowhere else.
        f'absent({sync_observed})',
        f'count({sync_on_primary}) < 1',
        f'absent({sync_on_primary})',
        f'count({sync_on_standby}) > 0',
    ]


def role_alert_rules() -> list[dict[str, Any]]:
    """One per-domain alert covering absence, scrape down and full topology."""
    rules: list[dict[str, Any]] = []
    for profile in _domain_profiles():
        expression = 'max(' + ' or '.join(_domain_alert_terms(profile)) + ')'
        rules.append({
            'alert': CNPG_ALERT_NAME,
            'expr': expression,
            'for': '1m',
            'labels': {
                'severity': 'critical',
                'domain': profile.domain,
                'job': job_name(profile.domain),
                'service': 'postgres',
                'condition': 'topology',
            },
            'annotations': {
                'summary': (
                    f'CNPG {profile.domain}: expected three healthy endpoints, '
                    'one primary, two standby, two streaming replicas and '
                    'observed synchronous replication on the primary'
                ),
            },
        })
    return rules


alert_rules = role_alert_rules
topology_alert_rules = role_alert_rules


def patch_rendered_monitoring(rendered: Any) -> dict[str, Any]:
    """Replace only the four reviewed legacy singleton jobs/probes in render."""
    if not isinstance(rendered, Mapping):
        raise CnpgMetricsError('rendered monitoring must be a mapping')
    result = copy.deepcopy(dict(rendered))
    prometheus = result.get('prometheus')
    if not isinstance(prometheus, Mapping) or not isinstance(
        prometheus.get('scrape_configs'), list,
    ):
        raise CnpgMetricsError('rendered monitoring lacks scrape_configs')
    config = result['prometheus']
    jobs = config['scrape_configs']
    if any(not isinstance(job, Mapping) or not isinstance(
        job.get('job_name'), str,
    ) for job in jobs):
        raise CnpgMetricsError('malformed rendered scrape job')

    expected_legacy: dict[str, tuple[str, str]] = {}
    for item in monitoring.POSTGRES_METRICS_SERVICES:
        legacy_job, service, database = item
        expected_legacy[legacy_job] = (service, database)
    if set(expected_legacy) != {job_name(profile.domain) for profile in _domain_profiles()}:
        raise CnpgMetricsError('legacy PostgreSQL monitoring mapping mismatch')

    replacements = {job['job_name']: job for job in scrape_jobs()}
    replaced: list[dict[str, Any]] = []
    found_legacy: set[str] = set()
    for job in jobs:
        name = job['job_name']
        if name not in replacements:
            replaced.append(job)
            continue
        if name in found_legacy:
            raise CnpgMetricsError('duplicate legacy PostgreSQL monitoring job')
        found_legacy.add(name)
        service, _database = expected_legacy[name]
        static = job.get('static_configs')
        if not isinstance(static, list) or len(static) != 1:
            raise CnpgMetricsError('unexpected legacy PostgreSQL job shape')
        target = (
            f'{service}.{monitoring.SERVICE_DOMAIN}:'
            f'{monitoring.POSTGRES_EXPORTER_PORT}'
        )
        if static[0].get('targets') != [target]:
            raise CnpgMetricsError('unexpected legacy PostgreSQL monitoring target')
        replaced.append(replacements[name])
    if found_legacy != set(expected_legacy):
        raise CnpgMetricsError('missing legacy PostgreSQL monitoring jobs')

    old_pg_targets = {
        f'{profile.domain}-postgres.{monitoring.SERVICE_DOMAIN}:5432'
        for profile in _domain_profiles()
    }
    data_jobs = [job for job in replaced if job['job_name'] == 'data-tcp']
    if len(data_jobs) != 1:
        raise CnpgMetricsError('missing legacy data-tcp probe job')
    data_job = data_jobs[0]
    static = data_job.get('static_configs')
    if not isinstance(static, list) or len(static) != 1 or not isinstance(
        static[0].get('targets'), list,
    ):
        raise CnpgMetricsError('unexpected legacy data-tcp probe shape')
    targets = list(static[0]['targets'])
    if not old_pg_targets <= set(targets):
        raise CnpgMetricsError('missing expected singleton PostgreSQL probe targets')
    redis_target = f'redis.{monitoring.SERVICE_DOMAIN}:6379'
    if redis_target not in targets:
        raise CnpgMetricsError('expected Redis TCP probe target is missing')
    static[0]['targets'] = [target for target in targets if target not in old_pg_targets]
    config['scrape_configs'] = replaced

    group = result.get('presence_alert_group')
    if not isinstance(group, Mapping) or not isinstance(group.get('rules'), list):
        raise CnpgMetricsError('rendered monitoring lacks presence alert group')
    rules = group['rules']
    removed = []
    for rule in rules:
        if not isinstance(rule, Mapping):
            raise CnpgMetricsError('malformed presence alert rule')
        labels = rule.get('labels')
        if not isinstance(labels, Mapping):
            raise CnpgMetricsError('malformed presence alert labels')
        if labels.get('job') == 'data-tcp' and labels.get('instance') in old_pg_targets:
            if rule.get('alert') != 'DependencyProbeMissing':
                raise CnpgMetricsError('unexpected presence alert shape')
            removed.append(rule)
    removed_ids = {id(rule) for rule in removed}
    removed_instances = {
        rule['labels']['instance'] for rule in removed
    }
    if len(removed) != 4 or removed_instances != old_pg_targets:
        raise CnpgMetricsError('missing expected singleton PostgreSQL presence rules')
    group['rules'] = [rule for rule in rules if id(rule) not in removed_ids]

    existing_ha = result.get('ha_alert_rules', [])
    if not isinstance(existing_ha, list):
        raise CnpgMetricsError('rendered monitoring ha_alert_rules is malformed')
    result['ha_alert_rules'] = [*copy.deepcopy(existing_ha), *role_alert_rules()]
    return result


def _validate_workloads_source(workloads: Any) -> dict[str, Any]:
    if not isinstance(workloads, Mapping):
        raise CnpgMetricsError('monitoring workloads must be a mapping')
    if (
        workloads.get('apiVersion') != 'v1'
        or workloads.get('kind') != 'List'
        or not isinstance(workloads.get('items'), list)
    ):
        raise CnpgMetricsError('monitoring workloads must be a v1 List')
    if len(workloads['items']) > 256:
        raise CnpgMetricsError('monitoring workloads list exceeds bound')
    result = copy.deepcopy(dict(workloads))
    if any(not isinstance(item, dict) or not isinstance(
        item.get('metadata'), dict,
    ) for item in result['items']):
        raise CnpgMetricsError('malformed monitoring workload object')
    return result


def _rule_block(rule: Mapping[str, Any]) -> str:
    return '\n'.join([
        f'      - alert: {rule["alert"]}',
        f'        expr: {rule["expr"]}',
        f'        for: {rule["for"]}',
        f'        labels: {json.dumps(rule["labels"])}',
        f'        annotations: {{summary: {json.dumps(rule["annotations"]["summary"])}}}',
    ])


def _legacy_postgres_alert_rules() -> list[dict[str, Any]]:
    rules = []
    for job_name_, _service_name, database in monitoring.POSTGRES_METRICS_SERVICES:
        rules.append({
            'alert': LEGACY_ALERT_NAME,
            'expr': (
                f'up{{job="{job_name_}"}} == 0 or absent(up{{job="{job_name_}"}}) '
                f'or pg_up{{job="{job_name_}"}} == 0 or absent(pg_up{{job="{job_name_}"}}) '
                f'or pg_exporter_last_scrape_error{{job="{job_name_}"}} == 1'
            ),
            'for': '2m',
            'labels': {
                'severity': 'critical',
                'job': job_name_,
                'service': 'postgres',
                'condition': 'scrape',
            },
            'annotations': {
                'summary': f'PostgreSQL metrics scrape failed for {database}',
            },
        })
    return rules


def _patch_workload_alerts(text: str) -> str:
    if not isinstance(text, str) or not text.strip():
        raise CnpgMetricsError('monitoring alerts text must be non-empty')
    result = text
    legacy_blocks = [_rule_block(rule) for rule in _legacy_postgres_alert_rules()]
    present = [block in result for block in legacy_blocks]
    if any(present) and not all(present):
        raise CnpgMetricsError('partial legacy PostgreSQL alert set')
    if all(present):
        for block in legacy_blocks:
            needle = '\n' + block
            if result.count(needle) != 1:
                raise CnpgMetricsError('unexpected duplicate legacy PostgreSQL alert')
            result = result.replace(needle, '', 1)
    if LEGACY_ALERT_NAME in result:
        raise CnpgMetricsError('legacy PostgreSQL alert rule remains after patch')
    if f'name: {CNPG_ALERT_GROUP}' in result:
        raise CnpgMetricsError('CNPG alert group already present')
    group = [
        f'  - name: {CNPG_ALERT_GROUP}',
        '    rules:',
        *(_rule_block(rule) for rule in role_alert_rules()),
    ]
    return result.rstrip() + '\n' + '\n'.join(group) + '\n'


def patch_rendered_workloads(workloads: Any, *, integrated: bool = False) -> dict[str, Any]:
    """Patch monitor workload List with narrow CA mounts and existing egress."""
    result = _validate_workloads_source(workloads)
    items = result['items']
    deployments = [
        item for item in items
        if item.get('kind') == 'Deployment'
        and item['metadata'].get('name') == PROMETHEUS_DEPLOYMENT
        and item['metadata'].get('namespace') == MONITOR_NAMESPACE
    ]
    if len(deployments) != 1:
        raise CnpgMetricsError('expected exact monitoring Deployment')
    deployment = deployments[0]
    try:
        pod_spec = deployment['spec']['template']['spec']
    except (KeyError, TypeError) as exc:
        raise CnpgMetricsError('malformed monitoring Deployment') from exc
    if not isinstance(pod_spec, dict):
        raise CnpgMetricsError('malformed monitoring pod spec')
    containers = pod_spec.get('containers')
    if (not isinstance(containers, list) or any(not isinstance(c, dict) for c in containers)
            or len(containers) != len(monitoring_workloads.IMAGES)
            or {c.get('name') for c in containers} != set(monitoring_workloads.IMAGES)):
        raise CnpgMetricsError('malformed monitoring containers')
    prometheus_containers = [
        container for container in containers
        if isinstance(container, dict)
        and container.get('name') == PROMETHEUS_CONTAINER
    ]
    if len(prometheus_containers) != 1:
        raise CnpgMetricsError('expected exact prometheus container')
    container = prometheus_containers[0]
    volume_mounts = container.get('volumeMounts')
    volumes = pod_spec.get('volumes')
    if not isinstance(volume_mounts, list) or not isinstance(volumes, list):
        raise CnpgMetricsError('malformed prometheus mounts or volumes')
    if len(volume_mounts) > 128 or len(volumes) > 128:
        raise CnpgMetricsError('prometheus mounts or volumes exceed bound')
    existing_mount_paths = set()
    for mount in volume_mounts:
        if not isinstance(mount, dict) or not isinstance(
            mount.get('mountPath'), str,
        ):
            raise CnpgMetricsError('malformed existing prometheus mount')
        existing_mount_paths.add(mount['mountPath'].rstrip('/') or '/')
    existing_volume_names = set()
    for volume in volumes:
        if not isinstance(volume, dict) or not isinstance(volume.get('name'), str):
            raise CnpgMetricsError('malformed existing pod volume')
        existing_volume_names.add(volume['name'])
    existing_configmaps = {
        item['metadata'].get('name')
        for item in items
        if item.get('kind') == 'ConfigMap'
        and item['metadata'].get('namespace') == MONITOR_NAMESPACE
    }
    existing_policies = {
        item['metadata'].get('name')
        for item in items
        if item.get('kind') == 'NetworkPolicy'
        and item['metadata'].get('namespace') == MONITOR_NAMESPACE
    }
    mgmt_mount_prefix = CA_MOUNT_ROOT.rstrip('/') + '/'
    if existing_mount_paths & {'/', CA_MOUNT_ROOT} or any(
        path.startswith(mgmt_mount_prefix) or mgmt_mount_prefix.startswith(path + '/')
        for path in existing_mount_paths
    ):
        raise CnpgMetricsError('conflicting existing CA mount path')

    for profile in _domain_profiles():
        name = ca_configmap_name(profile.domain)
        if name in existing_configmaps:
            raise CnpgMetricsError('conflicting existing CA ConfigMap')
        if _ca_volume_mount(profile)['mountPath'] in existing_mount_paths:
            raise CnpgMetricsError('conflicting existing CA mount path')
        if ca_volume_name(profile.domain) in existing_volume_names:
            raise CnpgMetricsError('conflicting existing CA volume')
        items.append(public_ca_configmap(profile))
        existing_configmaps.add(name)
        volume_mounts.append(_ca_volume_mount(profile))
        volumes.append(_ca_volume(profile))
        existing_volume_names.add(ca_volume_name(profile.domain))
        existing_mount_paths.add(ca_mount_path(profile.domain))

    egress = network.build_monitor_egress()
    if (
        not isinstance(egress, Mapping)
        or egress.get('apiVersion') != 'v1'
        or egress.get('kind') != 'List'
        or not isinstance(egress.get('items'), list)
    ):
        raise CnpgMetricsError('existing CNPG monitor egress policy is malformed')
    for policy in egress['items']:
        if not isinstance(policy, Mapping) or policy.get('kind') != 'NetworkPolicy':
            raise CnpgMetricsError('existing CNPG monitor egress policy is malformed')
        name = policy['metadata']['name']
        if name in existing_policies:
            raise CnpgMetricsError('conflicting existing monitor NetworkPolicy')
        items.append(copy.deepcopy(dict(policy)))
        existing_policies.add(name)

    prometheus_configmaps = [
        item for item in items
        if item.get('kind') == 'ConfigMap'
        and item['metadata'].get('name') == PROMETHEUS_CONFIGMAP
        and item['metadata'].get('namespace') == MONITOR_NAMESPACE
    ]
    if len(prometheus_configmaps) != 1:
        raise CnpgMetricsError('expected exact prometheus monitoring ConfigMap')
    if prometheus_configmaps:
        config_map = prometheus_configmaps[0]
        data = config_map.get('data')
        if not isinstance(data, dict) or 'alerts.yml' not in data:
            raise CnpgMetricsError('malformed prometheus monitoring ConfigMap')
        if integrated:
            try:
                cfg = json.loads(data['prometheus.yml'])
                actual = [j for j in cfg['scrape_configs'] if j['job_name'] in {x['job_name'] for x in scrape_jobs()}]
            except (TypeError, KeyError, ValueError) as exc:
                raise CnpgMetricsError('malformed staged CNPG prometheus config') from exc
            if actual != scrape_jobs() or LEGACY_ALERT_NAME in data['alerts.yml'] or data['alerts.yml'].count('alert: '+CNPG_ALERT_NAME) != 4:
                raise CnpgMetricsError('staged CNPG monitoring config mismatch')
            if any(f'{p.domain}-postgres.{monitoring.SERVICE_DOMAIN}:5432' in data['alerts.yml'] for p in _domain_profiles()):
                raise CnpgMetricsError('legacy PostgreSQL TCP presence alert remains')
        else:
            data['alerts.yml'] = _patch_workload_alerts(data['alerts.yml'])

    return result


patch_workloads = patch_rendered_workloads
patch_rendered_monitoring_workloads = patch_rendered_workloads
patch_monitoring_workloads = patch_rendered_workloads


def _validate_dashboard(dashboard: Any) -> dict[str, Any]:
    if not isinstance(dashboard, Mapping):
        raise CnpgMetricsError('dashboard must be a mapping')
    result = copy.deepcopy(dict(dashboard))
    panels = result.get('panels')
    if not isinstance(panels, list):
        raise CnpgMetricsError('dashboard lacks panels list')
    ids = []
    for panel in panels:
        if not isinstance(panel, dict) or not isinstance(panel.get('id'), int):
            raise CnpgMetricsError('malformed dashboard panel')
        if isinstance(panel.get('id'), bool):
            raise CnpgMetricsError('malformed dashboard panel id')
        ids.append(panel['id'])
        if not isinstance(panel.get('targets'), list):
            raise CnpgMetricsError('malformed dashboard panel targets')
    if len(ids) != len(set(ids)) or set(ids) != set(range(1,35)):
        raise CnpgMetricsError('unexpected services dashboard panel identity')
    panels_by_id = {panel['id']: panel for panel in panels}
    for panel_id, target_count in ({22: 1, 23: 2, 34: 1}).items():
        panel = panels_by_id.get(panel_id)
        if panel is None or len(panel['targets']) != target_count:
            raise CnpgMetricsError('unexpected PostgreSQL dashboard panel shape')
    if any(not isinstance(target, dict) for target in (
        *panels_by_id[22]['targets'],
        *panels_by_id[23]['targets'],
        *panels_by_id[34]['targets'],
    )):
        raise CnpgMetricsError('malformed PostgreSQL dashboard target')
    return result


def patch_services_dashboard(text: Any) -> Any:
    """Adapt only existing services dashboard panels 22/23/34 and lag/sync."""
    if isinstance(text, Mapping):
        dashboard = _validate_dashboard(text)
        as_text = False
    elif isinstance(text, str):
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError) as exc:
            raise CnpgMetricsError('dashboard is not valid JSON') from exc
        dashboard = _validate_dashboard(parsed)
        as_text = True
    else:
        raise CnpgMetricsError('dashboard must be JSON text or mapping')

    panels = {panel['id']: panel for panel in dashboard['panels']}
    jobs = 'postgres-auth|postgres-chat|postgres-media|postgres-calls'
    databases = 'auth_db|chat_db|media_db|calls_db'
    domains = 'auth|chat|media|calls'
    selector = f'job=~"{jobs}",datname=~"{databases}"'
    role_selector = f'job=~"{jobs}",domain=~"{domains}"'
    primary = f'cnpg_pg_replication_in_recovery{{job=~"{jobs}"}} == 0'

    panels[22]['targets'][0]['expr'] = (
        f'sum by (datname) (cnpg_vault_connections_numbackends{{{selector}}} '
        f'and on(job,instance) ({primary}))'
    )
    panels[22]['description'] = (
        'Только текущие primary четырёх кластеров CNPG PostgreSQL; '
        'агрегат cnpg_vault_connections_numbackends строится ограниченным '
        'запросом для фиксированной БД домена. Отсутствие метрики не равно нулю.'
    )
    for target, metric in zip(
        panels[23]['targets'],
        ('cnpg_pg_stat_database_xact_commit',
         'cnpg_pg_stat_database_xact_rollback'),
    ):
        target['expr'] = (
            f'sum by (datname) (rate({metric}{{{selector}}}[$__rate_interval]) '
            f'and on(job,instance) ({primary}))'
        )
    panels[23]['description'] = (
        'Только текущие primary четырёх кластеров CNPG PostgreSQL; '
        'реплики не удваивают статистику. Отсутствие данных не равно нулю.'
    )
    panels[34]['targets'][0]['expr'] = (
        f'cnpg_pg_replication_in_recovery{{{role_selector}}}'
    )
    panels[34]['targets'][0]['legendFormat'] = '{{job}}/{{instance}}'
    panels[34]['description'] = (
        'Нативная метрика cnpg_pg_replication_in_recovery: 0 = primary, '
        '1 = standby; группы по job/instance без нестабильных ordinal CNPG. '
        'Не подтверждает синхронность и величину задержки.'
    )

    if 35 in panels or 36 in panels:
        raise CnpgMetricsError('unexpected existing dashboard panel id 35/36')
    base_options = copy.deepcopy(panels[34].get('options', {}))
    panels_list = dashboard['panels']
    panels_list.append({
        'id': 35,
        'title': 'PostgreSQL: задержка репликации',
        'description': (
            'Заявленная официальной схемой CNPG 1.31 метрика '
            'cnpg_pg_replication_lag; живой scrape не проверен. '
            'Показывает задержку, но не доказывает синхронность.'
        ),
        'type': 'timeseries',
        'datasource': copy.deepcopy(panels[34].get('datasource', {
            'type': 'prometheus', 'uid': 'vault-prometheus',
        })),
        'gridPos': {'h': 8, 'w': 12, 'x': 12, 'y': 144},
        'targets': [{
            'expr': f'cnpg_pg_replication_lag{{{role_selector}}}',
            'refId': 'A',
            'legendFormat': '{{job}}/{{instance}}',
        }],
        'fieldConfig': {
            'defaults': {'unit': 's'},
            'overrides': [],
        },
        'options': base_options,
    })
    panels_list.append({
        'id': 36,
        'title': 'PostgreSQL: синхронные реплики',
        'description': (
            'Заявленная официальной схемой CNPG 1.31 метрика '
            'cnpg_collector_sync_replicas с меткой value=expected|observed; '
            'живой scrape не проверен и синхронность не подтверждена.'
        ),
        'type': 'timeseries',
        'datasource': copy.deepcopy(panels[34].get('datasource', {
            'type': 'prometheus', 'uid': 'vault-prometheus',
        })),
        'gridPos': {'h': 8, 'w': 12, 'x': 0, 'y': 152},
        'targets': [{
            'expr': (
                f'{SYNC_REPLICAS_METRIC}{{{role_selector},'
                'value=~"expected|observed"}'
            ),
            'refId': 'A',
            'legendFormat': '{{job}}/{{instance}}/{{value}}',
        }],
        'fieldConfig': {
            'defaults': {'unit': 'short'},
            'overrides': [],
        },
        'options': copy.deepcopy(base_options),
    })

    if as_text:
        return json.dumps(dashboard, ensure_ascii=False, indent=2) + '\n'
    return dashboard


__all__ = [
    'ACTIVATION_PERFORMED',
    'APP_DATNAME_METRICS',
    'BODY_SIZE_LIMIT',
    'CA_CONFIGMAP_SUFFIX',
    'CA_KEY',
    'CA_LIFECYCLE_PENDING',
    'CA_MOUNT_ROOT',
    'CLUSTER_LABEL',
    'CNPG_ALERT_GROUP',
    'CNPG_ALERT_NAME',
    'CNPG_LABEL_KEEP_REGEX',
    'CNPG_METRIC_KEEP_REGEX',
    'CNPG_METRIC_NAMES',
    'CNPGMetricsError',
    'CnpgMetricsError',
    'CUSTOM_QUERY_NAME',
    'CUSTOM_QUERY_TARGET_DATABASE',
    'DOMAIN_PROFILES',
    'DOMAINS',
    'DRAFT_STATUS',
    'METRICS_PORT',
    'METRIC_NAMES',
    'MONITOR_NAMESPACE',
    'PENDING_ACCEPTANCE',
    'QUERY_CONFIGMAP_SUFFIX',
    'QUERY_KEY',
    'ROLLOUT_PENDING',
    'SAMPLE_LIMIT',
    'SERVICE_PORT_NAME',
    'SERVICE_SUFFIX',
    'SYNC_REPLICAS_LABEL',
    'SYNC_REPLICAS_METRIC',
    'SYNC_REPLICAS_VALUES',
    'TARGET_LIMIT',
    'alert_rules',
    'build_ca_configmaps',
    'build_cluster_manifests',
    'build_manifests',
    'build_monitor_egress',
    'build_monitored_manifests',
    'build_native_manifests',
    'build_plan',
    'ca_cert_path',
    'ca_configmap_name',
    'ca_configmaps',
    'ca_mount_path',
    'ca_volume_name',
    'configure_clusters',
    'custom_query_configmap',
    'custom_query_configmaps',
    'custom_query_document',
    'enable_monitoring',
    'enable_native_monitoring',
    'job_name',
    'metrics_service',
    'metrics_services',
    'patch_monitoring_workloads',
    'patch_rendered_monitoring',
    'patch_rendered_monitoring_workloads',
    'patch_rendered_workloads',
    'patch_services_dashboard',
    'patch_workloads',
    'public_ca_configmap',
    'query_configmap_name',
    'role_alert_rules',
    'scrape_jobs',
    'service_fqdn',
    'service_name',
    'topology_alert_rules',
    'updated_clusters',
]
