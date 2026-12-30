"""Pure k3s monitoring renderer for planning; no I/O, shell or credentials.

``render(settings, public_ip, *, ha=False)`` accepts the validated mapping
produced by ``config.settings()``, a public IPv4 address and an explicit
keyword-only opt-in HA profile flag.  The default standalone profile is
unchanged.  With ``ha=True`` the ``nats`` job selects only the dedicated
headless ``nats-ha-metrics`` DNS A target list and adds the HA target-count
alert; no environment variable or other untrusted input selects the profile.

It returns a JSON-compatible mapping containing the proposed Prometheus
configuration, the presence alert group to append alongside
``deployments/monitoring/alerts.yml``, and base Alertmanager/Grafana
configuration that preserves the existing loopback webhook and datasource
endpoints.  It does not read or write files, collect credentials, or create
Kubernetes manifests or exposed services.
"""
from __future__ import annotations

from collections.abc import Mapping
import ipaddress
import json
from typing import Any

NAMESPACE = 'vault-chat'
SERVICE_DOMAIN = f'{NAMESPACE}.svc.cluster.local'
# The planned Gateway Deployment must retain at least this many ready replicas;
# DNS SD discovers every ready endpoint behind the headless Service.
GATEWAY_MIN_REPLICAS = 3
# Opt-in HA monitoring profile: discovery must select only the dedicated
# headless per-broker Service, never the standalone Service or a combined list.
NATS_HA_METRICS_SERVICE = 'nats-ha-metrics'
NATS_HA_MIN_TARGETS = 3
NATS_HA_TARGETS_ALERT = {
    'alert': 'NATSHAHealthyTargetsLow',
    'expr': (
        '(count((up{job="nats"} == 1) and on(instance) '
         '(gnatsd_healthz_js_enabled_only_status_value{job="nats",value="ok"} == 1)) '
         f'or vector(0)) < {NATS_HA_MIN_TARGETS}'
    ),
    'for': '2m',
    'labels': {
        'severity': 'critical',
        'job': 'nats',
        'service': 'nats',
        'condition': 'ha_targets',
        'profile': 'ha',
    },
    'annotations': {
        'summary': 'Fewer than three healthy NATS HA targets are discovered',
    },
}
PORT_KEYS = ('PROMETHEUS_PORT', 'ALERTMANAGER_PORT', 'GRAFANA_PORT',
             'NODE_EXPORTER_PORT', 'BLACKBOX_PORT', 'ALERT_JOURNAL_PORT')
LOCAL_JOBS = (
    ('node', 'NODE_EXPORTER_PORT'),
    ('alertmanager', 'ALERTMANAGER_PORT'),
    ('grafana', 'GRAFANA_PORT'),
    ('blackbox', 'BLACKBOX_PORT'),
    ('prometheus', 'PROMETHEUS_PORT'),
)
METRICS_SERVICES = (
    ('auth', 'auth-metrics', 9100),
    ('chat', 'chat-metrics', 9100),
    ('media', 'media-metrics', 9100),
    ('gateway', 'gateway-metrics', 9100),
    ('calls', 'calls-metrics', 50056),
    ('nats', 'nats-metrics', 7777),
    ('redis', 'redis-metrics', 9121),
    ('minio', 'minio', 9000),
)
# Native exporter allowlist: server aggregates only, never per-account,
# per-stream or per-consumer series.  Names are exact; Prometheus keeps only
# these families before dropping nonessential labels (account/stream names
# and metadata) that could carry user identifiers.
NATS_METRIC_NAMES = (
    'gnatsd_varz_connections',
    'gnatsd_varz_in_msgs',
    'gnatsd_varz_out_msgs',
    'gnatsd_varz_mem',
    'gnatsd_healthz_js_enabled_only_status_value',
    'jetstream_server_total_messages',
    'jetstream_server_total_message_bytes',
    'jetstream_server_total_consumers',
    'jetstream_server_total_streams',
    'jetstream_server_max_memory',
    'jetstream_server_max_storage',
    'jetstream_server_jetstream_disabled',
)
# Keep only the known target identity and the health status value. Never
# retain arbitrary labels introduced by a future exporter release.
NATS_METRIC_KEEP_REGEX = '^(?:' + '|'.join(NATS_METRIC_NAMES) + ')$'
NATS_LABEL_KEEP_REGEX = '^(?:__name__|job|instance|service|value)$'
# Redis native exporter aggregate families only. Never retain per-key,
# per-command or per-client labels that could carry application data.
REDIS_METRIC_NAMES = (
    'redis_up',
    'redis_memory_used_bytes',
    'redis_memory_max_bytes',
    'redis_connected_clients',
    'redis_evicted_keys_total',
    'redis_keyspace_hits_total',
    'redis_keyspace_misses_total',
)
REDIS_METRIC_KEEP_REGEX = '^(?:' + '|'.join(REDIS_METRIC_NAMES) + ')$'
REDIS_LABEL_KEEP_REGEX = '^(?:__name__|job|instance|service)$'
# MinIO native cluster metrics: exact server-aggregate allowlist only.  Keep
# no per-bucket, per-object, path or server labels; panels aggregate on the
# stable job/service identity and reject duplicate series.
MINIO_METRICS_PATH = '/minio/v2/metrics/cluster'
MINIO_CREDENTIALS_FILE = '/run/secrets/minio-metrics/token'
MINIO_METRIC_NAMES = (
    'minio_cluster_capacity_usable_free_bytes',
    'minio_cluster_capacity_usable_total_bytes',
    'minio_cluster_drive_online_total',
    'minio_cluster_drive_offline_total',
    'minio_cluster_health_status',
    'minio_cluster_nodes_online_total',
    'minio_cluster_nodes_offline_total',
)
MINIO_METRIC_KEEP_REGEX = '^(?:' + '|'.join(MINIO_METRIC_NAMES) + ')$'
MINIO_LABEL_KEEP_REGEX = '^(?:__name__|job|instance|service)$'
# PostgreSQL native exporter allowlist: only the pinned exporter's database
# health and aggregate pg_stat_database families.  The sidecars disable the
# statement, activity and settings collectors, and Prometheus must still drop
# every other family and every per-object label.
POSTGRES_METRIC_NAMES = (
    'pg_up',
    'pg_exporter_last_scrape_error',
    'pg_replication_is_replica',
    'pg_stat_database_blks_hit',
    'pg_stat_database_blks_read',
    'pg_stat_database_deadlocks',
    'pg_stat_database_numbackends',
    'pg_stat_database_xact_commit',
    'pg_stat_database_xact_rollback',
)
POSTGRES_METRIC_KEEP_REGEX = '^(?:' + '|'.join(POSTGRES_METRIC_NAMES) + ')$'
# datname is retained deliberately: dropping it merges the pg_stat_database
# rows of the service database and `postgres` into duplicate series.
POSTGRES_LABEL_KEEP_REGEX = '^(?:__name__|job|instance|service|datname)$'
POSTGRES_EXPORTER_PORT = 9187
POSTGRES_METRICS_SERVICES = (
    ('postgres-auth', 'auth-postgres-metrics', 'auth_db'),
    ('postgres-chat', 'chat-postgres-metrics', 'chat_db'),
    ('postgres-media', 'media-postgres-metrics', 'media_db'),
    ('postgres-calls', 'calls-postgres-metrics', 'calls_db'),
)
MINIO_READY_URL = f'http://minio.{SERVICE_DOMAIN}:9000/minio/health/ready'
DATA_TCP_TARGETS = (
    f'redis.{SERVICE_DOMAIN}:6379',
    f'auth-postgres.{SERVICE_DOMAIN}:5432',
    f'chat-postgres.{SERVICE_DOMAIN}:5432',
    f'media-postgres.{SERVICE_DOMAIN}:5432',
    f'calls-postgres.{SERVICE_DOMAIN}:5432',
)


def _postgres_datname_keep_regex(database: str) -> str:
    """Keep only pg_up/scrape_error and the fixed database plus postgres."""
    return (
        '^(?:pg_up|pg_exporter_last_scrape_error|pg_replication_is_replica);$'
        '|^pg_stat_database_(?:blks_hit|blks_read|deadlocks|numbackends|'
        f'xact_commit|xact_rollback);(?:{database}|postgres)$'
    )


def _validated_ports(settings: Mapping[str, Any]) -> dict[str, int]:
    if not isinstance(settings, Mapping):
        raise ValueError('settings must be a mapping')
    ports = {}
    for key in PORT_KEYS:
        if key not in settings:
            raise ValueError(f'Missing monitoring port setting: {key}')
        value = settings[key]
        if isinstance(value, bool) or not isinstance(value, int) or not 1024 <= value <= 65535:
            raise ValueError(f'{key} must be an integer between 1024 and 65535')
        ports[key] = value
    if len(set(ports.values())) != len(ports):
        raise ValueError('Monitoring ports must be distinct')
    return ports


def _validated_public_ip(public_ip: Any) -> str:
    if not isinstance(public_ip, str):
        raise ValueError('PUBLIC_IP must be an IPv4 address')
    try:
        return str(ipaddress.IPv4Address(public_ip))
    except ipaddress.AddressValueError as exc:
        raise ValueError('PUBLIC_IP must be an IPv4 address') from exc


def render(
    settings: Mapping[str, Any],
    public_ip: str,
    *,
    ha: Any = False,
) -> dict[str, Any]:
    """Render proposed k3s monitoring data from validated settings and PUBLIC_IP.

    ``ha`` is an explicit, validated boolean opt-in.  The default keeps the
    standalone profile and its existing output unchanged.
    """
    if not isinstance(ha, bool):
        raise ValueError('ha must be a boolean')
    ports = _validated_ports(settings)
    ip = _validated_public_ip(public_ip)
    jobs = []
    for job_name, service_name, port in METRICS_SERVICES:
        job: dict[str, Any] = {
            'job_name': job_name,
            'sample_limit': 15000,
            'body_size_limit': '8MB',
        }
        if job_name in ('gateway', 'nats'):
            # DNS SD resolves the Service A records. When the optional push
            # overlay (and therefore nats-metrics) is absent there are zero
            # targets, not a static target that would report up=0.  The
            # explicit HA profile selects only nats-ha-metrics, never a
            # combined list with nats-metrics.
            dns_service = service_name
            if job_name == 'nats' and ha:
                dns_service = NATS_HA_METRICS_SERVICE
            job['dns_sd_configs'] = [{
                'names': [f'{dns_service}.{SERVICE_DOMAIN}'],
                'type': 'A',
                'port': port,
                'refresh_interval': '15s',
            }]
            job['relabel_configs'] = [{
                'target_label': 'service',
                'replacement': job_name,
            }]
        else:
            job['static_configs'] = [{
                'targets': [f'{service_name}.{SERVICE_DOMAIN}:{port}'],
                'labels': {'service': job_name},
            }]
        if job_name == 'nats':
            job['metric_relabel_configs'] = [
                {
                    'source_labels': ['__name__'],
                    'regex': NATS_METRIC_KEEP_REGEX,
                    'action': 'keep',
                },
                {
                    'regex': NATS_LABEL_KEEP_REGEX,
                    'action': 'labelkeep',
                },
            ]
        elif job_name == 'redis':
            job['metric_relabel_configs'] = [
                {
                    'source_labels': ['__name__'],
                    'regex': REDIS_METRIC_KEEP_REGEX,
                    'action': 'keep',
                },
                {
                    'regex': REDIS_LABEL_KEEP_REGEX,
                    'action': 'labelkeep',
                },
            ]
        elif job_name == 'minio':
            job['metrics_path'] = MINIO_METRICS_PATH
            job['authorization'] = {
                'type': 'Bearer',
                'credentials_file': MINIO_CREDENTIALS_FILE,
            }
            job['metric_relabel_configs'] = [
                {
                    'source_labels': ['__name__'],
                    'regex': MINIO_METRIC_KEEP_REGEX,
                    'action': 'keep',
                },
                {
                    'regex': MINIO_LABEL_KEEP_REGEX,
                    'action': 'labelkeep',
                },
            ]
        jobs.append(job)
    for job_name, service_name, database in POSTGRES_METRICS_SERVICES:
        jobs.append({
            'job_name': job_name,
            'sample_limit': 15000,
            'body_size_limit': '8MB',
            'static_configs': [{
                'targets': [
                    f'{service_name}.{SERVICE_DOMAIN}:{POSTGRES_EXPORTER_PORT}'
                ],
                'labels': {'service': 'postgres'},
            }],
            'metric_relabel_configs': [
                {
                    'source_labels': ['__name__'],
                    'regex': POSTGRES_METRIC_KEEP_REGEX,
                    'action': 'keep',
                },
                {
                    'source_labels': ['__name__', 'datname'],
                    'separator': ';',
                    'regex': _postgres_datname_keep_regex(database),
                    'action': 'keep',
                },
                {
                    'regex': POSTGRES_LABEL_KEEP_REGEX,
                    'action': 'labelkeep',
                },
            ],
        })
    for job_name, key in LOCAL_JOBS:
        jobs.append({
            'job_name': job_name,
            'sample_limit': 15000,
            'body_size_limit': '8MB',
            'static_configs': [{
                'targets': [f'127.0.0.1:{ports[key]}'],
                'labels': {'service': job_name},
            }],
        })

    gateway_ready = f'https://{ip}/ready'
    probes = [
        ('gateway-ready', gateway_ready),
        ('storage-ready', MINIO_READY_URL),
    ]
    probes.extend(('data-tcp', target) for target in DATA_TCP_TARGETS)
    for job_name, module, targets in (
        ('gateway-ready', 'https_ready', [gateway_ready]),
        ('storage-ready', 'http_ready', [MINIO_READY_URL]),
        ('data-tcp', 'tcp', list(DATA_TCP_TARGETS)),
    ):
        jobs.append({
            'job_name': job_name,
            'metrics_path': '/probe',
            'params': {'module': [module]},
            'static_configs': [{'targets': targets}],
            'relabel_configs': [
                {'source_labels': ['__address__'], 'target_label': '__param_target'},
                {'source_labels': ['__param_target'], 'target_label': 'instance'},
                {'target_label': '__address__',
                 'replacement': f'127.0.0.1:{ports["BLACKBOX_PORT"]}'},
            ],
        })

    prometheus = {
        'global': {
            'scrape_interval': '15s',
            'scrape_timeout': '7s',
            'evaluation_interval': '15s',
        },
        'rule_files': ['/etc/prometheus/alerts.yml'],
        'alerting': {
            'alertmanagers': [{
                'static_configs': [{
                    'targets': [f'127.0.0.1:{ports["ALERTMANAGER_PORT"]}'],
                }],
            }],
        },
        'scrape_configs': jobs,
    }

    presence_rules = []
    seen_labels = set()
    for job_name, target in probes:
        labels = {'severity': 'critical', 'job': job_name, 'instance': target}
        label_key = tuple(sorted(labels.items()))
        if label_key in seen_labels:
            raise ValueError(f'Duplicate presence alert labels for {job_name} {target}')
        seen_labels.add(label_key)
        expression = (
            f'absent(probe_success{{job={json.dumps(job_name)},'
            f'instance={json.dumps(target)}}})'
        )
        presence_rules.append({
            'alert': 'DependencyProbeMissing',
            'expr': expression,
            'for': '5m',
            'labels': labels,
            'annotations': {'summary': f'No probe series for {target}'},
        })
    presence_alert_group = {
        'name': 'vault-chat-probe-presence',
        'rules': presence_rules,
    }

    alertmanager = {
        'route': {
            'receiver': 'notifications',
            'group_by': ['alertname', 'job', 'service'],
            'group_wait': '10s',
            'group_interval': '30s',
            'repeat_interval': '4h',
        },
        'receivers': [{
            'name': 'notifications',
            'webhook_configs': [{
                'url': f'http://127.0.0.1:{ports["ALERT_JOURNAL_PORT"]}/alerts',
                'send_resolved': True,
                'max_alerts': 50,
            }],
        }],
    }
    datasources = {
        'apiVersion': 1,
        'datasources': [
            {
                'name': 'Prometheus',
                'uid': 'vault-prometheus',
                'type': 'prometheus',
                'access': 'proxy',
                'url': f'http://127.0.0.1:{ports["PROMETHEUS_PORT"]}',
                'isDefault': True,
                'editable': False,
            },
            {
                'name': 'Alertmanager',
                'uid': 'vault-alertmanager',
                'type': 'alertmanager',
                'access': 'proxy',
                'url': f'http://127.0.0.1:{ports["ALERTMANAGER_PORT"]}',
                'jsonData': {'implementation': 'prometheus'},
                'editable': False,
            },
        ],
    }
    result: dict[str, Any] = {
        'prometheus': prometheus,
        'presence_alert_group': presence_alert_group,
        'alertmanager': alertmanager,
        'datasources': datasources,
    }
    if ha:
        # HA-only rule: fewer than three healthy targets, including when DNS
        # discovery yields zero series.  Keep the default result shape intact.
        result['ha_alert_rules'] = [{
            **NATS_HA_TARGETS_ALERT,
            'labels': dict(NATS_HA_TARGETS_ALERT['labels']),
        }]
    return result
