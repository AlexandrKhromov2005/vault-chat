"""Pure k3s monitoring workload renderer; no I/O, shell or credentials.

``render(settings, public_ip, config_texts, secret_refs, ..., ha=False)``
builds a Kubernetes JSON ``List`` for the planned
``vault-chat-monitoring`` namespace from:

* validated monitoring settings (the same loopback ports used by ``k3s.py``),
* a public IPv4 address,
* supplied in-memory configuration/asset texts,
* a Grafana secret reference with optional Telegram receiver metadata, and
* an explicit validated ``ha`` boolean profile flag (default standalone).

It reads no files, secrets or environment variables, writes no files, logs
nothing, and performs no deployment or cutover.  The Grafana password and
optional Telegram bot token are referenced only; their values never enter the
returned manifests.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import ipaddress
import json
import re
from typing import Any

from scripts.monitoring import haproxy_native as _haproxy_native
from scripts.monitoring import k3s as _k3s

NAMESPACE = 'vault-chat-monitoring'
APP_LABEL = 'monitoring'
APP_NAMESPACE = 'vault-chat'
APP_NAMESPACE_LABEL = {'kubernetes.io/metadata.name': APP_NAMESPACE}

IMAGES = {
    'prometheus': 'prom/prometheus@sha256:fa3302279710be2f21a8301ec17a8b4f2301fd829bd113839b3b6b02b6f191a2',
    'alertmanager': 'prom/alertmanager@sha256:e9733bafb1bdef9b00e25a21f8f99dc26a22224bf16641ad754d1649f4c3357a',
    'grafana': 'grafana/grafana:13.2.4@sha256:dbbc38ea21103cefb50396340cd88afec779c7e070b0a7bf5a75b4ce46651d3f',
    'node-exporter': 'prom/node-exporter@sha256:1b4e4438faca4dd7e001dd445d161a4a2091b0fededa84093b3a8dfeae1f1be0',
    'blackbox': 'prom/blackbox-exporter@sha256:ea1c7aa3ef3f307cd03e85f34abb604478ccb90b567fc690da0cd9776da76b13',
    'alert-journal': 'python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e',
}

CONTAINER_UIDS = {
    'prometheus': (65534, 65534),
    'alertmanager': (65534, 65534),
    'grafana': (472, 472),
    'node-exporter': (65534, 65534),
    'blackbox': (65534, 65534),
    'alert-journal': (65534, 65534),
}

# At or below deployments/docker-compose.monitoring.yml mem_limit values:
# prometheus 256m, alertmanager 96m, node-exporter 64m, blackbox 64m,
# grafana 384m; alert receiver has an explicit 32Mi budget.
RESOURCES = {
    'prometheus': {
        'requests': {'cpu': '100m', 'memory': '128Mi'},
        'limits': {'cpu': '500m', 'memory': '256Mi'},
    },
    'alertmanager': {
        'requests': {'cpu': '25m', 'memory': '32Mi'},
        'limits': {'cpu': '250m', 'memory': '96Mi'},
    },
    'grafana': {
        'requests': {'cpu': '100m', 'memory': '128Mi'},
        'limits': {'cpu': '500m', 'memory': '384Mi'},
    },
    'node-exporter': {
        'requests': {'cpu': '25m', 'memory': '32Mi'},
        'limits': {'cpu': '100m', 'memory': '64Mi'},
    },
    'blackbox': {
        'requests': {'cpu': '25m', 'memory': '24Mi'},
        'limits': {'cpu': '100m', 'memory': '64Mi'},
    },
    'alert-journal': {
        'requests': {'cpu': '10m', 'memory': '16Mi'},
        'limits': {'cpu': '100m', 'memory': '32Mi'},
    },
}

REQUIRED_CONFIG_KEYS = (
    'alerts.yml',
    'blackbox.yml',
    'consoles/index.html',
    'consoles/operations.html',
    'consoles/realtime.html',
    'consoles/services.html',
    'user/dashboards.css',
    'user/dashboards.js',
    'grafana/provisioning/dashboards/default.yml',
    'grafana/dashboards/overview.json',
    'grafana/dashboards/operations.json',
    'grafana/dashboards/realtime.json',
    'grafana/dashboards/services.json',
    'alerts.py',
)
CONFIG_KEY_ALIASES = {
    'index.html': 'consoles/index.html',
    'operations.html': 'consoles/operations.html',
    'realtime.html': 'consoles/realtime.html',
    'services.html': 'consoles/services.html',
    'dashboards.css': 'user/dashboards.css',
    'dashboards.js': 'user/dashboards.js',
    'dashboards/default.yml': 'grafana/provisioning/dashboards/default.yml',
    'provisioning/dashboards/default.yml': 'grafana/provisioning/dashboards/default.yml',
    'default.yml': 'grafana/provisioning/dashboards/default.yml',
    'dashboards/overview.json': 'grafana/dashboards/overview.json',
    'dashboards/operations.json': 'grafana/dashboards/operations.json',
    'dashboards/realtime.json': 'grafana/dashboards/realtime.json',
    'dashboards/services.json': 'grafana/dashboards/services.json',
    'overview.json': 'grafana/dashboards/overview.json',
    'operations.json': 'grafana/dashboards/operations.json',
    'realtime.json': 'grafana/dashboards/realtime.json',
    'services.json': 'grafana/dashboards/services.json',
}

CONFIG_MAP_PROMETHEUS = 'vault-monitoring-prometheus'
CONFIG_MAP_GRAFANA = 'vault-monitoring-grafana'
CONFIG_MAP_ALERTMANAGER = 'vault-monitoring-alertmanager'
CONFIG_MAP_BLACKBOX = 'vault-monitoring-blackbox'
CONFIG_MAP_ALERT_JOURNAL = 'vault-monitoring-alert-journal'
PVC_PROMETHEUS = 'vault-monitoring-prometheus-data'
PVC_GRAFANA = 'vault-monitoring-grafana-data'
PVC_ALERTMANAGER = 'vault-monitoring-alertmanager-data'
DEPLOYMENT_NAME = 'vault-monitoring'
MINIO_METRICS_SECRET = 'vault-minio-metrics-token'
MINIO_METRICS_KEY = 'token'
MINIO_METRICS_MOUNT = '/run/secrets/minio-metrics'

EGRESS_TCP_TARGETS = (
    ('auth', 9100),
    ('chat', 9100),
    ('media', 9100),
    ('gateway', 9100),
    ('calls', 50056),
    ('nats', 7777),
    ('redis', 9121),
    ('minio', 9000),
    ('redis', 6379),
    ('auth-postgres', 5432),
    ('chat-postgres', 5432),
    ('media-postgres', 5432),
    ('calls-postgres', 5432),
    ('auth-postgres', 9187),
    ('chat-postgres', 9187),
    ('media-postgres', 9187),
    ('calls-postgres', 9187),
)

_SECRET_NAME_RE = re.compile(
    r'^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$'
)
_SECRET_KEY_RE = re.compile(r'^[-._a-zA-Z0-9]+$')
_CONFIG_MAP_KEY_RE = re.compile(r'^[A-Za-z0-9._-]+$')


def _config_map_key(value: Any, label: str = 'ConfigMap key') -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 253
        or value in {'.', '..'}
        or not _CONFIG_MAP_KEY_RE.fullmatch(value)
    ):
        raise ValueError(f'Unsafe {label}: {value!r}')
    return value


def _mount_item_path(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value in {'.', '..'}
        or not _CONFIG_MAP_KEY_RE.fullmatch(value)
    ):
        raise ValueError(f'Unsafe ConfigMap volume item path: {value!r}')
    return value


def _normalize_config_key(key: Any) -> str | None:
    if not isinstance(key, str) or not key:
        raise ValueError('Monitoring config keys must be non-empty strings')
    if any(ord(character) < 32 or ord(character) == 127 for character in key):
        raise ValueError('Monitoring config keys must not contain control characters')
    normalized = key.replace('\\', '/')
    if any(part == '..' for part in normalized.split('/')):
        raise ValueError(f'Unsafe monitoring config path: {key}')
    while normalized.startswith('./'):
        normalized = normalized[2:]
    for marker in ('deployments/monitoring/', 'scripts/monitoring/'):
        index = normalized.rfind(marker)
        if index != -1:
            normalized = normalized[index + len(marker):]
            break
    if normalized in REQUIRED_CONFIG_KEYS:
        return normalized
    if normalized in CONFIG_KEY_ALIASES:
        return CONFIG_KEY_ALIASES[normalized]
    basename = normalized.rsplit('/', 1)[-1]
    if '/' not in normalized and basename in CONFIG_KEY_ALIASES:
        return CONFIG_KEY_ALIASES[basename]
    return None


def _validated_config_texts(config_texts: Mapping[str, Any]) -> dict[str, str]:
    if not isinstance(config_texts, Mapping):
        raise ValueError('config texts must be a mapping')
    normalized: dict[str, str] = {}
    for key, value in config_texts.items():
        canonical = _normalize_config_key(key)
        if canonical is None:
            raise ValueError(f'Unknown monitoring config key: {key}')
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f'Monitoring config {canonical} must be a non-empty string')
        if canonical in normalized:
            raise ValueError(f'Duplicate monitoring config: {canonical}')
        normalized[canonical] = value
    missing = [key for key in REQUIRED_CONFIG_KEYS if key not in normalized]
    if missing:
        raise ValueError('Missing monitoring config: ' + ', '.join(missing))
    return normalized


def _secret_name(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 253 or not _SECRET_NAME_RE.match(value):
        raise ValueError(f'{label} must be a valid Kubernetes Secret name')
    return value


def _secret_key(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 253 or not _SECRET_KEY_RE.match(value):
        raise ValueError(f'{label} must be a valid Kubernetes Secret key')
    return value


def _first_present(mapping: Mapping[str, Any], names: Sequence[str]) -> Any:
    found = [mapping[name] for name in names if name in mapping]
    if not found:
        return None
    first = found[0]
    if any(item != first for item in found[1:]):
        raise ValueError('Conflicting secret reference fields')
    return first


def _ref_from_mapping(mapping: Any, label: str) -> dict[str, str]:
    if not isinstance(mapping, Mapping):
        raise ValueError(f'{label} must be a mapping')
    name = _first_present(mapping, ('name', 'secretName', 'secret_name'))
    key = _first_present(mapping, ('key', 'secretKey', 'secret_key'))
    if name is None or key is None:
        raise ValueError(f'{label} requires a name and key')
    return {
        'name': _secret_name(name, f'{label} name'),
        'key': _secret_key(key, f'{label} key'),
    }


def _validated_chat_id(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError('Telegram chat_id must be an integer')
    if value == 0 or not -(2 ** 63) <= value < 2 ** 63:
        raise ValueError('Telegram chat_id is out of range')
    return value


def _telegram_token_ref(
    value: Any,
    fallback_name: str | None,
) -> dict[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError('Telegram token secret reference must be a mapping')
    name = _first_present(value, ('name', 'secretName', 'secret_name', 'token_name', 'secret'))
    key = _first_present(value, ('key', 'secretKey', 'secret_key', 'token_key'))
    if name is None:
        name = fallback_name
    if name is None or key is None:
        raise ValueError('Telegram token secret reference requires a name and key')
    return {
        'name': _secret_name(name, 'Telegram token secret name'),
        'key': _secret_key(key, 'Telegram token secret key'),
    }


def _normalize_secret_refs(
    secret_refs: Any,
    telegram: Any,
    telegram_chat_id: Any,
    grafana_secret: Any,
    telegram_secret: Any,
) -> tuple[dict[str, str], dict[str, Any] | None]:
    if secret_refs is None and grafana_secret is not None:
        secret_refs = grafana_secret
    if secret_refs is None:
        raise ValueError('A Grafana secret reference is required')
    if not isinstance(secret_refs, Mapping):
        raise ValueError('secret_refs must be a mapping')

    top_name = _first_present(secret_refs, ('name', 'secretName', 'secret_name'))
    if top_name is not None:
        top_name = _secret_name(top_name, 'Secret name')

    grafana_value = _first_present(
        secret_refs,
        ('grafana', 'grafana_admin_password', 'grafana_secret', 'grafana_admin_password_secret'),
    )
    if grafana_value is not None:
        grafana_ref = _ref_from_mapping(grafana_value, 'Grafana secret')
    else:
        grafana_key = _first_present(
            secret_refs,
            ('grafana_key', 'grafana_admin_password_key', 'grafana_secret_key',
             'key', 'secretKey', 'secret_key'),
        )
        if top_name is None or grafana_key is None:
            raise ValueError('Grafana secret reference requires a name and key')
        grafana_ref = {
            'name': top_name,
            'key': _secret_key(grafana_key, 'Grafana secret key'),
        }

    if telegram is not None and telegram_secret is not None:
        raise ValueError('Specify Telegram receiver metadata once')

    telegram_source: Any = None
    if telegram is not None:
        telegram_source = telegram
    elif telegram_secret is not None:
        telegram_source = {'token': telegram_secret}
    elif 'telegram' in secret_refs and secret_refs['telegram'] is not None:
        telegram_source = secret_refs['telegram']
    else:
        flat_present = any(
            key in secret_refs
            for key in (
                'telegram_token',
                'telegram_token_key',
                'telegram_token_name',
                'telegram_token_secret',
                'telegram_token_ref',
                'telegram_chat_id',
                'chat_id',
            )
        )
        if flat_present:
            token_value: Any = None
            for key in ('telegram_token_secret', 'telegram_token_ref'):
                if key in secret_refs:
                    token_value = secret_refs[key]
                    break
            if token_value is None and isinstance(secret_refs.get('telegram_token'), Mapping):
                token_value = secret_refs['telegram_token']
            if token_value is None:
                token_key = _first_present(secret_refs, ('telegram_token_key',))
                if token_key is None and isinstance(secret_refs.get('telegram_token'), str):
                    token_key = secret_refs['telegram_token']
                token_name = _first_present(secret_refs, ('telegram_token_name',))
                if token_key is not None or token_name is not None:
                    if token_name is None:
                        token_name = top_name
                    if token_name is None or token_key is None:
                        raise ValueError('Telegram token secret reference requires a name and key')
                    token_value = {
                        'name': _secret_name(token_name, 'Telegram token secret name'),
                        'key': _secret_key(token_key, 'Telegram token secret key'),
                    }
            chat_value = _first_present(secret_refs, ('telegram_chat_id', 'chat_id'))
            telegram_source = {'token': token_value, 'chat_id': chat_value}

    telegram_spec: dict[str, Any] | None = None
    if telegram_source is not None:
        if not isinstance(telegram_source, Mapping):
            raise ValueError('Telegram receiver metadata must be a mapping')
        if not telegram_source:
            telegram_source = None
        else:
            token_value = _first_present(
                telegram_source,
                ('token', 'token_secret', 'token_ref'),
            )
            if token_value is None and any(
                key in telegram_source
                for key in ('name', 'secretName', 'secret_name', 'key', 'secretKey',
                            'secret_key', 'token_key', 'token_name')
            ):
                token_value = telegram_source
            token_ref = _telegram_token_ref(token_value, top_name)
            chat_value = telegram_source.get('chat_id', telegram_source.get('chatId'))
            if telegram_chat_id is not None:
                if chat_value is not None and chat_value != telegram_chat_id:
                    raise ValueError('Conflicting Telegram chat_id values')
                chat_value = telegram_chat_id
            if token_ref is None and chat_value is None:
                raise ValueError('Telegram receiver metadata is incomplete')
            if token_ref is None or chat_value is None:
                raise ValueError('Telegram requires both a bot token reference and chat_id')
            telegram_spec = {
                'token': token_ref,
                'chat_id': _validated_chat_id(chat_value),
            }
    elif telegram_chat_id is not None:
        raise ValueError('Telegram requires both a bot token reference and chat_id')

    return grafana_ref, telegram_spec


def _validated_telegram_egress(
    telegram_egress_cidrs: Any,
    telegram_spec: dict[str, Any] | None,
) -> list[str]:
    if telegram_egress_cidrs is None:
        cidrs: list[str] = []
    elif isinstance(telegram_egress_cidrs, (str, bytes, Mapping)):
        raise ValueError('Telegram egress must be a sequence of public IPv4 /32 CIDRs')
    elif isinstance(telegram_egress_cidrs, Sequence):
        cidrs = []
        for value in telegram_egress_cidrs:
            if not isinstance(value, str):
                raise ValueError('Telegram egress CIDRs must be strings')
            try:
                network = ipaddress.IPv4Network(value, strict=True)
            except (ipaddress.AddressValueError, ipaddress.NetmaskValueError) as exc:
                raise ValueError('Telegram egress CIDRs must be IPv4 /32 blocks') from exc
            if network.prefixlen != 32 or (
                network.network_address.is_private
                or network.network_address.is_loopback
                or network.network_address.is_link_local
                or network.network_address.is_multicast
                or network.network_address.is_unspecified
            ):
                raise ValueError('Telegram egress must use exact public IPv4 /32 CIDRs')
            rendered = str(network)
            if rendered not in cidrs:
                cidrs.append(rendered)
    else:
        raise ValueError('Telegram egress must be a sequence of public IPv4 /32 CIDRs')

    if telegram_spec is not None and not cidrs:
        raise ValueError(
            'Telegram receiver requested but restricted egress cannot be verified; refusing to '
            'silently drop it or allow broad internet access'
        )
    if telegram_spec is None and cidrs:
        raise ValueError('Telegram egress supplied without a Telegram receiver')
    return cidrs


def _haproxy_alert_rules() -> list[dict[str, Any]]:
    scrape = _haproxy_native.SCRAPE_SUCCESS_METRIC
    timestamp = _haproxy_native.SCRAPE_TIMESTAMP_METRIC
    status = _haproxy_native.METRIC_SERVER_STATUS
    proxy = _haproxy_native.TARGET_PROXY
    return [
        {
            'alert': 'HAProxyMetricsUnavailable',
            'expr': (
                f'{scrape}{{job="node"}} == 0 '
                f'or absent({scrape}{{job="node"}})'
            ),
            'for': '2m',
            'labels': {
                'severity': 'critical',
                'job': 'node',
                'service': 'haproxy',
                'condition': 'scrape',
            },
            'annotations': {'summary': 'HAProxy metrics scrape failed or is absent'},
        },
        {
            'alert': 'HAProxyMetricsStale',
            'expr': (
                f'time() - {timestamp}{{job="node"}} > 180 '
                f'or absent({timestamp}{{job="node"}})'
            ),
            'for': '2m',
            'labels': {
                'severity': 'warning',
                'job': 'node',
                'service': 'haproxy',
                'condition': 'timestamp',
            },
            'annotations': {
                'summary': 'HAProxy scrape timestamp is older than 180 seconds or absent',
            },
        },
        {
            'alert': 'HAProxyGatewaySlotsUnavailable',
            'expr': (
                f'sum({status}{{job="node",proxy="{proxy}",state="UP"}}) == 0 '
                f'and on() ({scrape}{{job="node"}} == 1)'
            ),
            'for': '2m',
            'labels': {
                'severity': 'critical',
                'job': 'node',
                'service': 'haproxy',
                'condition': 'gateways',
            },
            'annotations': {
                'summary': 'All HAProxy gateway slots are unavailable while the scrape succeeded',
            },
        },
    ]


def _nats_alert_rules() -> list[dict[str, Any]]:
    # The optional push overlay creates nats-metrics through DNS SD.  When
    # push is disabled there are zero discovered targets and therefore no up
    # series; deliberately do not use absent(up) so disabled push stays quiet.
    # The explicit HA profile appends its target-count rule from k3s.py.
    return [
        {
            'alert': 'NATSMetricsUnavailable',
            'expr': 'up{job="nats"} == 0',
            'for': '2m',
            'labels': {
                'severity': 'critical',
                'job': 'nats',
                'service': 'nats',
                'condition': 'up',
            },
            'annotations': {'summary': 'NATS metrics target is down'},
        },
        {
            'alert': 'NATSHealthUnhealthy',
            'expr': (
                'up{job="nats"} == 1 unless on(instance) '
                '(gnatsd_healthz_js_enabled_only_status_value{job="nats",value="ok"} == 1)'
            ),
            'for': '2m',
            'labels': {
                'severity': 'critical',
                'job': 'nats',
                'service': 'nats',
                'condition': 'health',
            },
            'annotations': {'summary': 'NATS health check is not ok'},
        },
    ]


def _redis_alert_rules() -> list[dict[str, Any]]:
    return [
        {
            'alert': 'RedisMetricsUnavailable',
            'expr': 'up{job="redis"} == 0 or absent(up{job="redis"})',
            'for': '2m',
            'labels': {'severity': 'critical', 'job': 'redis', 'service': 'redis', 'condition': 'up'},
            'annotations': {'summary': 'Redis native metrics target is down'},
        },
        {
            'alert': 'RedisHealthUnhealthy',
            'expr': 'up{job="redis"} == 1 unless on(instance) (redis_up{job="redis"} == 1)',
            'for': '2m',
            'labels': {'severity': 'critical', 'job': 'redis', 'service': 'redis', 'condition': 'health'},
            'annotations': {'summary': 'Redis exporter cannot reach Redis'},
        },
    ]


def _postgres_alert_rules() -> list[dict[str, Any]]:
    rules = []
    for job_name, _service_name, database in _k3s.POSTGRES_METRICS_SERVICES:
        rules.append({
            'alert': 'PostgresMetricsUnavailable',
            'expr': (
                f'up{{job="{job_name}"}} == 0 or absent(up{{job="{job_name}"}}) '
                f'or pg_up{{job="{job_name}"}} == 0 '
                f'or absent(pg_up{{job="{job_name}"}}) '
                f'or pg_exporter_last_scrape_error{{job="{job_name}"}} == 1'
            ),
            'for': '2m',
            'labels': {
                'severity': 'critical',
                'job': job_name,
                'service': 'postgres',
                'condition': 'scrape',
            },
            'annotations': {
                'summary': f'PostgreSQL metrics scrape failed for {database}',
            },
        })
    return rules


def _minio_alert_rules() -> list[dict[str, Any]]:
    return [
        {
            'alert': 'MinIOMetricsUnavailable',
            'expr': (
                'up{job="minio"} == 0 or absent(up{job="minio"}) '
                'or minio_cluster_health_status{job="minio"} != 1 '
                'or absent(minio_cluster_health_status{job="minio"})'
            ),
            'for': '2m',
            'labels': {
                'severity': 'critical',
                'job': 'minio',
                'service': 'minio',
                'condition': 'scrape',
            },
            'annotations': {
                'summary': 'MinIO metrics scrape or cluster health is unavailable',
            },
        },
    ]



def _coturn_alert_rules() -> list[dict[str, Any]]:
    return [
        {
            'alert': 'CoturnMetricsUnavailable',
            'expr': 'coturn_scrape_success{job="node"} == 0 or absent(coturn_scrape_success{job="node"})',
            'for': '2m',
            'labels': {'severity': 'critical', 'job': 'node', 'service': 'coturn', 'condition': 'scrape'},
            'annotations': {'summary': 'coturn native metrics scrape failed or is absent'},
        },
        {
            'alert': 'CoturnMetricsStale',
            'expr': 'time() - coturn_scrape_timestamp_seconds{job="node"} > 180 or absent(coturn_scrape_timestamp_seconds{job="node"})',
            'for': '2m',
            'labels': {'severity': 'warning', 'job': 'node', 'service': 'coturn', 'condition': 'timestamp'},
            'annotations': {'summary': 'coturn native metrics textfile has not been refreshed'},
        },
    ]


def _k3s_native_alert_rules() -> list[dict[str, Any]]:
    return [
        {
            'alert': 'K3sAPIMetricsUnavailable',
            'expr': 'k3s_api_scrape_success{job="node"} == 0 or absent(k3s_api_scrape_success{job="node"})',
            'for': '2m',
            'labels': {'severity': 'critical', 'job': 'node', 'service': 'k3s-api', 'condition': 'scrape'},
            'annotations': {'summary': 'K3s API metrics scrape failed or is absent'},
        },
        {
            'alert': 'K3sAPIMetricsStale',
            'expr': 'time() - k3s_api_scrape_timestamp_seconds{job="node"} > 180 or absent(k3s_api_scrape_timestamp_seconds{job="node"})',
            'for': '2m',
            'labels': {'severity': 'warning', 'job': 'node', 'service': 'k3s-api', 'condition': 'timestamp'},
            'annotations': {'summary': 'K3s API metrics textfile has not been refreshed'},
        },
    ]

def _render_alerts_text(
    source: str,
    group: Mapping[str, Any],
    extra_rules: Sequence[Mapping[str, Any]] = (),
) -> str:
    lines = [source.rstrip(), '', f'  - name: {group["name"]}', '    rules:']
    seen_labels = set()
    rules = [*group['rules'], *extra_rules]
    for rule in rules:
        labels = rule['labels']
        label_key = tuple(sorted(labels.items()))
        if label_key in seen_labels:
            raise ValueError('Duplicate K3s alert labels')
        seen_labels.add(label_key)
        summary = rule['annotations']['summary']
        lines.extend([
            f'      - alert: {rule["alert"]}',
            f'        expr: {rule["expr"]}',
            f'        for: {rule["for"]}',
            f'        labels: {json.dumps(labels)}',
            f'        annotations: {{summary: {json.dumps(summary)}}}',
        ])
    return '\n'.join(lines) + '\n'


def _json_text(value: Any) -> str:
    return json.dumps(value, indent=2) + '\n'


def _security_context(name: str) -> dict[str, Any]:
    uid, gid = CONTAINER_UIDS[name]
    return {
        'runAsNonRoot': True,
        'runAsUser': uid,
        'runAsGroup': gid,
        'allowPrivilegeEscalation': False,
        'readOnlyRootFilesystem': True,
        'capabilities': {'drop': ['ALL']},
        'seccompProfile': {'type': 'RuntimeDefault'},
    }


def _resources(name: str) -> dict[str, Any]:
    resource = RESOURCES[name]
    return {
        'requests': dict(resource['requests']),
        'limits': dict(resource['limits']),
    }


def _config_map(name: str, data: Mapping[str, str]) -> dict[str, Any]:
    validated: dict[str, str] = {}
    for key, value in data.items():
        validated_key = _config_map_key(key)
        if not isinstance(value, str):
            raise ValueError(f'ConfigMap {name} value for {validated_key} must be a string')
        validated[validated_key] = value
    return {
        'apiVersion': 'v1',
        'kind': 'ConfigMap',
        'metadata': {'name': name, 'namespace': NAMESPACE},
        'data': validated,
    }


def _config_map_volume(
    name: str,
    config_map_name: str,
    items: Sequence[tuple[str, str]],
) -> dict[str, Any]:
    rendered_items = []
    for key, path in items:
        rendered_items.append({
            'key': _config_map_key(key, 'ConfigMap volume item key'),
            'path': _mount_item_path(path),
        })
    return {
        'name': name,
        'configMap': {
            'name': config_map_name,
            'defaultMode': 0o444,
            'items': rendered_items,
        },
    }


def _pvc(name: str, storage: str) -> dict[str, Any]:
    return {
        'apiVersion': 'v1',
        'kind': 'PersistentVolumeClaim',
        'metadata': {'name': name, 'namespace': NAMESPACE},
        'spec': {
            'accessModes': ['ReadWriteOnce'],
            'storageClassName': 'vault-retain',
            'resources': {'requests': {'storage': storage}},
        },
    }


def _host_mount(name: str, mount_path: str) -> dict[str, Any]:
    return {
        'name': name,
        'mountPath': mount_path,
        'readOnly': True,
        'recursiveReadOnly': 'Enabled',
        'mountPropagation': 'None',
    }


def _containers(
    ports: Mapping[str, int],
    grafana_ref: Mapping[str, str],
    telegram_spec: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    alertmanager_mounts = [
        {'name': 'alertmanager-config', 'mountPath': '/etc/alertmanager', 'readOnly': True},
        {'name': 'alertmanager-data', 'mountPath': '/alertmanager'},
    ]
    if telegram_spec is not None:
        alertmanager_mounts.append({
            'name': 'alertmanager-telegram',
            'mountPath': '/run/secrets/monitoring',
            'readOnly': True,
        })

    return [
        {
            'name': 'prometheus',
            'image': IMAGES['prometheus'],
            'args': [
                '--config.file=/etc/prometheus/prometheus.yml',
                f'--web.listen-address=127.0.0.1:{ports["PROMETHEUS_PORT"]}',
                '--storage.tsdb.path=/prometheus',
                '--storage.tsdb.retention.time=3d',
                '--storage.tsdb.retention.size=512MB',
                '--query.max-concurrency=4',
                '--web.console.templates=/etc/prometheus/consoles',
                '--web.user-assets=/etc/prometheus/user',
            ],
            'resources': _resources('prometheus'),
            'securityContext': _security_context('prometheus'),
            'volumeMounts': [
                {'name': 'prometheus-config', 'mountPath': '/etc/prometheus', 'readOnly': True},
                {'name': 'prometheus-consoles', 'mountPath': '/etc/prometheus/consoles', 'readOnly': True},
                {'name': 'prometheus-user', 'mountPath': '/etc/prometheus/user', 'readOnly': True},
                {
                    'name': 'prometheus-minio-metrics',
                    'mountPath': MINIO_METRICS_MOUNT,
                    'readOnly': True,
                },
                {'name': 'prometheus-data', 'mountPath': '/prometheus'},
            ],
        },
        {
            'name': 'alertmanager',
            'image': IMAGES['alertmanager'],
            'args': [
                '--config.file=/etc/alertmanager/alertmanager.yml',
                f'--web.listen-address=127.0.0.1:{ports["ALERTMANAGER_PORT"]}',
                '--cluster.listen-address=',
                '--storage.path=/alertmanager',
            ],
            'resources': _resources('alertmanager'),
            'securityContext': _security_context('alertmanager'),
            'volumeMounts': alertmanager_mounts,
        },
        {
            'name': 'grafana',
            'image': IMAGES['grafana'],
            'env': [
                {'name': 'GF_SERVER_HTTP_ADDR', 'value': '127.0.0.1'},
                {'name': 'GF_SERVER_HTTP_PORT', 'value': str(ports['GRAFANA_PORT'])},
                {'name': 'GF_AUTH_ANONYMOUS_ENABLED', 'value': 'false'},
                {'name': 'GF_USERS_ALLOW_SIGN_UP', 'value': 'false'},
                {'name': 'GF_SECURITY_ADMIN_USER', 'value': 'admin'},
                {'name': 'GF_SECURITY_ADMIN_PASSWORD__FILE', 'value': '/run/secrets/grafana_admin_password'},
                {'name': 'GF_ANALYTICS_REPORTING_ENABLED', 'value': 'false'},
                {'name': 'GF_ANALYTICS_CHECK_FOR_UPDATES', 'value': 'false'},
                {'name': 'GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES', 'value': 'false'},
                {'name': 'GF_PLUGINS_PREINSTALL_DISABLED', 'value': 'true'},
                {'name': 'GF_PLUGINS_PREINSTALL_AUTO_UPDATE', 'value': 'false'},
            ],
            'resources': _resources('grafana'),
            'securityContext': _security_context('grafana'),
            'volumeMounts': [
                {'name': 'grafana-data', 'mountPath': '/var/lib/grafana'},
                {'name': 'grafana-tmp', 'mountPath': '/tmp'},
                {'name': 'grafana-datasources', 'mountPath': '/etc/grafana/provisioning/datasources', 'readOnly': True},
                {'name': 'grafana-dashboard-config', 'mountPath': '/etc/grafana/provisioning/dashboards', 'readOnly': True},
                {'name': 'grafana-dashboards', 'mountPath': '/var/lib/grafana/dashboards', 'readOnly': True},
                {
                    'name': 'grafana-secret',
                    'mountPath': '/run/secrets/grafana_admin_password',
                    'subPath': 'grafana_admin_password',
                    'readOnly': True,
                },
            ],
        },
        {
            'name': 'node-exporter',
            'image': IMAGES['node-exporter'],
            'args': [
                f'--web.listen-address=127.0.0.1:{ports["NODE_EXPORTER_PORT"]}',
                '--path.rootfs=/host/root',
                '--path.procfs=/host/proc',
                '--path.sysfs=/host/sys',
                '--collector.textfile.directory=/textfile',
                '--collector.filesystem.mount-points-exclude=^/(dev|proc|sys|var/lib/docker/.+)($|/)',
            ],
            'resources': _resources('node-exporter'),
            'securityContext': _security_context('node-exporter'),
            'volumeMounts': [
                _host_mount('host-root', '/host/root'),
                _host_mount('host-proc', '/host/proc'),
                _host_mount('host-sys', '/host/sys'),
                _host_mount('host-textfile', '/textfile'),
            ],
        },
        {
            'name': 'blackbox',
            'image': IMAGES['blackbox'],
            'args': [
                '--config.file=/etc/blackbox/blackbox.yml',
                f'--web.listen-address=127.0.0.1:{ports["BLACKBOX_PORT"]}',
            ],
            'resources': _resources('blackbox'),
            'securityContext': _security_context('blackbox'),
            'volumeMounts': [
                {'name': 'blackbox-config', 'mountPath': '/etc/blackbox', 'readOnly': True},
            ],
        },
        {
            'name': 'alert-journal',
            'image': IMAGES['alert-journal'],
            'command': ['python3', '/opt/vault-chat/alerts.py'],
            'env': [
                {'name': 'ALERT_JOURNAL_PORT', 'value': str(ports['ALERT_JOURNAL_PORT'])},
                {'name': 'PYTHONDONTWRITEBYTECODE', 'value': '1'},
                {'name': 'PYTHONUNBUFFERED', 'value': '1'},
            ],
            # All six containers share the Pod loopback. A kubelet HTTP/TCP
            # probe would use the Pod IP, but these listeners intentionally bind
            # only loopback. Wait for every listener before opening port-forward:
            # one refused connection (notably a starting Grafana) kills the
            # entire kubectl forward, even for already listening ports.
            'readinessProbe': {
                'exec': {'command': [
                    'python3', '-c',
                    "import socket, sys\nfor port in sys.argv[1:]:\n with socket.create_connection(('127.0.0.1', int(port)), timeout=1): pass",
                    *(str(ports[key]) for key in sorted(ports)),
                ]},
                'periodSeconds': 3,
                'timeoutSeconds': 5,
                'failureThreshold': 1,
            },
            'resources': _resources('alert-journal'),
            'securityContext': _security_context('alert-journal'),
            'volumeMounts': [
                {'name': 'alert-journal-script', 'mountPath': '/opt/vault-chat', 'readOnly': True},
            ],
        },
    ]


def _volumes(
    grafana_ref: Mapping[str, str],
    telegram_spec: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    volumes: list[dict[str, Any]] = [
        {
            'name': 'prometheus-config',
            'configMap': {
                'name': CONFIG_MAP_PROMETHEUS,
                'defaultMode': 0o444,
                'items': [
                    {'key': 'prometheus.yml', 'path': 'prometheus.yml'},
                    {'key': 'alerts.yml', 'path': 'alerts.yml'},
                ],
            },
        },
        {
            'name': 'prometheus-consoles',
            'configMap': {
                'name': CONFIG_MAP_PROMETHEUS,
                'defaultMode': 0o444,
                'items': [
                    {'key': 'consoles-index.html', 'path': 'index.html'},
                    {'key': 'consoles-operations.html', 'path': 'operations.html'},
                    {'key': 'consoles-realtime.html', 'path': 'realtime.html'},
                    {'key': 'consoles-services.html', 'path': 'services.html'},
                ],
            },
        },
        {
            'name': 'prometheus-user',
            'configMap': {
                'name': CONFIG_MAP_PROMETHEUS,
                'defaultMode': 0o444,
                'items': [
                    {'key': 'user-dashboards.css', 'path': 'dashboards.css'},
                    {'key': 'user-dashboards.js', 'path': 'dashboards.js'},
                ],
            },
        },
        {
            'name': 'prometheus-data',
            'persistentVolumeClaim': {'claimName': PVC_PROMETHEUS},
        },
        {
            'name': 'prometheus-minio-metrics',
            'secret': {
                'secretName': MINIO_METRICS_SECRET,
                'defaultMode': 0o440,
                'items': [{'key': MINIO_METRICS_KEY, 'path': MINIO_METRICS_KEY}],
            },
        },
        {
            'name': 'alertmanager-config',
            'configMap': {
                'name': CONFIG_MAP_ALERTMANAGER,
                'defaultMode': 0o444,
                'items': [{'key': 'alertmanager.yml', 'path': 'alertmanager.yml'}],
            },
        },
        {
            'name': 'alertmanager-data',
            'persistentVolumeClaim': {'claimName': PVC_ALERTMANAGER},
        },
        {
            'name': 'grafana-datasources',
            'configMap': {
                'name': CONFIG_MAP_GRAFANA,
                'defaultMode': 0o444,
                'items': [{'key': 'datasources-default.yml', 'path': 'default.yml'}],
            },
        },
        {
            'name': 'grafana-dashboard-config',
            'configMap': {
                'name': CONFIG_MAP_GRAFANA,
                'defaultMode': 0o444,
                'items': [{'key': 'provisioning-dashboards-default.yml', 'path': 'default.yml'}],
            },
        },
        {
            'name': 'grafana-dashboards',
            'configMap': {
                'name': CONFIG_MAP_GRAFANA,
                'defaultMode': 0o444,
                'items': [
                    {'key': 'dashboards-overview.json', 'path': 'overview.json'},
                    {'key': 'dashboards-operations.json', 'path': 'operations.json'},
                    {'key': 'dashboards-realtime.json', 'path': 'realtime.json'},
                    {'key': 'dashboards-services.json', 'path': 'services.json'},
                ],
            },
        },
        {
            'name': 'grafana-data',
            'persistentVolumeClaim': {'claimName': PVC_GRAFANA},
        },
        {'name': 'grafana-tmp', 'emptyDir': {}},
        {
            'name': 'grafana-secret',
            'secret': {
                'secretName': grafana_ref['name'],
                'defaultMode': 0o440,
                'items': [{'key': grafana_ref['key'], 'path': 'grafana_admin_password'}],
            },
        },
        {
            'name': 'blackbox-config',
            'configMap': {
                'name': CONFIG_MAP_BLACKBOX,
                'defaultMode': 0o444,
                'items': [{'key': 'blackbox.yml', 'path': 'blackbox.yml'}],
            },
        },
        {
            'name': 'alert-journal-script',
            'configMap': {
                'name': CONFIG_MAP_ALERT_JOURNAL,
                'defaultMode': 0o444,
                'items': [{'key': 'alerts.py', 'path': 'alerts.py'}],
            },
        },
        # Node exporter is the sole hostPath exception.  Directory (not
        # DirectoryOrCreate) makes a missing host path fail closed.
        {
            'name': 'host-root',
            'hostPath': {'path': '/', 'type': 'Directory'},
        },
        {
            'name': 'host-proc',
            'hostPath': {'path': '/proc', 'type': 'Directory'},
        },
        {
            'name': 'host-sys',
            'hostPath': {'path': '/sys', 'type': 'Directory'},
        },
        {
            'name': 'host-textfile',
            'hostPath': {'path': '/var/lib/vault-chat/metrics', 'type': 'Directory'},
        },
    ]
    if telegram_spec is not None:
        volumes.append({
            'name': 'alertmanager-telegram',
            'secret': {
                'secretName': telegram_spec['token']['name'],
                'defaultMode': 0o440,
                'items': [{'key': telegram_spec['token']['key'], 'path': 'telegram_token'}],
            },
        })
    return volumes


def _egress_policy(public_ip: str, telegram_cidrs: Sequence[str], *, patroni: bool = False) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    for app, port in EGRESS_TCP_TARGETS:
        if patroni and app in {'auth-postgres','chat-postgres','media-postgres','calls-postgres'}:
            continue
        rules.append({
            'to': [{
                'namespaceSelector': {'matchLabels': dict(APP_NAMESPACE_LABEL)},
                'podSelector': {'matchLabels': {'app': app}},
            }],
            'ports': [{'port': port, 'protocol': 'TCP'}],
        })
    rules.append({
        'to': [{
            'namespaceSelector': {'matchLabels': {'kubernetes.io/metadata.name': 'kube-system'}},
            'podSelector': {'matchLabels': {'k8s-app': 'kube-dns'}},
        }],
        'ports': [
            {'port': 53, 'protocol': 'UDP'},
            {'port': 53, 'protocol': 'TCP'},
        ],
    })
    rules.append({
        'to': [{'ipBlock': {'cidr': f'{public_ip}/32'}}],
        'ports': [{'port': 443, 'protocol': 'TCP'}],
    })
    for cidr in telegram_cidrs:
        rules.append({
            'to': [{'ipBlock': {'cidr': cidr}}],
            'ports': [{'port': 443, 'protocol': 'TCP'}],
        })
    return {
        'apiVersion': 'networking.k8s.io/v1',
        'kind': 'NetworkPolicy',
        'metadata': {'name': 'monitoring-egress', 'namespace': NAMESPACE},
        'spec': {
            'podSelector': {'matchLabels': {'app': APP_LABEL}},
            'policyTypes': ['Egress'],
            'egress': rules,
        },
    }


def _deployment(
    ports: Mapping[str, int],
    grafana_ref: Mapping[str, str],
    telegram_spec: Mapping[str, Any] | None,
) -> dict[str, Any]:
    return {
        'apiVersion': 'apps/v1',
        'kind': 'Deployment',
        'metadata': {
            'name': DEPLOYMENT_NAME,
            'namespace': NAMESPACE,
            'labels': {'app': APP_LABEL},
        },
        'spec': {
            'replicas': 1,
            'strategy': {'type': 'Recreate'},
            'selector': {'matchLabels': {'app': APP_LABEL}},
            'template': {
                'metadata': {'labels': {'app': APP_LABEL}},
                'spec': {
                    'automountServiceAccountToken': False,
                    'enableServiceLinks': False,
                    'terminationGracePeriodSeconds': 30,
                    'securityContext': {
                        'runAsNonRoot': True,
                        'runAsUser': 65534,
                        'runAsGroup': 65534,
                        'fsGroup': 65534,
                        'seccompProfile': {'type': 'RuntimeDefault'},
                    },
                    'containers': _containers(ports, grafana_ref, telegram_spec),
                    'volumes': _volumes(grafana_ref, telegram_spec),
                },
            },
        },
    }


def render(
    settings: Mapping[str, Any],
    public_ip: str,
    config_texts: Mapping[str, Any] | None = None,
    secret_refs: Mapping[str, Any] | None = None,
    telegram: Any = None,
    telegram_chat_id: Any = None,
    *,
    configs: Mapping[str, Any] | None = None,
    secrets: Mapping[str, Any] | None = None,
    grafana_secret: Any = None,
    telegram_secret: Any = None,
    telegram_egress_cidrs: Sequence[str] | None = None,
    ha: Any = False,
    patroni: Any = False,
    cnpg: Any = False,
) -> dict[str, Any]:
    """Render the planned monitoring Kubernetes JSON ``List``.

    ``config_texts`` is the read-only file mapping described in
    ``docs/monitoring-k3s-workloads.md``.  ``secret_refs`` contains a Grafana
    Secret key reference and, optionally, validated Telegram receiver metadata.
    Selecting Telegram requires explicit verified public IPv4 /32 HTTPS egress;
    otherwise rendering fails closed rather than silently dropping it or
    opening unrestricted internet egress.  ``ha`` is an explicit validated
    boolean opt-in for the HA NATS monitoring profile; the default standalone
    profile is unchanged. ``patroni`` separately selects the staged 12-member
    PostgreSQL monitoring renderer; ``cnpg`` is a separate staged, mutually
    exclusive native TLS metrics profile. No running configuration is changed.
    """
    if not isinstance(ha, bool):
        raise ValueError('ha must be a boolean')
    if not isinstance(patroni, bool):
        raise ValueError('patroni must be a boolean')
    if not isinstance(cnpg, bool) or (cnpg and patroni):
        raise ValueError('cnpg must be boolean and cannot overlap Patroni')
    if config_texts is None:
        config_texts = configs
    elif configs is not None:
        raise ValueError('Specify config_texts or configs, not both')
    if config_texts is None:
        raise ValueError('config_texts is required')
    if secret_refs is None:
        secret_refs = secrets
    elif secrets is not None:
        raise ValueError('Specify secret_refs or secrets, not both')

    ports = _k3s._validated_ports(settings)
    ip = _k3s._validated_public_ip(public_ip)
    configs_normalized = _validated_config_texts(config_texts)
    grafana_ref, telegram_spec = _normalize_secret_refs(
        secret_refs, telegram, telegram_chat_id, grafana_secret, telegram_secret,
    )
    telegram_cidrs = _validated_telegram_egress(telegram_egress_cidrs, telegram_spec)

    monitoring = _k3s.render(settings, ip, ha=ha)
    if patroni:
        from scripts.vps import patroni_metrics
        monitoring = patroni_metrics.patch_rendered_monitoring(monitoring)
    if cnpg:
        from scripts.vps import cnpg_metrics
        monitoring = cnpg_metrics.patch_rendered_monitoring(monitoring)
    alertmanager = monitoring['alertmanager']
    if telegram_spec is not None:
        alertmanager['receivers'][0]['telegram_configs'] = [{
            'bot_token_file': '/run/secrets/monitoring/telegram_token',
            'chat_id': telegram_spec['chat_id'],
            'send_resolved': True,
            'message': '{{ .Status }}: {{ .CommonLabels.alertname }}\n{{ .CommonAnnotations.summary }}',
        }]

    prometheus_data = {
        'prometheus.yml': _json_text(monitoring['prometheus']),
        'alerts.yml': _render_alerts_text(
            configs_normalized['alerts.yml'],
            monitoring['presence_alert_group'],
            [*_haproxy_alert_rules(), *_nats_alert_rules(),
             *monitoring.get('ha_alert_rules', ()), *_redis_alert_rules(),
             *(() if patroni or cnpg else _postgres_alert_rules()), *_minio_alert_rules(), *_coturn_alert_rules(), *_k3s_native_alert_rules()],
        ),
    }
    for key in REQUIRED_CONFIG_KEYS:
        if key.startswith('consoles/') or key.startswith('user/'):
            prometheus_data[key.replace('/', '-')] = configs_normalized[key]

    grafana_data = {
        'datasources-default.yml': _json_text(monitoring['datasources']),
        'provisioning-dashboards-default.yml': configs_normalized[
            'grafana/provisioning/dashboards/default.yml'
        ],
    }
    for key in REQUIRED_CONFIG_KEYS:
        if key.startswith('grafana/dashboards/'):
            grafana_data['dashboards-' + key.rsplit('/', 1)[-1]] = configs_normalized[key]

    if patroni:
        grafana_data['dashboards-services.json'] = patroni_metrics.patch_services_dashboard(grafana_data['dashboards-services.json'])
    if cnpg:
        grafana_data['dashboards-services.json'] = cnpg_metrics.patch_services_dashboard(grafana_data['dashboards-services.json'])

    items: list[dict[str, Any]] = [
        {
            'apiVersion': 'v1',
            'kind': 'Namespace',
            'metadata': {
                'name': NAMESPACE,
                'labels': {
                    'pod-security.kubernetes.io/enforce': 'privileged',
                    'pod-security.kubernetes.io/audit': 'restricted',
                    'pod-security.kubernetes.io/warn': 'restricted',
                },
            },
        },
        _config_map(CONFIG_MAP_PROMETHEUS, prometheus_data),
        _config_map(CONFIG_MAP_GRAFANA, grafana_data),
        _config_map(CONFIG_MAP_ALERTMANAGER, {
            'alertmanager.yml': _json_text(alertmanager),
        }),
        _config_map(CONFIG_MAP_BLACKBOX, {
            'blackbox.yml': configs_normalized['blackbox.yml'],
        }),
        _config_map(CONFIG_MAP_ALERT_JOURNAL, {
            'alerts.py': configs_normalized['alerts.py'],
        }),
        _pvc(PVC_PROMETHEUS, '1Gi'),
        _pvc(PVC_GRAFANA, '512Mi'),
        _pvc(PVC_ALERTMANAGER, '256Mi'),
        _deployment(ports, grafana_ref, telegram_spec),
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': 'default-deny-ingress', 'namespace': NAMESPACE},
            'spec': {
                'podSelector': {},
                'policyTypes': ['Ingress'],
            },
        },
        _egress_policy(ip, telegram_cidrs, patroni=patroni),
    ]
    if patroni:
        items.extend(patroni_metrics.build_monitor_egress()['items'])
    result = {'apiVersion': 'v1', 'kind': 'List', 'items': items}
    if cnpg:
        result = cnpg_metrics.patch_rendered_workloads(result, integrated=True)
        # Actual CNPG-only Grafana startup reached both 384Mi and 512Mi cgroup
        # caps even after separating the fixture password-reset CLI. The latter
        # had ~236MB anon and ~292MB file cache, no OOM. Trial additional cache
        # headroom with a hard cap and unchanged host and 90% load gates.
        # Historical profiles remain unchanged.
        deployment = next(x for x in result['items'] if x['kind'] == 'Deployment')
        grafana = next(c for c in deployment['spec']['template']['spec']['containers']
                       if c['name'] == 'grafana')
        grafana['resources']['requests']['memory'] = '160Mi'
        grafana['resources']['limits']['memory'] = '768Mi'
        grafana.setdefault('env', []).append({'name': 'GOMEMLIMIT', 'value': '320MiB'})
        # The real 120-user CNPG run reached 29MiB of the 32MiB alert-journal
        # limit; reserve 16MiB more without changing the 90% or host gates.
        journal = next(c for c in deployment['spec']['template']['spec']['containers']
                       if c['name'] == 'alert-journal')
        journal['resources']['limits']['memory'] = '48Mi'
    # ConfigMap volume contents are eventually refreshed by Kubernetes, but
    # startup-loaded exporter/rule configuration does not necessarily reload.
    # Roll the single monitoring Pod only if the rendered public config changes.
    # The five static ConfigMaps contain no Secret values; never hash Secrets
    # or unhydrated dynamic CNPG CA projections into this public annotation.
    config_names = {
        CONFIG_MAP_PROMETHEUS, CONFIG_MAP_GRAFANA, CONFIG_MAP_ALERTMANAGER,
        CONFIG_MAP_BLACKBOX, CONFIG_MAP_ALERT_JOURNAL,
    }
    public_configs = {
        x['metadata']['name']: x['data'] for x in result['items']
        if x['kind'] == 'ConfigMap' and x['metadata']['name'] in config_names
    }
    if set(public_configs) != config_names:
        raise ValueError('incomplete monitoring configuration for rollout')
    payload = json.dumps(public_configs, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    digest = hashlib.sha256(payload.encode('utf-8')).hexdigest()
    deployment = next(x for x in result['items'] if x['kind'] == 'Deployment')
    deployment['spec']['template']['metadata'].setdefault('annotations', {})[
        'vault-chat/config-sha256'
    ] = digest
    return result


__all__ = [
    'IMAGES',
    'MINIO_METRICS_KEY',
    'MINIO_METRICS_MOUNT',
    'MINIO_METRICS_SECRET',
    'NAMESPACE',
    'REQUIRED_CONFIG_KEYS',
    'render',
]
