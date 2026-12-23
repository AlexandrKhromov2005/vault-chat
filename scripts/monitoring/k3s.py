"""Pure k3s monitoring renderer for planning; no I/O, shell or credentials.

``render(settings, public_ip)`` accepts the validated mapping produced by
``config.settings()`` and a public IPv4 address. It returns a JSON-compatible
mapping containing the proposed Prometheus configuration, the presence alert
group to append alongside ``deployments/monitoring/alerts.yml``, and base
Alertmanager/Grafana configuration that preserves the existing loopback
webhook and datasource endpoints. It does not read or write files, collect
credentials, or create Kubernetes manifests or exposed services.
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
)
MINIO_READY_URL = f'http://minio.{SERVICE_DOMAIN}:9000/minio/health/ready'
DATA_TCP_TARGETS = (
    f'redis.{SERVICE_DOMAIN}:6379',
    f'auth-postgres.{SERVICE_DOMAIN}:5432',
    f'chat-postgres.{SERVICE_DOMAIN}:5432',
    f'media-postgres.{SERVICE_DOMAIN}:5432',
    f'calls-postgres.{SERVICE_DOMAIN}:5432',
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


def render(settings: Mapping[str, Any], public_ip: str) -> dict[str, Any]:
    """Render proposed k3s monitoring data from validated settings and PUBLIC_IP."""
    ports = _validated_ports(settings)
    ip = _validated_public_ip(public_ip)
    jobs = []
    for job_name, service_name, port in METRICS_SERVICES:
        job: dict[str, Any] = {
            'job_name': job_name,
            'sample_limit': 15000,
            'body_size_limit': '8MB',
        }
        if job_name == 'gateway':
            job['dns_sd_configs'] = [{
                'names': [f'{service_name}.{SERVICE_DOMAIN}'],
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
        jobs.append(job)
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
    return {
        'prometheus': prometheus,
        'presence_alert_group': presence_alert_group,
        'alertmanager': alertmanager,
        'datasources': datasources,
    }
