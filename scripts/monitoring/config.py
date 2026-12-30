"""Render private monitoring configuration using only the Python standard library."""
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request

PORTS = {'PROMETHEUS_PORT': 9090, 'ALERTMANAGER_PORT': 9093, 'GRAFANA_PORT': 3000,
         'NODE_EXPORTER_PORT': 9100, 'BLACKBOX_PORT': 9115, 'ALERT_JOURNAL_PORT': 9080}
LEGACY_PORTS = {'AUTH_METRICS_HOST_PORT', 'CHAT_METRICS_HOST_PORT',
                'MEDIA_METRICS_HOST_PORT', 'GATEWAY_METRICS_HOST_PORT'}
NETWORK_DEFAULTS = {
    'AUTH_METRICS_SUBNET': '172.31.240.0/29',
    'AUTH_METRICS_IPV4_ADDRESS': '172.31.240.2',
    'CHAT_METRICS_SUBNET': '172.31.240.8/29',
    'CHAT_METRICS_IPV4_ADDRESS': '172.31.240.10',
    'MEDIA_METRICS_SUBNET': '172.31.240.16/29',
    'MEDIA_METRICS_IPV4_ADDRESS': '172.31.240.18',
    'GATEWAY_METRICS_SUBNET': '172.31.240.24/29',
    'GATEWAY_METRICS_IPV4_ADDRESS': '172.31.240.26',
    'GATEWAY_2_METRICS_IPV4_ADDRESS': '172.31.240.27',
    'CALLS_METRICS_SUBNET': '172.31.240.72/29',
    'CALLS_METRICS_IPV4_ADDRESS': '172.31.240.74',
    'AUTH_DATA_SUBNET': '172.31.240.32/29',
    'POSTGRES_IPV4_ADDRESS': '172.31.240.34',
    'CHAT_DATA_SUBNET': '172.31.240.40/29',
    'CHAT_POSTGRES_IPV4_ADDRESS': '172.31.240.42',
    'MEDIA_DATA_SUBNET': '172.31.240.48/29',
    'MEDIA_POSTGRES_IPV4_ADDRESS': '172.31.240.50',
    'EVENTS_SUBNET': '172.31.240.96/28',
    'REDIS_IPV4_ADDRESS': '172.31.240.98',
    'OBJECTS_SUBNET': '172.31.240.64/29',
    'MINIO_IPV4_ADDRESS': '172.31.240.66',
}
DEFAULTS = {**PORTS, **NETWORK_DEFAULTS}
# Older releases rendered this exact pair into .env.monitoring. A /29 leaves
# only five container addresses after Docker reserves the bridge gateway, but
# the events network carries six containers. Custom values are never replaced
# by this migration and are still validated for capacity and overlaps below.
LEGACY_EVENTS_DEFAULTS = {
    'EVENTS_SUBNET': '172.31.240.56/29',
    'REDIS_IPV4_ADDRESS': '172.31.240.58',
}
EVENTS_REQUIRED_CONTAINERS = 6
# The network of HAProxy and the Gateway replicas in docker-compose.vps.yml.
BALANCER_SUBNET = ipaddress.IPv4Network('172.31.240.80/28')
ADDRESS_SUBNETS = {
    'AUTH_METRICS_IPV4_ADDRESS': 'AUTH_METRICS_SUBNET',
    'CHAT_METRICS_IPV4_ADDRESS': 'CHAT_METRICS_SUBNET',
    'MEDIA_METRICS_IPV4_ADDRESS': 'MEDIA_METRICS_SUBNET',
    'GATEWAY_METRICS_IPV4_ADDRESS': 'GATEWAY_METRICS_SUBNET',
    'GATEWAY_2_METRICS_IPV4_ADDRESS': 'GATEWAY_METRICS_SUBNET',
    'CALLS_METRICS_IPV4_ADDRESS': 'CALLS_METRICS_SUBNET',
    'POSTGRES_IPV4_ADDRESS': 'AUTH_DATA_SUBNET',
    'CHAT_POSTGRES_IPV4_ADDRESS': 'CHAT_DATA_SUBNET',
    'MEDIA_POSTGRES_IPV4_ADDRESS': 'MEDIA_DATA_SUBNET',
    'REDIS_IPV4_ADDRESS': 'EVENTS_SUBNET',
    'MINIO_IPV4_ADDRESS': 'OBJECTS_SUBNET',
}
NETWORK_NAMES = {
    'AUTH_METRICS_SUBNET': 'metrics-auth',
    'CHAT_METRICS_SUBNET': 'metrics-chat',
    'MEDIA_METRICS_SUBNET': 'metrics-media',
    'GATEWAY_METRICS_SUBNET': 'metrics-gateway',
    'CALLS_METRICS_SUBNET': 'metrics-calls',
    'AUTH_DATA_SUBNET': 'auth-data',
    'CHAT_DATA_SUBNET': 'chat-data',
    'MEDIA_DATA_SUBNET': 'media-data',
    # The logical Compose key stays `events`; the physical network is
    # versioned so an old unversioned network can remain untouched.
    'EVENTS_SUBNET': 'events-v2',
    'OBJECTS_SUBNET': 'objects',
}


def values(path):
    return dict(line.split('=', 1) for line in path.read_text().splitlines()
                if line and not line.startswith('#') and '=' in line)


def is_legacy_events_default(supplied):
    return all(supplied.get(key) == value for key, value in LEGACY_EVENTS_DEFAULTS.items())


def settings(root):
    result = dict(DEFAULTS)
    env = Path(root) / '.env.monitoring'
    supplied = values(env) if env.exists() else {}
    if is_legacy_events_default(supplied):
        supplied = {**supplied, **{key: NETWORK_DEFAULTS[key] for key in LEGACY_EVENTS_DEFAULTS}}
    for key, value in supplied.items():
        if key in LEGACY_PORTS:
            continue
        if key not in DEFAULTS:
            raise ValueError(f'Unknown monitoring setting: {key}')
        result[key] = value
    for key in PORTS:
        result[key] = int(result[key])
    ports = [result[key] for key in PORTS]
    if any(not 1024 <= port <= 65535 for port in ports) or len(set(ports)) != len(ports):
        raise ValueError('Monitoring ports must be distinct and between 1024 and 65535')
    address_space = ipaddress.IPv4Network('172.31.240.0/20')
    networks = []
    for key in NETWORK_NAMES:
        network = ipaddress.IPv4Network(result[key])
        if not network.subnet_of(address_space):
            raise ValueError(f'{key} must be inside 172.31.240.0/20')
        if key == 'EVENTS_SUBNET':
            # Docker reserves the network, broadcast and bridge gateway
            # addresses; the six attached containers need the rest.
            if network.num_addresses - 3 < EVENTS_REQUIRED_CONTAINERS:
                raise ValueError(
                    f'{key} must provide at least {EVENTS_REQUIRED_CONTAINERS} container '
                    'addresses after reserving the Docker gateway (use /28 or larger)')
        elif network.prefixlen != 29:
            raise ValueError(f'{key} must be a /29 inside 172.31.240.0/20')
        if any(network.overlaps(other) for other in networks):
            raise ValueError(f'{key} overlaps another monitoring subnet')
        if network.overlaps(BALANCER_SUBNET):
            raise ValueError(f'{key} overlaps the balancer network {BALANCER_SUBNET}')
        networks.append(network)
        result[key] = str(network)
    addresses = []
    for address_key, subnet_key in ADDRESS_SUBNETS.items():
        address = ipaddress.IPv4Address(result[address_key])
        network = ipaddress.IPv4Network(result[subnet_key])
        if address not in network or address in (
                network.network_address, network.network_address + 1, network.broadcast_address):
            raise ValueError(f'{address_key} must be usable inside {subnet_key}')
        addresses.append(address)
        result[address_key] = str(address)
    if len(set(addresses)) != len(addresses):
        raise ValueError('Monitoring addresses must be distinct')
    return result


def check_networks(config, existing, project):
    expected = {f'{project}_{name}': ipaddress.IPv4Network(config[key])
                for key, name in NETWORK_NAMES.items()}
    for network in existing:
        for ipam in network.get('IPAM', {}).get('Config', []) or []:
            if not ipam.get('Subnet'):
                continue
            current = ipaddress.IPv4Network(ipam['Subnet'])
            for own_name, desired in expected.items():
                if current.overlaps(desired) and not (network['Name'] == own_name and current == desired):
                    raise ValueError(
                        f'Monitoring subnet {desired} overlaps Docker network {network["Name"]} ({current})')


def check_docker_networks(root):
    config = settings(root)
    project = os.environ.get('VAULT_PROJECT', 'vault-chat')
    listed = subprocess.run(['docker', 'network', 'ls', '-q'], check=True,
                            capture_output=True, text=True).stdout.split()
    if not listed:
        return
    existing = json.loads(subprocess.run(['docker', 'network', 'inspect', *listed], check=True,
                                         capture_output=True, text=True).stdout)
    check_networks(config, existing, project)
    print('Monitoring subnets do not overlap existing Docker networks')


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o755)
    temporary = path.with_suffix('.next')
    temporary.write_text(json.dumps(data, indent=2) + '\n')
    temporary.chmod(0o644)
    temporary.replace(path)


def write_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o755)
    temporary = path.with_suffix('.next')
    temporary.write_text(content)
    temporary.chmod(0o644)
    temporary.replace(path)


def write_alert_rules(root, probes):
    template = Path(__file__).resolve().parents[2] / 'deployments/monitoring/alerts.yml'
    lines = [template.read_text().rstrip(), '', '  - name: vault-chat-probe-presence', '    rules:']
    for job, target in probes:
        expression = f'absent(probe_success{{job={json.dumps(job)},instance={json.dumps(target)}}})'
        labels = json.dumps({'severity': 'critical', 'job': job, 'instance': target})
        lines.extend([
            '      - alert: DependencyProbeMissing',
            f'        expr: {expression}',
            '        for: 5m',
            f'        labels: {labels}',
            f'        annotations: {{summary: {json.dumps("No probe series for " + target)}}}',
        ])
    write_text(root / 'deployments/monitoring/runtime/alerts.yml', '\n'.join(lines) + '\n')


def write_monitoring_env(path, content):
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            descriptor = None
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def initialize(root):
    """Initialize shared settings and credentials without rendering or starting Compose."""
    root = Path(root)
    env = root / '.env.monitoring'
    password = root / 'secrets/grafana_admin_password'
    private = root / 'secrets/monitoring'
    for path in (env, password):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError(f'Unsafe monitoring file: {path.name}')
    if password.parent.is_symlink() or private.is_symlink() or (private.exists() and not private.is_dir()):
        raise ValueError('Unsafe monitoring secrets directory')
    config = settings(root)
    ipaddress.IPv4Address(values(root / '.env.vps')['PUBLIC_IP'])
    if not env.exists():
        fd = os.open(env, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(''.join(f'{key}={value}\n' for key, value in DEFAULTS.items()))
    else:
        supplied = values(env)
        updates = {}
        if is_legacy_events_default(supplied):
            updates = {key: NETWORK_DEFAULTS[key] for key in LEGACY_EVENTS_DEFAULTS}
        missing = {key: value for key, value in DEFAULTS.items()
                   if key not in supplied and key not in updates}
        if updates or missing:
            lines = []
            for line in env.read_text().splitlines():
                if line and not line.startswith('#') and '=' in line:
                    key = line.split('=', 1)[0]
                    if key in updates:
                        line = f'{key}={updates[key]}'
                lines.append(line)
            content = '\n'.join(lines)
            if content and not content.endswith('\n'):
                content += '\n'
            content += ''.join(f'{key}={value}\n' for key, value in missing.items())
            write_monitoring_env(env, content)
    env.chmod(0o600)
    password.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not password.exists():
        fd = os.open(password, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(secrets.token_urlsafe(32) + '\n')
    private.mkdir(mode=0o700, parents=True, exist_ok=True)
    return config


def render(root):
    root = Path(root)
    config = initialize(root)
    ip = str(ipaddress.IPv4Address(values(root / '.env.vps')['PUBLIC_IP']))
    runtime = root / 'deployments/monitoring/runtime'
    jobs = []
    # Each Gateway replica is one target of the gateway job.
    for name, keys, port in [('auth', ['AUTH_METRICS_IPV4_ADDRESS'], 9100), ('chat', ['CHAT_METRICS_IPV4_ADDRESS'], 9100),
                             ('media', ['MEDIA_METRICS_IPV4_ADDRESS'], 9100),
                             ('gateway', ['GATEWAY_METRICS_IPV4_ADDRESS', 'GATEWAY_2_METRICS_IPV4_ADDRESS'], 9100),
                             ('calls', ['CALLS_METRICS_IPV4_ADDRESS'], 50056)]:
        jobs.append({'job_name': name, 'sample_limit': 15000, 'body_size_limit': '8MB',
                     'static_configs': [{'targets': [f'{config[key]}:{port}' for key in keys], 'labels': {'service': name}}]})
    for name, key in [('node', 'NODE_EXPORTER_PORT'), ('alertmanager', 'ALERTMANAGER_PORT'),
                      ('grafana', 'GRAFANA_PORT'), ('blackbox', 'BLACKBOX_PORT'), ('prometheus', 'PROMETHEUS_PORT')]:
        jobs.append({'job_name': name, 'sample_limit': 15000, 'body_size_limit': '8MB',
                     'static_configs': [{'targets': [f'127.0.0.1:{config[key]}'], 'labels': {'service': name}}]})
    probes = [('gateway-ready', f'https://{ip}/ready'),
              ('storage-ready', f'http://{config["MINIO_IPV4_ADDRESS"]}:9000/minio/health/ready')]
    data_targets = [f'{config["REDIS_IPV4_ADDRESS"]}:6379', f'{config["POSTGRES_IPV4_ADDRESS"]}:5432',
                    f'{config["CHAT_POSTGRES_IPV4_ADDRESS"]}:5432', f'{config["MEDIA_POSTGRES_IPV4_ADDRESS"]}:5432']
    probes.extend(('data-tcp', target) for target in data_targets)
    for name, module, targets in [('gateway-ready', 'https_ready', [probes[0][1]]),
                                  ('storage-ready', 'http_ready', [probes[1][1]]),
                                  ('data-tcp', 'tcp', data_targets)]:
        jobs.append({'job_name': name, 'metrics_path': '/probe', 'params': {'module': [module]},
                     'static_configs': [{'targets': targets}], 'relabel_configs': [
                         {'source_labels': ['__address__'], 'target_label': '__param_target'},
                         {'source_labels': ['__param_target'], 'target_label': 'instance'},
                         {'target_label': '__address__', 'replacement': f'127.0.0.1:{config["BLACKBOX_PORT"]}'}]})
    write_json(runtime / 'prometheus.yml', {'global': {'scrape_interval': '15s', 'scrape_timeout': '7s', 'evaluation_interval': '15s'},
        'rule_files': ['/etc/prometheus/alerts.yml'], 'alerting': {'alertmanagers': [
            {'static_configs': [{'targets': [f'127.0.0.1:{config["ALERTMANAGER_PORT"]}']}]}]}, 'scrape_configs': jobs})
    write_alert_rules(root, probes)
    receiver = {'name': 'notifications', 'webhook_configs': [{'url': f'http://127.0.0.1:{config["ALERT_JOURNAL_PORT"]}/alerts', 'send_resolved': True, 'max_alerts': 50}]}
    private = root / 'secrets/monitoring'
    private.mkdir(mode=0o700, parents=True, exist_ok=True)
    token, chat = private / 'telegram_token', private / 'telegram_chat_id'
    if token.exists() != chat.exists():
        raise ValueError('Telegram requires both telegram_token and telegram_chat_id files')
    if token.exists():
        chat_id = int(chat.read_text().strip())
        if not chat_id or not -(2**63) <= chat_id < 2**63 or not token.read_text().strip():
            raise ValueError('Invalid Telegram settings')
        receiver['telegram_configs'] = [{'bot_token_file': '/run/secrets/monitoring/telegram_token',
            'chat_id': chat_id, 'send_resolved': True, 'message': '{{ .Status }}: {{ .CommonLabels.alertname }}\n{{ .CommonAnnotations.summary }}'}]
    write_json(runtime / 'alertmanager.yml', {'route': {'receiver': 'notifications', 'group_by': ['alertname', 'job', 'service'],
        'group_wait': '10s', 'group_interval': '30s', 'repeat_interval': '4h'}, 'receivers': [receiver]})
    write_json(runtime / 'datasources/default.yml', {'apiVersion': 1, 'datasources': [
        {'name': 'Prometheus', 'uid': 'vault-prometheus', 'type': 'prometheus', 'access': 'proxy',
         'url': f'http://127.0.0.1:{config["PROMETHEUS_PORT"]}', 'isDefault': True, 'editable': False},
        {'name': 'Alertmanager', 'uid': 'vault-alertmanager', 'type': 'alertmanager', 'access': 'proxy',
         'url': f'http://127.0.0.1:{config["ALERTMANAGER_PORT"]}', 'jsonData': {'implementation': 'prometheus'}, 'editable': False}]})
    print('Monitoring configuration rendered; credentials preserved')


def ready(root):
    config = settings(root)
    pending = {'PROMETHEUS_PORT': '/-/ready', 'ALERTMANAGER_PORT': '/-/ready', 'GRAFANA_PORT': '/api/health',
               'BLACKBOX_PORT': '/-/healthy', 'NODE_EXPORTER_PORT': '/metrics', 'ALERT_JOURNAL_PORT': '/health'}
    for _ in range(60):
        for key, path in list(pending.items()):
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{config[key]}{path}', timeout=2) as response:
                    if response.status == 200:
                        del pending[key]
            except OSError:
                pass
        if not pending:
            print('All monitoring endpoints ready')
            return
        time.sleep(2)
    raise RuntimeError('Monitoring endpoints not ready: ' + ', '.join(pending))


if __name__ == '__main__':
    root = Path(sys.argv[1])
    if len(sys.argv) > 2 and sys.argv[2] == 'check-networks':
        check_docker_networks(root)
    elif len(sys.argv) > 2 and sys.argv[2] == 'ready':
        ready(root)
    else:
        render(root)
