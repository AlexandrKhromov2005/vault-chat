"""Pure k3s monitoring workload checker.

The module builds the loopback-only ``k3s kubectl port-forward`` command for
the ``vault-chat-monitoring`` Deployment and validates the resulting local
monitoring endpoints and Prometheus/Grafana APIs.  It never starts a
subprocess, reads secret files, or performs network I/O by itself: callers
inject a request callable (by default a direct, non-redirecting opener) and the
Grafana password.  Errors never include the password or a response body.
"""
from __future__ import annotations

import base64
from collections.abc import Mapping
import ipaddress
import json
import math
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

NAMESPACE = 'vault-chat-monitoring'
DEPLOYMENT = 'deployment/vault-monitoring'
PORT_FORWARD_ADDRESS = '127.0.0.1'
GRAFANA_DATASOURCE_UID = 'vault-prometheus'
GRAFANA_USER = 'admin'
GATEWAY_MIN_REPLICAS = 3
GATEWAY_READY_PATH = '/ready'
PROMETHEUS_QUERY_PATH = '/api/v1/query'
GRAFANA_HEALTH_PATH = '/api/datasources/uid/vault-prometheus/health'
GRAFANA_QUERY_PATH = '/api/ds/query'
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_TIMEOUT = 60.0
DEFAULT_REQUEST_TIMEOUT = 5.0
DEFAULT_RETRY_INTERVAL = 2.0

PORT_KEYS = (
    'PROMETHEUS_PORT',
    'ALERTMANAGER_PORT',
    'GRAFANA_PORT',
    'NODE_EXPORTER_PORT',
    'BLACKBOX_PORT',
    'ALERT_JOURNAL_PORT',
)
LOOPBACK_ENDPOINTS = (
    ('prometheus', 'PROMETHEUS_PORT', '/-/ready'),
    ('alertmanager', 'ALERTMANAGER_PORT', '/-/ready'),
    ('grafana', 'GRAFANA_PORT', '/api/health'),
    ('node-exporter', 'NODE_EXPORTER_PORT', '/metrics'),
    ('blackbox', 'BLACKBOX_PORT', '/-/healthy'),
    ('alert-journal', 'ALERT_JOURNAL_PORT', '/health'),
)
APP_JOBS = ('auth', 'chat', 'media', 'calls')
LOCAL_JOBS = ('node', 'alertmanager', 'grafana', 'blackbox', 'prometheus')
SERVICE_DOMAIN = 'vault-chat.svc.cluster.local'
MINIO_READY_URL = f'http://minio.{SERVICE_DOMAIN}:9000/minio/health/ready'
DATA_TCP_TARGETS = (
    f'redis.{SERVICE_DOMAIN}:6379',
    f'auth-postgres.{SERVICE_DOMAIN}:5432',
    f'chat-postgres.{SERVICE_DOMAIN}:5432',
    f'media-postgres.{SERVICE_DOMAIN}:5432',
    f'calls-postgres.{SERVICE_DOMAIN}:5432',
)
NODE_LOAD_QUERY = 'node_load15'
APP_UP_QUERY = 'up{job=~"auth|chat|media|calls|gateway"}'
LOCAL_UP_QUERY = 'up{job=~"node|alertmanager|grafana|blackbox|prometheus"}'
STORAGE_PROBE_QUERY = 'probe_success{job="storage-ready"}'
DATA_TCP_PROBE_QUERY = 'probe_success{job="data-tcp"}'
GATEWAY_READY_PROBE_QUERY = 'probe_success{job="gateway-ready"}'


class CheckError(RuntimeError):
    """Sanitized monitoring check failure; never contains secrets or bodies."""


MonitoringCheckError = CheckError


def _validated_ports(settings: Mapping[str, Any]) -> dict[str, int]:
    if not isinstance(settings, Mapping):
        raise ValueError('settings must be a mapping')
    ports: dict[str, int] = {}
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


def port_forward_command(settings: Mapping[str, Any]) -> list[str]:
    """Build the loopback-only port-forward command for all six ports."""
    ports = _validated_ports(settings)
    return [
        'k3s', 'kubectl', '-n', NAMESPACE,
        'port-forward', '--address', PORT_FORWARD_ADDRESS, DEPLOYMENT,
        *(f'{ports[key]}:{ports[key]}' for key in PORT_KEYS),
    ]


def endpoint_urls(settings: Mapping[str, Any]) -> dict[str, str]:
    """Return the six loopback endpoint URLs from validated port settings."""
    ports = _validated_ports(settings)
    return {
        name: f'http://127.0.0.1:{ports[port_key]}{path}'
        for name, port_key, path in LOOPBACK_ENDPOINTS
    }


def _validated_timeout(value: Any, name: str, *, allow_zero: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f'{name} must be a finite number')
    number = float(value)
    if not math.isfinite(number) or (number < 0 if allow_zero else number <= 0):
        boundary = 'non-negative' if allow_zero else 'positive'
        raise ValueError(f'{name} must be a finite {boundary} number')
    return number


def _validated_public_ip(public_ip: Any) -> str:
    if not isinstance(public_ip, str):
        raise ValueError('public_ip must be an IPv4 address for post-edge checks')
    try:
        return str(ipaddress.IPv4Address(public_ip))
    except ipaddress.AddressValueError:
        raise ValueError('public_ip must be an IPv4 address for post-edge checks') from None


def _gateway_ready_target(public_ip: Any) -> str:
    return f'https://{_validated_public_ip(public_ip)}{GATEWAY_READY_PATH}'


def _response_parts(response: Any, label: str) -> tuple[int, bytes]:
    if isinstance(response, tuple) and len(response) == 2:
        status, body = response
    else:
        status = getattr(response, 'status', None)
        if status is None:
            getcode = getattr(response, 'getcode', None)
            status = getcode() if callable(getcode) else None
        body: Any = b''
        read_failed = False
        read = getattr(response, 'read', None)
        if callable(read):
            try:
                body = read(MAX_RESPONSE_BYTES + 1)
            except Exception:
                read_failed = True
        close = getattr(response, 'close', None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
        if read_failed:
            raise CheckError(f'{label} request failed')
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        raise CheckError(f'{label} returned an invalid HTTP status')
    if isinstance(body, str):
        body = body.encode('utf-8')
    elif isinstance(body, bytearray):
        body = bytes(body)
    elif not isinstance(body, bytes):
        raise CheckError(f'{label} returned an invalid response')
    if len(body) > MAX_RESPONSE_BYTES:
        raise CheckError(f'{label} response exceeded the size limit')
    return status, body


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward a Grafana Authorization header across a redirect.
        return None


def _direct_opener():
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect(),
    ).open


def _perform_request(
    request: Any,
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None,
    data: bytes | None,
    timeout: float,
    label: str,
) -> tuple[int, bytes]:
    if request is not None and not callable(request):
        raise TypeError('request must be callable')
    opener = _direct_opener() if request is None else request
    request_object = urllib.request.Request(
        url, data=data, headers=dict(headers or {}), method=method,
    )
    response = None
    failed = False
    http_error_failed = False
    http_error_status: Any = None
    try:
        response = opener(request_object, timeout=timeout)
    except urllib.error.HTTPError as error:
        http_error_status = getattr(error, 'code', None)
        close = getattr(error, 'close', None)
        if callable(close):
            try:
                close()
            except Exception:
                http_error_failed = True
    except Exception:
        failed = True
    if failed:
        raise CheckError(f'{label} request failed')
    if http_error_status is not None or http_error_failed:
        if http_error_failed:
            raise CheckError(f'{label} request failed')
        if (
            isinstance(http_error_status, bool)
            or not isinstance(http_error_status, int)
            or not 100 <= http_error_status <= 599
        ):
            raise CheckError(f'{label} returned an invalid HTTP status')
        return http_error_status, b''
    return _response_parts(response, label)


def _decode_json(body: bytes, label: str) -> Any:
    failed = False
    payload: Any = None
    try:
        payload = json.loads(body.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        failed = True
    if failed:
        raise CheckError(f'{label} returned invalid JSON')
    return payload


def _request_json(
    request: Any,
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None,
    data: bytes | None,
    timeout: float,
    label: str,
) -> Any:
    status, body = _perform_request(
        request, method, url,
        headers=headers, data=data, timeout=timeout, label=label,
    )
    if status != 200:
        raise CheckError(f'{label} returned HTTP {status}')
    return _decode_json(body, label)


def _finite_number(raw: Any, label: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        raise CheckError(f'{label} returned a non-numeric value')
    failed = False
    value = 0.0
    try:
        value = float(raw)
    except (TypeError, ValueError):
        failed = True
    if failed:
        raise CheckError(f'{label} returned a non-numeric value')
    if not math.isfinite(value):
        raise CheckError(f'{label} returned a non-finite value')
    return value


def _parse_instant_vector(payload: Any, label: str) -> list[tuple[dict[str, Any], float]]:
    if not isinstance(payload, Mapping):
        raise CheckError(f'{label} returned an invalid response')
    if payload.get('status') != 'success':
        raise CheckError(f'{label} did not succeed')
    data = payload.get('data')
    if not isinstance(data, Mapping) or data.get('resultType') != 'vector':
        raise CheckError(f'{label} did not return an instant vector')
    result = data.get('result')
    if not isinstance(result, list):
        raise CheckError(f'{label} returned invalid results')
    samples: list[tuple[dict[str, Any], float]] = []
    for item in result:
        if not isinstance(item, Mapping):
            raise CheckError(f'{label} returned an invalid sample')
        metric = item.get('metric')
        value = item.get('value')
        if not isinstance(metric, Mapping):
            raise CheckError(f'{label} returned a sample without labels')
        if not isinstance(value, list) or len(value) != 2:
            raise CheckError(f'{label} returned an invalid sample value')
        samples.append((dict(metric), _finite_number(value[1], label)))
    return samples


def _require_metric(metric: Mapping[str, Any], name: str, label: str) -> None:
    if metric.get('__name__') != name:
        raise CheckError(f'{label} returned an unexpected metric')


def check_endpoints(
    settings: Mapping[str, Any],
    *,
    request: Any = None,
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
) -> None:
    timeout = _validated_timeout(request_timeout, 'request_timeout', allow_zero=False)
    urls = endpoint_urls(settings)
    for name, _, _ in LOOPBACK_ENDPOINTS:
        status, _ = _perform_request(
            request, 'GET', urls[name],
            headers=None, data=None, timeout=timeout,
            label=f'{name} loopback endpoint',
        )
        if status != 200:
            raise CheckError(f'{name} loopback endpoint returned HTTP {status}')


def _query_prometheus(
    settings: Mapping[str, Any],
    query: str,
    *,
    request: Any,
    request_timeout: float,
    label: str,
) -> list[tuple[dict[str, Any], float]]:
    ports = _validated_ports(settings)
    query_string = urllib.parse.urlencode({'query': query})
    url = (
        f'http://127.0.0.1:{ports["PROMETHEUS_PORT"]}'
        f'{PROMETHEUS_QUERY_PATH}?{query_string}'
    )
    payload = _request_json(
        request, 'GET', url,
        headers=None, data=None, timeout=request_timeout, label=label,
    )
    return _parse_instant_vector(payload, label)


def _check_application_jobs(samples: list[tuple[dict[str, Any], float]]) -> None:
    label = 'Prometheus application UP query'
    if not samples:
        raise CheckError(f'{label} returned no samples')
    grouped: dict[str, list[Mapping[str, Any]]] = {}
    expected = {*APP_JOBS, 'gateway'}
    for metric, value in samples:
        _require_metric(metric, 'up', label)
        job = metric.get('job')
        if job not in expected:
            raise CheckError(f'{label} returned an unexpected job')
        if value != 1:
            raise CheckError(f'Prometheus job {job} is not UP')
        grouped.setdefault(job, []).append(metric)
    for job in APP_JOBS:
        if not grouped.get(job):
            raise CheckError(f'Prometheus job {job} is missing or not UP')
    gateway = grouped.get('gateway', [])
    if len(gateway) < GATEWAY_MIN_REPLICAS:
        raise CheckError('Prometheus gateway has fewer than 3 UP replicas')
    instances = {metric.get('instance') for metric in gateway}
    if (
        any(not isinstance(instance, str) or not instance for instance in instances)
        or len(instances) < GATEWAY_MIN_REPLICAS
    ):
        raise CheckError('Prometheus gateway replicas are not distinct')


def _check_local_jobs(samples: list[tuple[dict[str, Any], float]]) -> None:
    label = 'Prometheus exporter UP query'
    if not samples:
        raise CheckError(f'{label} returned no samples')
    found: set[str] = set()
    for metric, value in samples:
        _require_metric(metric, 'up', label)
        job = metric.get('job')
        if job not in LOCAL_JOBS:
            raise CheckError(f'{label} returned an unexpected job')
        if value != 1:
            raise CheckError(f'Prometheus exporter job {job} is not UP')
        found.add(job)
    missing = set(LOCAL_JOBS) - found
    if missing:
        raise CheckError('Missing UP exporter jobs: ' + ', '.join(sorted(missing)))


def _check_storage_probe(samples: list[tuple[dict[str, Any], float]]) -> None:
    label = 'Prometheus storage-ready probe query'
    if not samples:
        raise CheckError(f'{label} returned no samples')
    found = False
    for metric, value in samples:
        _require_metric(metric, 'probe_success', label)
        if metric.get('job') != 'storage-ready':
            raise CheckError(f'{label} returned an unexpected job')
        if metric.get('instance') != MINIO_READY_URL:
            raise CheckError(f'{label} returned an unexpected target')
        if value != 1:
            raise CheckError('storage-ready probe is not successful')
        found = True
    if not found:
        raise CheckError(f'{label} returned no samples')


def _check_data_probes(samples: list[tuple[dict[str, Any], float]], *, cnpg: bool = False) -> None:
    label = 'Prometheus data-tcp probe query'
    if not samples:
        raise CheckError(f'{label} returned no samples')
    seen: set[str] = set()
    expected = {DATA_TCP_TARGETS[0]} if cnpg else set(DATA_TCP_TARGETS)
    for metric, value in samples:
        _require_metric(metric, 'probe_success', label)
        if metric.get('job') != 'data-tcp':
            raise CheckError(f'{label} returned an unexpected job')
        instance = metric.get('instance')
        if instance not in expected:
            raise CheckError(f'{label} returned an unexpected target')
        if value != 1:
            raise CheckError(f'data-tcp probe failed for {instance}')
        seen.add(instance)
    missing = expected - seen
    if missing:
        raise CheckError('Missing data-tcp probes: ' + ', '.join(sorted(missing)))


def _check_gateway_ready_probe(
    samples: list[tuple[dict[str, Any], float]],
    expected_instance: str,
) -> None:
    label = 'Prometheus gateway-ready probe query'
    if not samples:
        raise CheckError(f'{label} returned no samples')
    found = False
    for metric, value in samples:
        _require_metric(metric, 'probe_success', label)
        if metric.get('job') != 'gateway-ready':
            raise CheckError(f'{label} returned an unexpected job')
        if metric.get('instance') != expected_instance:
            raise CheckError(f'{label} returned an unexpected target')
        if value != 1:
            raise CheckError('gateway-ready probe is not successful')
        found = True
    if not found:
        raise CheckError(f'{label} returned no samples')


def _check_cnpg_members(samples, role_samples):
    jobs = {'postgres-auth', 'postgres-chat', 'postgres-media', 'postgres-calls'}
    by_job = {j: set() for j in jobs}
    role_by_job = {j: {} for j in jobs}
    for metric, value in samples:
        _require_metric(metric, 'up', 'CNPG UP')
        job, instance = metric.get('job'), metric.get('instance')
        if job not in jobs or not isinstance(instance, str) or not instance or value != 1 or instance in by_job[job]:
            raise CheckError('CNPG native HTTPS scrape target unhealthy or unexpected')
        by_job[job].add(instance)
    for metric, value in role_samples:
        _require_metric(metric, 'cnpg_pg_replication_in_recovery', 'CNPG role')
        job, instance = metric.get('job'), metric.get('instance')
        if job not in jobs or instance not in by_job[job] or value not in (0, 1) or instance in role_by_job[job]:
            raise CheckError('CNPG native role series missing or unexpected')
        role_by_job[job][instance] = value
    for job in jobs:
        if len(by_job[job]) != 3 or set(role_by_job[job]) != by_job[job] or sorted(role_by_job[job].values()) != [0, 1, 1]:
            raise CheckError(f'CNPG topology unhealthy for {job}')


def check_prometheus(
    settings: Mapping[str, Any],
    *,
    request: Any = None,
    public_ip: str | None = None,
    post_edge: bool = False,
    cnpg: bool = False,
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
) -> None:
    timeout = _validated_timeout(request_timeout, 'request_timeout', allow_zero=False)
    gateway_ready_target = _gateway_ready_target(public_ip) if post_edge else None

    samples = _query_prometheus(
        settings, NODE_LOAD_QUERY,
        request=request, request_timeout=timeout, label='Prometheus node_load15 query',
    )
    if not samples:
        raise CheckError('Prometheus node_load15 query returned no samples')
    for metric, _ in samples:
        _require_metric(metric, 'node_load15', 'Prometheus node_load15 query')

    samples = _query_prometheus(
        settings, APP_UP_QUERY,
        request=request, request_timeout=timeout, label='Prometheus application UP query',
    )
    _check_application_jobs(samples)

    samples = _query_prometheus(
        settings, LOCAL_UP_QUERY,
        request=request, request_timeout=timeout, label='Prometheus exporter UP query',
    )
    _check_local_jobs(samples)

    samples = _query_prometheus(
        settings, STORAGE_PROBE_QUERY,
        request=request, request_timeout=timeout, label='Prometheus storage-ready probe query',
    )
    _check_storage_probe(samples)

    samples = _query_prometheus(
        settings, DATA_TCP_PROBE_QUERY,
        request=request, request_timeout=timeout, label='Prometheus data-tcp probe query',
    )
    _check_data_probes(samples, cnpg=cnpg)
    if cnpg:
        selector = '{job=~"postgres-auth|postgres-chat|postgres-media|postgres-calls"}'
        native_up = _query_prometheus(settings, 'up' + selector, request=request,
                                      request_timeout=timeout, label='CNPG UP')
        native_roles = _query_prometheus(settings, 'cnpg_pg_replication_in_recovery' + selector,
                                         request=request, request_timeout=timeout, label='CNPG role')
        _check_cnpg_members(native_up, native_roles)

    if gateway_ready_target is not None:
        samples = _query_prometheus(
            settings, GATEWAY_READY_PROBE_QUERY,
            request=request, request_timeout=timeout,
            label='Prometheus gateway-ready probe query',
        )
        _check_gateway_ready_probe(samples, gateway_ready_target)


def _normalize_user(user: Any) -> str:
    if (
        not isinstance(user, str)
        or not user
        or ':' in user
        or any(ord(character) < 32 or ord(character) == 127 for character in user)
    ):
        raise ValueError('Grafana user must be a non-empty string without a colon')
    return user


def _normalize_password(password: Any) -> str:
    if isinstance(password, bytes):
        failed = False
        text = ''
        try:
            text = password.decode('utf-8')
        except UnicodeDecodeError:
            failed = True
        if failed:
            raise ValueError('Grafana password must be valid UTF-8 text')
    elif isinstance(password, str):
        text = password
    else:
        raise ValueError('Grafana password must be text')
    # The mounted secret file ends with a newline generated by config.render().
    text = text.rstrip('\r\n')
    if not text:
        raise ValueError('Grafana password must not be empty')
    return text


def _grafana_headers(user: Any, password: Any) -> dict[str, str]:
    validated_user = _normalize_user(user)
    validated_password = _normalize_password(password)
    token = base64.b64encode(
        f'{validated_user}:{validated_password}'.encode('utf-8')
    ).decode('ascii')
    return {
        'Authorization': f'Basic {token}',
        'Accept': 'application/json',
    }


def _frame_value_indexes(frame: Mapping[str, Any], values: list[Any]) -> list[int]:
    schema = frame.get('schema')
    fields = schema.get('fields') if isinstance(schema, Mapping) else None
    if isinstance(fields, list) and len(fields) == len(values):
        indexes = []
        for index, field in enumerate(fields):
            if not isinstance(field, Mapping):
                continue
            name = field.get('name')
            field_type = field.get('type')
            if name != 'Time' and (name == 'Value' or field_type == 'number'):
                indexes.append(index)
        return indexes
    return []


def _validate_grafana_query(payload: Any) -> None:
    label = 'Grafana node_load15 query'
    if not isinstance(payload, Mapping):
        raise CheckError(f'{label} returned an invalid response')
    results = payload.get('results')
    if not isinstance(results, Mapping):
        raise CheckError(f'{label} returned invalid results')
    result = results.get('A')
    if not isinstance(result, Mapping):
        raise CheckError(f'{label} returned no query result')
    if result.get('error'):
        raise CheckError(f'{label} failed')
    status = result.get('status')
    if status is not None and status != 200:
        raise CheckError(f'{label} returned an invalid status')
    frames = result.get('frames')
    if not isinstance(frames, list) or not frames:
        raise CheckError(f'{label} returned no frames')
    points: list[float] = []
    for frame in frames:
        if not isinstance(frame, Mapping):
            raise CheckError(f'{label} returned an invalid frame')
        data = frame.get('data')
        if not isinstance(data, Mapping):
            raise CheckError(f'{label} returned an invalid frame')
        values = data.get('values')
        if not isinstance(values, list) or not values:
            continue
        for index in _frame_value_indexes(frame, values):
            column = values[index]
            if not isinstance(column, list):
                raise CheckError(f'{label} returned invalid points')
            for raw in column:
                if raw is None:
                    continue
                points.append(_finite_number(raw, label))
    if not points:
        raise CheckError(f'{label} returned no points')


def check_grafana(
    settings: Mapping[str, Any],
    password: Any,
    *,
    request: Any = None,
    user: str = GRAFANA_USER,
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
) -> None:
    timeout = _validated_timeout(request_timeout, 'request_timeout', allow_zero=False)
    ports = _validated_ports(settings)
    headers = _grafana_headers(user, password)
    base = f'http://127.0.0.1:{ports["GRAFANA_PORT"]}'

    health = _request_json(
        request, 'GET', base + GRAFANA_HEALTH_PATH,
        headers=headers, data=None, timeout=timeout,
        label='Grafana datasource health',
    )
    if not isinstance(health, Mapping) or health.get('status') != 'OK':
        raise CheckError('Grafana datasource vault-prometheus health status is not OK')

    query_payload = {
        'from': 'now-5m',
        'to': 'now',
        'queries': [{
            'refId': 'A',
            'datasource': {'type': 'prometheus', 'uid': GRAFANA_DATASOURCE_UID},
            'expr': NODE_LOAD_QUERY,
            'instant': True,
            'range': False,
        }],
    }
    query_headers = {**headers, 'Content-Type': 'application/json'}
    response = _request_json(
        request, 'POST', base + GRAFANA_QUERY_PATH,
        headers=query_headers,
        data=json.dumps(query_payload).encode('utf-8'),
        timeout=timeout,
        label='Grafana node_load15 query',
    )
    _validate_grafana_query(response)


def _read_clock(clock: Any) -> float:
    failed = False
    value = 0.0
    try:
        value = float(clock())
    except Exception:
        failed = True
    if failed:
        raise CheckError('monitoring check clock failed')
    if not math.isfinite(value):
        raise CheckError('monitoring check clock returned a non-finite value')
    return value


def check(
    settings: Mapping[str, Any],
    password: Any = None,
    *,
    grafana_password: Any = None,
    request: Any = None,
    public_ip: str | None = None,
    post_edge: bool = False,
    cnpg: bool = False,
    user: str = GRAFANA_USER,
    timeout: float = DEFAULT_TIMEOUT,
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
    retry_interval: float = DEFAULT_RETRY_INTERVAL,
    attempts: int | None = None,
    clock: Any = None,
    sleep: Any = None,
) -> None:
    """Validate loopback monitoring endpoints, Prometheus and Grafana APIs.

    ``request`` is an injected stdlib-compatible callable accepting a
    ``urllib.request.Request`` and a ``timeout`` keyword.  Overall checks are
    retried until ``timeout`` seconds or at most ``attempts`` passes; both
    ``clock`` and ``sleep`` can be injected for deterministic tests.
    """
    _validated_ports(settings)
    if password is None:
        password = grafana_password
    elif grafana_password is not None:
        raise ValueError('Specify the Grafana password once')
    if password is None:
        raise ValueError('Grafana password is required')
    _normalize_password(password)
    _normalize_user(user)
    if request is not None and not callable(request):
        raise TypeError('request must be callable')
    if post_edge:
        _gateway_ready_target(public_ip)

    overall_timeout = _validated_timeout(timeout, 'timeout', allow_zero=True)
    per_request_timeout = _validated_timeout(
        request_timeout, 'request_timeout', allow_zero=False,
    )
    interval = _validated_timeout(retry_interval, 'retry_interval', allow_zero=True)
    if attempts is not None:
        if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 1:
            raise ValueError('attempts must be a positive integer')
        max_attempts = attempts
    elif interval > 0 and overall_timeout > 0:
        max_attempts = int(math.ceil(overall_timeout / interval)) + 1
    else:
        max_attempts = 1
    clock_fn = time.monotonic if clock is None else clock
    sleep_fn = time.sleep if sleep is None else sleep
    if not callable(clock_fn):
        raise TypeError('clock must be callable')
    if not callable(sleep_fn):
        raise TypeError('sleep must be callable')

    start = _read_clock(clock_fn)
    deadline = start + overall_timeout
    last_error: CheckError | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            check_endpoints(
                settings, request=request, request_timeout=per_request_timeout,
            )
            check_prometheus(
                settings,
                request=request,
                public_ip=public_ip,
                post_edge=post_edge,
                cnpg=cnpg,
                request_timeout=per_request_timeout,
            )
            check_grafana(
                settings, password,
                request=request, user=user, request_timeout=per_request_timeout,
            )
            return None
        except CheckError as error:
            last_error = error
        if attempt >= max_attempts:
            break
        remaining = deadline - _read_clock(clock_fn)
        if remaining <= 0:
            break
        delay = min(interval, remaining) if interval > 0 else 0.0
        sleep_failed = False
        if delay > 0:
            try:
                sleep_fn(delay)
            except Exception:
                sleep_failed = True
        if sleep_failed:
            raise CheckError('monitoring check retry sleep failed')
        if _read_clock(clock_fn) > deadline:
            break
    if last_error is not None:
        raise CheckError(str(last_error))
    raise CheckError('monitoring check did not run')


# Common names used by callers/tests.
command = port_forward_command
port_forward = port_forward_command
verify = check
verify_endpoints = check_endpoints
verify_prometheus = check_prometheus
verify_grafana = check_grafana


__all__ = [
    'APP_JOBS',
    'CheckError',
    'DATA_TCP_TARGETS',
    'DEFAULT_RETRY_INTERVAL',
    'DEFAULT_REQUEST_TIMEOUT',
    'DEFAULT_TIMEOUT',
    'DEPLOYMENT',
    'GATEWAY_MIN_REPLICAS',
    'GRAFANA_DATASOURCE_UID',
    'LOCAL_JOBS',
    'LOOPBACK_ENDPOINTS',
    'MINIO_READY_URL',
    'MonitoringCheckError',
    'NAMESPACE',
    'PORT_KEYS',
    'check',
    'check_endpoints',
    'check_grafana',
    'check_prometheus',
    'command',
    'endpoint_urls',
    'port_forward',
    'port_forward_command',
    'verify',
    'verify_endpoints',
    'verify_grafana',
    'verify_prometheus',
]
