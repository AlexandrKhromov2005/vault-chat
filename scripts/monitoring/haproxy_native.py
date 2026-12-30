"""Publish a bounded subset of HAProxy's native metrics as a textfile.

The exporter listens only on loopback and serves an unauthenticated GET
``/metrics``.  The collector connects directly with ``HTTPConnection`` (no
proxy handling and no redirect following), reads at most 1 MiB with a two
second socket timeout, keeps only the three gateway families that are needed,
and atomically replaces ``haproxy.prom``.  A failed scrape replaces previous
samples with ``haproxy_scrape_success 0`` so stale values are never retained.
"""
from __future__ import annotations

import http.client
import math
import os
from pathlib import Path
import re
import tempfile
import time

HOST = '127.0.0.1'
PORT = 19101
PATH = '/metrics'
TIMEOUT_SECONDS = 2
MAX_RESPONSE_BYTES = 1024 * 1024
OUTPUT_NAME = 'haproxy.prom'
TARGET_PROXY = 'gateways'

METRIC_SESSIONS = 'haproxy_backend_current_sessions'
METRIC_SERVER_STATUS = 'haproxy_server_status'
METRIC_ERRORS = 'haproxy_backend_connection_errors_total'
NATIVE_METRICS = (METRIC_SESSIONS, METRIC_SERVER_STATUS, METRIC_ERRORS)
SCRAPE_SUCCESS_METRIC = 'haproxy_scrape_success'
SCRAPE_TIMESTAMP_METRIC = 'haproxy_scrape_timestamp_seconds'

_METRIC_NAME_RE = re.compile(r'[a-zA-Z_:][a-zA-Z0-9_:]*\Z')
_LABEL_NAME_RE = re.compile(r'[a-zA-Z_][a-zA-Z0-9_]*\Z')
_SAFE_LABEL_VALUE_RE = re.compile(r'[A-Za-z0-9_.:-]{1,128}\Z')
_NUMBER_RE = re.compile(
    r'[+-]?(?:(?:\d+(?:\.\d*)?)|(?:\.\d+))(?:[eE][+-]?\d+)?\Z'
)
_FAMILY_LABELS = {
    METRIC_SESSIONS: frozenset({'proxy'}),
    METRIC_SERVER_STATUS: frozenset({'proxy', 'server', 'state'}),
    METRIC_ERRORS: frozenset({'proxy'}),
}


class ScrapeError(ValueError):
    """The bounded scrape or its metric text failed validation."""


def _format_number(value: float) -> str:
    if value == int(value):
        return str(int(value))
    return format(value, '.17g')


def fetch_metrics(
    *,
    host: str = HOST,
    port: int = PORT,
    path: str = PATH,
    timeout: float = TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> str:
    """Fetch ``/metrics`` directly from the loopback exporter, bounded."""
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        try:
            connection.request('GET', path)
            response = connection.getresponse()
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            raise ScrapeError('HAProxy metrics request failed') from exc
        try:
            if response.status != 200:
                raise ScrapeError('HAProxy metrics endpoint returned non-200')
            declared = response.getheader('Content-Length')
            if declared is not None:
                try:
                    length = int(declared)
                except ValueError as exc:
                    raise ScrapeError('Invalid HAProxy response length') from exc
                if length < 0 or length > max_bytes:
                    raise ScrapeError('HAProxy response exceeds size limit')
            body = bytearray()
            while True:
                remaining = max_bytes + 1 - len(body)
                if remaining <= 0:
                    raise ScrapeError('HAProxy response exceeds size limit')
                try:
                    chunk = response.read(min(65536, remaining))
                except (OSError, http.client.HTTPException, TimeoutError) as exc:
                    raise ScrapeError('HAProxy metrics read failed') from exc
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise ScrapeError('HAProxy response exceeds size limit')
        finally:
            response.close()
    finally:
        connection.close()
    try:
        return bytes(body).decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ScrapeError('HAProxy metrics are not valid UTF-8') from exc


def _parse_labels(text: str, start: int) -> tuple[dict[str, str], int]:
    labels: dict[str, str] = {}
    index = start + 1
    if index < len(text) and text[index] == '}':
        return labels, index + 1
    while index < len(text):
        name_start = index
        while index < len(text) and text[index] not in '=,} \t':
            index += 1
        name = text[name_start:index]
        if not _LABEL_NAME_RE.fullmatch(name):
            raise ScrapeError('Unsafe HAProxy metric label name')
        if index >= len(text) or text[index] != '=':
            raise ScrapeError('Malformed HAProxy metric labels')
        index += 1
        if index >= len(text) or text[index] != '"':
            raise ScrapeError('Malformed HAProxy metric label value')
        index += 1
        value_start = index
        while index < len(text) and text[index] != '"':
            if text[index] == '\\' or ord(text[index]) < 0x20:
                raise ScrapeError('Unsafe HAProxy metric label value')
            index += 1
        if index >= len(text):
            raise ScrapeError('Unterminated HAProxy metric label value')
        value = text[value_start:index]
        if name in labels:
            raise ScrapeError('Duplicate HAProxy metric label')
        if not _SAFE_LABEL_VALUE_RE.fullmatch(value):
            raise ScrapeError('Unsafe HAProxy metric label value')
        labels[name] = value
        index += 1
        if index < len(text) and text[index] == ',':
            index += 1
            continue
        if index < len(text) and text[index] == '}':
            return labels, index + 1
        raise ScrapeError('Malformed HAProxy metric labels')
    raise ScrapeError('Unterminated HAProxy metric labels')


def _parse_sample(line: str, metric: str) -> tuple[dict[str, str], float, str]:
    index = len(metric)
    labels: dict[str, str] = {}
    if index < len(line) and line[index] == '{':
        labels, index = _parse_labels(line, index)
    if index >= len(line) or not line[index].isspace():
        raise ScrapeError('Malformed HAProxy metric sample')
    fields = line[index:].split()
    if len(fields) != 1 or not _NUMBER_RE.fullmatch(fields[0]):
        raise ScrapeError('Malformed HAProxy metric value')
    token = fields[0]
    value = float(token)
    if not math.isfinite(value):
        raise ScrapeError('Non-finite HAProxy metric value')
    if set(labels) != _FAMILY_LABELS[metric]:
        raise ScrapeError('Unexpected HAProxy metric labels')
    proxy = labels['proxy']
    if metric == METRIC_SERVER_STATUS:
        state = labels['state']
        if state != 'UP':
            return labels, value, token
        if value < 0:
            raise ScrapeError('Invalid HAProxy server status value')
    elif value < 0:
        raise ScrapeError('Invalid HAProxy metric value')
    if proxy == TARGET_PROXY:
        return labels, value, token
    return labels, value, token


def parse_metrics(text: str) -> dict[str, list[tuple[dict[str, str], float, str]]]:
    """Parse and strictly filter the supported HAProxy metric families."""
    if not isinstance(text, str):
        raise ScrapeError('HAProxy metrics must be text')
    samples: dict[str, list[tuple[dict[str, str], float, str]]] = {
        name: [] for name in NATIVE_METRICS
    }
    seen: set[tuple[str, tuple[tuple[str, str], ...]]] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        name_end = 0
        while name_end < len(line) and (
            line[name_end].isalnum() or line[name_end] in '_:'
        ):
            name_end += 1
        metric = line[:name_end]
        if not metric or not _METRIC_NAME_RE.fullmatch(metric):
            continue
        if metric not in NATIVE_METRICS:
            continue
        labels, value, token = _parse_sample(line, metric)
        if labels.get('proxy') != TARGET_PROXY:
            continue
        if metric == METRIC_SERVER_STATUS and labels.get('state') != 'UP':
            continue
        identity = (metric, tuple(sorted(labels.items())))
        if identity in seen:
            raise ScrapeError('Duplicate HAProxy metric sample')
        seen.add(identity)
        samples[metric].append((labels, value, token))
    for metric in NATIVE_METRICS:
        if not samples[metric]:
            raise ScrapeError(f'Missing expected HAProxy metric family: {metric}')
    return samples


def _status_lines(success: bool, timestamp: float) -> list[str]:
    return [
        f'# TYPE {SCRAPE_SUCCESS_METRIC} gauge',
        f'{SCRAPE_SUCCESS_METRIC} {1 if success else 0}',
        f'# TYPE {SCRAPE_TIMESTAMP_METRIC} gauge',
        f'{SCRAPE_TIMESTAMP_METRIC} {_format_number(float(timestamp))}',
    ]


def render_metrics(
    samples: dict[str, list[tuple[dict[str, str], float, str]]],
    timestamp: float,
) -> str:
    """Render validated samples and the successful scrape status atomically."""
    lines = [
        '# TYPE haproxy_backend_current_sessions gauge',
    ]
    for labels, _value, token in samples[METRIC_SESSIONS]:
        lines.append(
            f'haproxy_backend_current_sessions{{proxy="{labels["proxy"]}"}} {token}'
        )
    lines.append('# TYPE haproxy_backend_connection_errors_total counter')
    for labels, _value, token in samples[METRIC_ERRORS]:
        lines.append(
            'haproxy_backend_connection_errors_total'
            f'{{proxy="{labels["proxy"]}"}} {token}'
        )
    lines.append('# TYPE haproxy_server_status gauge')
    ordered = sorted(samples[METRIC_SERVER_STATUS], key=lambda item: item[0]['server'])
    for labels, _value, token in ordered:
        lines.append(
            'haproxy_server_status'
            f'{{proxy="{labels["proxy"]}",server="{labels["server"]}",'
            f'state="{labels["state"]}"}} {token}'
        )
    lines.extend(_status_lines(True, timestamp))
    return '\n'.join(lines) + '\n'


def render_failure(timestamp: float) -> str:
    """Render a scrape-failure textfile with no stale native samples."""
    return '\n'.join(_status_lines(False, timestamp)) + '\n'


def write_atomic(root: str | os.PathLike[str], content: str) -> Path:
    """Atomically replace ``haproxy.prom`` inside ``root`` with mode 0644."""
    directory = Path(root)
    directory.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=f'.{OUTPUT_NAME}.', suffix='.next', dir=directory
    )
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        target = directory / OUTPUT_NAME
        os.replace(temporary, target)
        return target
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _root(root: str | os.PathLike[str] | None) -> Path:
    if root is not None:
        return Path(root)
    return Path(os.environ.get('VAULT_METRICS_DIR', '/var/lib/vault-chat/metrics'))


def collect(
    root: str | os.PathLike[str] | None = None,
    *,
    now: float | None = None,
) -> bool:
    """Scrape, validate and atomically publish ``haproxy.prom``.

    Returns ``True`` when all expected families were present and finite.
    Any scrape or validation failure publishes failure status and timestamp
    without retaining previous samples.
    """
    timestamp = time.time() if now is None else float(now)
    try:
        raw = fetch_metrics()
        samples = parse_metrics(raw)
        content = render_metrics(samples, timestamp)
        success = True
    except Exception:
        content = render_failure(timestamp)
        success = False
    write_atomic(_root(root), content)
    return success


def remove(root: str | os.PathLike[str] | None = None) -> None:
    """Remove only ``haproxy.prom`` from the textfile directory."""
    (_root(root) / OUTPUT_NAME).unlink(missing_ok=True)


__all__ = [
    'HOST',
    'MAX_RESPONSE_BYTES',
    'METRIC_ERRORS',
    'METRIC_SERVER_STATUS',
    'METRIC_SESSIONS',
    'NATIVE_METRICS',
    'OUTPUT_NAME',
    'PATH',
    'PORT',
    'SCRAPE_SUCCESS_METRIC',
    'SCRAPE_TIMESTAMP_METRIC',
    'ScrapeError',
    'TARGET_PROXY',
    'TIMEOUT_SECONDS',
    'collect',
    'fetch_metrics',
    'parse_metrics',
    'remove',
    'render_failure',
    'render_metrics',
    'write_atomic',
]
