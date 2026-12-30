"""Collect only unlabeled native coturn aggregates from a private loopback endpoint."""
from __future__ import annotations

import math
import os
from pathlib import Path
import re
import tempfile
import time

try:
    from . import haproxy_native
except ImportError:
    import haproxy_native

HOST = '127.0.0.1'
PORT = 19641
OUTPUT_NAME = 'coturn.prom'
SCRAPE_SUCCESS_METRIC = 'coturn_scrape_success'
SCRAPE_TIMESTAMP_METRIC = 'coturn_scrape_timestamp_seconds'
GAUGES = ('turn_ratelimit_occupied_buckets', 'turn_ratelimit_total_buckets')
TRAFFIC = tuple('turn_total_traffic_' + m for m in
                ('rcvp', 'rcvb', 'sentp', 'sentb', 'peer_rcvp', 'peer_rcvb', 'peer_sentp', 'peer_sentb'))
COUNTERS = (*TRAFFIC, 'turn_ratelimit_hash_collisions')
TYPES = {**{name: 'gauge' for name in GAUGES}, **{name: 'counter' for name in COUNTERS}}
EXPOSED_NAMES = {
    'turn_total_traffic_rcvp': 'coturn_traffic_received_packets_total',
    'turn_total_traffic_rcvb': 'coturn_traffic_received_bytes_total',
    'turn_total_traffic_sentp': 'coturn_traffic_sent_packets_total',
    'turn_total_traffic_sentb': 'coturn_traffic_sent_bytes_total',
    'turn_total_traffic_peer_rcvp': 'coturn_peer_received_packets_total',
    'turn_total_traffic_peer_rcvb': 'coturn_peer_received_bytes_total',
    'turn_total_traffic_peer_sentp': 'coturn_peer_sent_packets_total',
    'turn_total_traffic_peer_sentb': 'coturn_peer_sent_bytes_total',
    'turn_ratelimit_occupied_buckets': 'coturn_ratelimit_occupied_buckets',
    'turn_ratelimit_total_buckets': 'coturn_ratelimit_total_buckets',
    'turn_ratelimit_hash_collisions': 'coturn_ratelimit_hash_collisions_total',
}
NUMBER = re.compile(r'^[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$')


def fetch_metrics() -> str:
    return haproxy_native.fetch_metrics(host=HOST, port=PORT)


def parse_metrics(raw: str) -> dict[str, str]:
    if len(raw.encode('utf-8')) > haproxy_native.MAX_RESPONSE_BYTES:
        raise ValueError('coturn response exceeds size limit')
    samples: dict[str, str] = {}
    types: dict[str, str] = {}
    for line in raw.splitlines():
        if line.startswith('# TYPE '):
            parts = line.split()
            if len(parts) == 4 and parts[2] in TYPES:
                name, kind = parts[2:]
                if name in types or kind != TYPES[name]:
                    raise ValueError('invalid coturn metric type')
                types[name] = kind
            continue
        if not line or line.startswith('#'):
            continue
        name = re.split(r'[\s{]', line, maxsplit=1)[0]
        if name not in TYPES:
            continue
        fields = line.split()
        if len(fields) != 2 or fields[0] != name or name in samples or not NUMBER.fullmatch(fields[1]):
            raise ValueError('invalid or duplicate coturn aggregate')
        value = float(fields[1])
        if not math.isfinite(value) or value < 0:
            raise ValueError('invalid coturn metric value')
        samples[name] = fields[1]
    if not set(GAUGES).issubset(samples) or any(types.get(n) != TYPES[n] for n in samples):
        raise ValueError('missing coturn metric families')
    # TURN does not expose traffic samples until the first allocation. Do not
    # fabricate idle zeros, and reject partial families rather than stale data.
    present = set(TRAFFIC) & samples.keys()
    if present and present != set(TRAFFIC):
        raise ValueError('partial coturn traffic counters')
    if float(samples[GAUGES[0]]) > float(samples[GAUGES[1]]) or float(samples[GAUGES[1]]) <= 0:
        raise ValueError('invalid coturn bucket gauges')
    return samples


def render(samples: dict[str, str], timestamp: float, success: bool) -> str:
    lines = []
    if success:
        for name in TYPES:
            if name in samples:
                exposed = EXPOSED_NAMES[name]
                lines += [f'# HELP {exposed} Aggregate native coturn metric.',
                          f'# TYPE {exposed} {TYPES[name]}', f'{exposed} {samples[name]}']
    lines += [f'# HELP {SCRAPE_SUCCESS_METRIC} Whether the last native coturn scrape succeeded.',
              f'# TYPE {SCRAPE_SUCCESS_METRIC} gauge', f'{SCRAPE_SUCCESS_METRIC} {int(success)}',
              f'# HELP {SCRAPE_TIMESTAMP_METRIC} Unix time of the last native coturn scrape.',
              f'# TYPE {SCRAPE_TIMESTAMP_METRIC} gauge', f'{SCRAPE_TIMESTAMP_METRIC} {timestamp:.6f}']
    return '\n'.join(lines) + '\n'


def render_failure(timestamp: float) -> str:
    return render({}, timestamp, False)


def write_atomic(root: str | os.PathLike[str], content: str) -> Path:
    directory = Path(root)
    directory.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.coturn.', suffix='.next', dir=directory)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        target = directory / OUTPUT_NAME
        os.replace(temporary, target)
        return target
    finally:
        Path(temporary).unlink(missing_ok=True)


def collect(root: str | os.PathLike[str], *, now: float | None = None) -> bool:
    timestamp = time.time() if now is None else float(now)
    try:
        content = render(parse_metrics(fetch_metrics()), timestamp, True)
        success = True
    except Exception:
        content = render_failure(timestamp)
        success = False
    write_atomic(root, content)
    return success


def remove(root: str | os.PathLike[str]) -> None:
    (Path(root) / OUTPUT_NAME).unlink(missing_ok=True)
