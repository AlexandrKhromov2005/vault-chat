"""Bounded private K3s API aggregates, with no cluster credentials in Prometheus."""
from __future__ import annotations

import math
import os
from pathlib import Path
import re
import selectors
import subprocess
import tempfile
import time

MAX_BYTES = 4 * 1024 * 1024
TIMEOUT = 8.0
OUTPUT = 'k3s-api.prom'
COMMAND = ('k3s', 'kubectl', '--request-timeout=5s', 'get', '--raw', '/metrics')
INFLIGHT = 'apiserver_current_inflight_requests'
REQUESTS = 'apiserver_request_total'
CPU = 'process_cpu_seconds_total'
MEMORY = 'process_resident_memory_bytes'
TYPES = {INFLIGHT: 'gauge', REQUESTS: 'counter', CPU: 'counter', MEMORY: 'gauge'}
NUMBER = re.compile(r'^[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$')
KIND = re.compile(r'^request_kind="(mutating|readOnly)"$')
CODE = re.compile(r'(?:^|,)code="(0|[1-5][0-9]{2})"(?:,|$)')
SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? ([^\s]+)$')


def fetch_metrics() -> str:
    """Use the already local root k3s CLI, never grant Prometheus API access."""
    deadline = time.monotonic() + TIMEOUT
    with subprocess.Popen(COMMAND, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        data = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise ValueError('K3s metrics request timed out')
                    chunk = os.read(process.stdout.fileno(), min(65536, MAX_BYTES + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > MAX_BYTES:
                        raise ValueError('K3s metric payload exceeded limit')
            if process.wait(timeout=max(0.1, deadline - time.monotonic())) != 0:
                raise ValueError('K3s metrics request failed')
            return data.decode('utf-8')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=2)


def parse_metrics(raw: str) -> dict:
    if len(raw.encode('utf-8')) > MAX_BYTES:
        raise ValueError('K3s metric payload exceeded limit')
    seen_types = {}
    inflight, process, counts = {}, {}, {**{str(i) + 'xx': 0.0 for i in range(1, 6)}, 'unknown': 0.0}
    request_seen = set()
    for line in raw.splitlines():
        if line.startswith('# TYPE '):
            fields = line.split()
            if len(fields) == 4 and fields[2] in TYPES:
                name, kind = fields[2:]
                if name in seen_types or kind != TYPES[name]:
                    raise ValueError('invalid K3s metric type')
                seen_types[name] = kind
            continue
        if not line or line.startswith('#'):
            continue
        name = re.split(r'[\s{]', line, maxsplit=1)[0]
        if name not in TYPES:
            continue
        match = SAMPLE.fullmatch(line)
        if not match or not NUMBER.fullmatch(match[3]):
            raise ValueError('invalid K3s metric sample')
        value = float(match[3])
        if not math.isfinite(value) or value < 0:
            raise ValueError('invalid K3s metric value')
        labels = match[2]
        if name == INFLIGHT:
            kind = KIND.fullmatch(labels or '')
            if not kind or kind[1] in inflight:
                raise ValueError('invalid K3s inflight labels')
            inflight[kind[1]] = value
        elif name == REQUESTS:
            # Keep only fixed response classes, never raw request labels.
            codes = list(CODE.finditer(labels or ''))
            if len(codes) != 1 or labels in request_seen or len(request_seen) >= 10000:
                raise ValueError('invalid K3s request counters')
            request_seen.add(labels)
            code = codes[0][1]
            counts['unknown' if code == '0' else code[0] + 'xx'] += value
        else:
            if labels is not None or name in process:
                raise ValueError('invalid K3s process aggregate')
            process[name] = value
    if (set(seen_types) != set(TYPES) or set(inflight) != {'readOnly', 'mutating'} or
            set(process) != {CPU, MEMORY} or not request_seen or
            not all(math.isfinite(v) for v in counts.values())):
        raise ValueError('missing or invalid K3s metric families')
    return {'inflight': inflight, 'process': process, 'counts': counts}


def render(samples: dict, timestamp: float, success: bool) -> str:
    lines = []
    def family(name, kind, help_text, values):
        lines.extend([f'# HELP {name} {help_text}', f'# TYPE {name} {kind}'])
        lines.extend(f'{name}{labels} {value:.17g}' for labels, value in values)
    if success:
        family('k3s_api_inflight_requests', 'gauge', 'Current API requests.',
               [(f'{{request_kind="{kind}"}}', samples['inflight'][kind]) for kind in ('readOnly','mutating')])
        family('k3s_api_requests_total', 'counter', 'API requests by response class.',
               [(f'{{code_class="{kind}"}}', value) for kind, value in samples['counts'].items()])
        family('k3s_process_cpu_seconds_total', 'counter', 'Control plane process CPU seconds.', [('', samples['process'][CPU])])
        family('k3s_process_resident_memory_bytes', 'gauge', 'Control plane process resident memory.', [('', samples['process'][MEMORY])])
    family('k3s_api_scrape_success', 'gauge', 'Whether the latest K3s API scrape succeeded.', [('', float(success))])
    family('k3s_api_scrape_timestamp_seconds', 'gauge', 'Unix time of the latest K3s API scrape.', [('', timestamp)])
    return '\n'.join(lines) + '\n'


def render_failure(timestamp: float) -> str:
    return render({}, timestamp, False)


def write_atomic(root: str | os.PathLike, content: str) -> Path:
    directory = Path(root)
    directory.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.k3s-api.', suffix='.next', dir=directory)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        target = directory / OUTPUT
        os.replace(temporary, target)
        return target
    finally:
        Path(temporary).unlink(missing_ok=True)


def collect(root: str | os.PathLike, *, now=None) -> bool:
    timestamp = time.time() if now is None else float(now)
    try:
        text = render(parse_metrics(fetch_metrics()), timestamp, True)
        success = True
    except Exception:
        text = render_failure(timestamp)
        success = False
    write_atomic(root, text)
    return success


def remove(root: str | os.PathLike) -> None:
    (Path(root) / OUTPUT).unlink(missing_ok=True)
