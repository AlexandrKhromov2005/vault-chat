"""Dependency-injected monitoring transition helpers; no direct process or cluster I/O."""
from __future__ import annotations

from pathlib import Path
import json
import re
import subprocess

from scripts.monitoring import config, k3s_check, k3s_forward, k3s_runtime, k3s_workloads

NAMESPACE = k3s_runtime.NAMESPACE
DEPLOYMENT = k3s_check.DEPLOYMENT
MONITORING_UNIT = 'vault-monitoring.service'
ALERT_JOURNAL_UNIT = 'vault-alert-journal.service'
LEGACY_UNITS = (MONITORING_UNIT, ALERT_JOURNAL_UNIT)
FORWARD_UNIT = 'vault-k3s-monitoring-forward.service'
PROCESS_TIMEOUT = 10


def _verified_cached_image(image, run):
    """Accept only the requested repository and exact immutable digest in CRI."""
    name, separator, digest = image.partition('@')
    if separator != '@' or not re.fullmatch(r'sha256:[a-f0-9]{64}', digest):
        raise ValueError('monitoring image must be digest-pinned')
    # Strip tag, but not a registry port; Docker Hub defaults to library/.
    slash = name.rfind('/')
    colon = name.rfind(':')
    if colon > slash:
        name = name[:colon]
    if '/' not in name:
        name = 'docker.io/library/' + name
    elif '.' not in name.split('/')[0] and ':' not in name.split('/')[0] and name.split('/')[0] != 'localhost':
        name = 'docker.io/' + name
    expected = name + '@' + digest
    try:
        raw = run(['k3s', 'crictl', 'inspecti', image], capture=True, timeout=30)
        status = json.loads(raw)['status']
        digests = status['repoDigests']
    except (RuntimeError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        return False
    return isinstance(digests, list) and expected in digests


def preflight(root, public_ip, run, *, prefer_cached=False, ha=False):
    """Validate render inputs and secrets, then ensure each pinned image is available."""
    if not callable(run):
        raise TypeError('run must be callable')
    if not isinstance(ha, bool):
        raise ValueError('ha must be a boolean')
    root = Path(root)
    k3s_runtime.render(root, public_ip, **({'ha': True} if ha else {}))
    has_telegram = k3s_runtime._telegram_chat_id(root) is not None
    k3s_runtime._secret_manifest(root, has_telegram)
    for image in sorted(set(k3s_workloads.IMAGES.values())):
        if prefer_cached and _verified_cached_image(image, run):
            continue
        run(['k3s', 'crictl', 'pull', image], timeout=600)
        if prefer_cached and not _verified_cached_image(image, run):
            raise RuntimeError('pinned monitoring image identity could not be verified after pull')


def stop_legacy(root, run, unit, ports_free):
    """Disable and stop the old monitoring units and verify their ports are free."""
    root = Path(root)
    unit('disable', '--now', *LEGACY_UNITS)
    run([root / 'scripts/vps.sh', 'monitoring', 'stop'])
    if not ports_free():
        raise RuntimeError('legacy monitoring ports are still in use')


def start_cluster(root, public_ip, kubectl, *, ha=False):
    """Apply the monitoring runtime and wait for its exact Deployment rollout."""
    if not isinstance(ha, bool):
        raise ValueError('ha must be a boolean')
    k3s_runtime.apply(root, public_ip, kubectl=kubectl, **({'ha': True} if ha else {}))
    kubectl('rollout', 'status', DEPLOYMENT, '--timeout=300s',
            namespace=NAMESPACE, capture=True)


def _stop_process(process):
    try:
        process.terminate()
    except Exception:
        pass
    try:
        process.wait(timeout=PROCESS_TIMEOUT)
        return
    except subprocess.TimeoutExpired:
        pass
    except Exception:
        pass
    try:
        process.kill()
    except Exception:
        pass
    try:
        process.wait(timeout=PROCESS_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError('temporary port-forward process did not stop') from None


def temporary_forward(root, public_ip, popen):
    """Run the bounded temporary port-forward for an actual pre-edge check."""
    if not callable(popen):
        raise TypeError('popen must be callable')
    root = Path(root)
    marker = root / k3s_forward.MARKER_NAME
    if marker.exists() or marker.is_symlink():
        raise RuntimeError('temporary pre-edge forward requires an absent cutover marker')
    settings = config.settings(root)
    command = k3s_check.port_forward_command(settings)
    password = k3s_runtime._read_secret(
        root, k3s_runtime.GRAFANA_PASSWORD_PATH, 'Grafana password',
    )
    process = popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        k3s_check.check(
            settings, password, public_ip=public_ip, post_edge=False,
        )
        if process.poll() is not None:
            raise RuntimeError('temporary port-forward exited during monitoring verification')
    finally:
        _stop_process(process)


def stop_cluster(root, kubectl, unit, ports_free):
    """Stop forwarding, foreground-delete only the Deployment, and verify removal."""
    unit('disable', '--now', FORWARD_UNIT)
    namespace = kubectl('get', 'namespace', NAMESPACE, '--ignore-not-found',
                        '-o', 'name', namespace=None, capture=True).strip()
    if namespace:
        if namespace != f'namespace/{NAMESPACE}':
            raise RuntimeError('could not verify the monitoring namespace')
        kubectl('delete', DEPLOYMENT, '--ignore-not-found', '--cascade=foreground',
                '--timeout=120s', namespace=NAMESPACE, capture=True)
        pods = kubectl('get', 'pods', '-o', 'name', namespace=NAMESPACE, capture=True)
        if pods.strip():
            raise RuntimeError('monitoring Pods remain after stopping the Deployment')
    if not ports_free():
        raise RuntimeError('monitoring ports are still in use')


def restore_legacy(root, run, unit):
    """Start legacy alert journal and monitoring, verify readiness, then enable boot."""
    root = Path(root)
    unit('start', ALERT_JOURNAL_UNIT)
    unit('start', MONITORING_UNIT)
    run([root / 'scripts/vps.sh', 'monitoring', 'up'])
    unit('enable', *LEGACY_UNITS)


__all__ = [
    'ALERT_JOURNAL_UNIT',
    'DEPLOYMENT',
    'FORWARD_UNIT',
    'LEGACY_UNITS',
    'MONITORING_UNIT',
    'NAMESPACE',
    'PROCESS_TIMEOUT',
    'preflight',
    'restore_legacy',
    'start_cluster',
    'stop_cluster',
    'stop_legacy',
    'temporary_forward',
]
