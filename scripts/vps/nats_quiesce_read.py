"""Bounded read-only Kubernetes inventory projection for NATS quiescence.

No command or cluster transport is implemented here. The caller must provide a
trusted, timeout-bounded API transport and hold the operation lock. Re-reading
Deployment resource versions brackets the snapshot but is not atomic; mutation
must still use UID/resourceVersion/replica preconditions and check exact current
container identities. Unknown workloads are refused. No stop/resume or profile
activation occurs here.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import math
import time
from typing import Protocol

from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_inventory as inv

FIXED = frozenset(q.FIXED_DEPLOYMENTS)
OTHER_DEPLOYMENTS = frozenset({'redis', 'profile-cache'})
KNOWN_JOBS = frozenset({'auth-migrate', 'chat-migrate', 'media-migrate', 'calls-migrate', 's3-init'})
KNOWN_STS = frozenset({'minio', 'nats', *q.expected_topology('ha').statefulsets})
MAX_READ_SECONDS = 30.0


class ReadTransport(Protocol):
    def read_list(self, kind: str, namespace: str, *, timeout: float) -> str | bytes: ...


@dataclass(frozen=True)
class DeploymentVersion:
    name: str
    uid: str
    resource_version: str
    replicas: int


@dataclass(frozen=True)
class ReadInventory:
    snapshot: inv.InventorySnapshot
    versions: tuple[DeploymentVersion, ...]


def fail(message, code='invalid_inventory'):
    raise q.QuiesceError(message, code=code)


def _items(raw, kind):
    spec = {
        'deployments': (inv.MAX_DEPLOYMENTS_BYTES, inv.MAX_DEPLOYMENTS_ITEMS, 'apps/v1', 'DeploymentList'),
        'replicasets': (inv.MAX_REPLICASETS_BYTES, inv.MAX_REPLICASETS_ITEMS, 'apps/v1', 'ReplicaSetList'),
        'pods': (inv.MAX_PODS_BYTES, inv.MAX_PODS_ITEMS, 'v1', 'PodList'),
    }[kind]
    if not isinstance(raw, (str, bytes)):
        fail('trusted transport must return bounded JSON text')
    return inv._extract_list_items(raw, max_bytes=spec[0], max_items=spec[1],
        allowed_headers=(('v1', 'List'), (spec[2], spec[3])), label=kind)


def _metadata(obj, api_version, kind, uids):
    _, m = inv._typed_object(obj, api_version=api_version, kind=kind, label=kind)
    name, uid = inv._common_metadata(m, kind, uids)
    return m, name, uid


def _version(m):
    rv = inv._require_token(m.get('resourceVersion'), 'Deployment resourceVersion', max_length=128)
    return rv


def _deployment_projection(raw):
    seen = set(); versions = {}; fixed = []
    for obj in _items(raw, 'deployments'):
        m, name, uid = _metadata(obj, 'apps/v1', 'Deployment', seen)
        if name not in FIXED | OTHER_DEPLOYMENTS or name in versions:
            fail('unexpected Deployment in namespace', 'unauthorized_workload')
        spec = inv._require_mapping(obj.get('spec'), 'Deployment spec')
        if spec.get('selector') != {'matchLabels': {'app': name}}:
            fail('Deployment selector differs from reviewed app identity', 'unauthorized_workload')
        replicas = inv._strict_nonnegative(spec.get('replicas'), 'Deployment replicas')
        versions[name] = DeploymentVersion(name, uid, _version(m), replicas)
        if name in FIXED:
            fixed.append(obj)
    if set(versions) != FIXED | OTHER_DEPLOYMENTS:
        fail('full reviewed Deployment inventory is incomplete')
    return fixed, versions


def _projection(deployments, replicasets, pods):
    selected_d, versions = _deployment_projection(deployments)
    selected_r = []; selected_u = []
    seen = {v.uid for v in versions.values()}
    names_by_uid = {v.uid: v.name for v in versions.values()}
    rs_names = {}
    rs_fixed = set()
    for obj in _items(replicasets, 'replicasets'):
        m, name, uid = _metadata(obj, 'apps/v1', 'ReplicaSet', seen)
        dep_name, dep_uid = inv._controller_owner(m, kind='Deployment', api_version='apps/v1', label='ReplicaSet')
        if names_by_uid.get(dep_uid) != dep_name:
            fail('ReplicaSet has unknown Deployment owner', 'unauthorized_workload')
        if name in rs_names:
            fail('duplicate ReplicaSet name')
        rs_names[name] = uid
        labels = inv._parse_labels(m.get('labels', {}), 'ReplicaSet labels')
        if labels.get('app') != dep_name:
            fail('ReplicaSet app label differs from reviewed owner')
        if dep_name in FIXED:
            rs_fixed.add(uid); selected_r.append(obj)
    for obj in _items(pods, 'pods'):
        m, name, uid = _metadata(obj, 'v1', 'Pod', seen)
        labels = inv._parse_labels(m.get('labels', {}), 'Pod labels')
        app = labels.get('app')
        refs = inv._require_list(m.get('ownerReferences'), 'Pod ownerReferences', max_items=8)
        controllers = [r for r in refs if isinstance(r, Mapping) and r.get('controller') is True]
        if len(controllers) != 1:
            fail('Pod controller ownership is unknown', 'unauthorized_workload')
        owner = controllers[0]
        if owner.get('kind') == 'ReplicaSet':
            owner_name, owner_uid = inv._controller_owner(m, kind='ReplicaSet', api_version='apps/v1', label='Pod')
            if rs_names.get(owner_name) != owner_uid:
                fail('Pod has unknown ReplicaSet owner', 'unauthorized_workload')
            if owner_uid in rs_fixed or app in FIXED:
                selected_u.append(obj)
            elif app not in OTHER_DEPLOYMENTS:
                fail('Pod has unexpected non-application identity', 'unauthorized_workload')
        elif owner.get('kind') == 'Job':
            owner_name, _ = inv._controller_owner(m, kind='Job', api_version='batch/v1', label='Pod')
            if owner_name not in KNOWN_JOBS or app != owner_name or obj.get('status', {}).get('phase') != 'Succeeded':
                fail('unexpected or unfinished Job in application namespace', 'unauthorized_workload')
        elif owner.get('kind') == 'StatefulSet':
            owner_name, _ = inv._controller_owner(m, kind='StatefulSet', api_version='apps/v1', label='Pod')
            if owner_name not in KNOWN_STS or app in FIXED or app not in ('nats','minio'):
                fail('unexpected StatefulSet Pod in application namespace', 'unauthorized_workload')
        else:
            fail('unexpected Pod controller kind', 'unauthorized_workload')
    def wrap(items):
        return {'apiVersion': 'v1', 'kind': 'List', 'items': items}
    snapshot = inv.parse_inventory_snapshot(wrap(selected_d), wrap(selected_r), wrap(selected_u),
        expected_uids={name: versions[name].uid for name in FIXED})
    return ReadInventory(snapshot, tuple(versions[k] for k in sorted(versions)))


def collect_inventory(transport: ReadTransport, *, timeout: float, clock=time.monotonic):
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or not 0 < timeout <= MAX_READ_SECONDS:
        fail('inventory timeout is invalid')
    def read_clock():
        now = clock()
        if isinstance(now, bool) or not isinstance(now, (float, int)) or not math.isfinite(now):
            fail('invalid trusted inventory clock')
        return float(now)
    deadline = read_clock() + timeout
    def read(kind):
        remaining = deadline - read_clock()
        if remaining <= 0:
            fail('inventory collection deadline exceeded', 'timeout')
        result = transport.read_list(kind, q.NAMESPACE, timeout=remaining)
        if read_clock() > deadline:
            fail('inventory collection deadline exceeded', 'timeout')
        return result
    initial = read('deployments')
    inventory = _projection(initial, read('replicasets'), read('pods'))
    _, final = _deployment_projection(read('deployments'))
    if inventory.versions != tuple(final[k] for k in sorted(final)):
        fail('Deployment changed during inventory collection', 'unexpected_replacement')
    return inventory

# These explicit metrics are emitted by cmd/auth/push.go. A zero queue is
# never used to establish provider, consumer or broker readiness.
_HEALTH_PREFIXES = ('provider','consumer','broker_consumer_info','broker_connection')
_HEALTH_BOOLS = {'vault_push_consumer_running': 1}
for _prefix in _HEALTH_PREFIXES:
    _HEALTH_BOOLS.update({f'vault_push_{_prefix}_ready': 1,
                          f'vault_push_{_prefix}_fresh': 1,
                          f'vault_push_{_prefix}_unknown': 0})
_HEALTH_TIMES = {f'vault_push_{x}_last_success_timestamp_seconds' for x in _HEALTH_PREFIXES}


@dataclass(frozen=True)
class AuthReadHealth:
    observed_at: object
    metrics: object
    last_success: tuple[tuple[str, float], ...]
    provider_ready: bool | None
    provider_last_success: datetime


def _health_samples(raw):
    """Exact bounded unlabelled health gauges; no provider inference."""
    from scripts.vps import nats_quiesce_evidence as ev
    raw_text = ev._bounded_input_text(raw, ev.MAX_METRICS_BYTES, 'Auth health', 'invalid_evidence')
    expected = set(_HEALTH_BOOLS) | _HEALTH_TIMES
    values = {}; types = set()
    for i, line in enumerate(raw_text.splitlines(), 1):
        if i > ev.MAX_METRICS_LINES or len(line) > ev.MAX_METRIC_LINE_LENGTH:
            fail('Auth health metric bounds exceeded', 'invalid_evidence')
        if not line:
            continue
        if line.startswith('# TYPE'):
            match = ev._TYPE_LINE_RE.fullmatch(line)
            if match is None:
                fail('Auth health metric TYPE malformed', 'invalid_evidence')
            name, kind = match.groups()
            if name in expected:
                if kind != 'gauge' or name in types:
                    fail('Auth health metric TYPE invalid', 'invalid_evidence')
                types.add(name)
        elif not line.startswith('#'):
            name, labelled, tokens = ev._parse_metric_sample(line, i)
            if name not in expected:
                continue
            if labelled or len(tokens) != 1 or name in values or len(tokens[0]) > ev.MAX_METRIC_TOKEN_LENGTH:
                fail('Auth health metric is duplicated or not exact unlabelled sample', 'invalid_evidence')
            value = tokens[0]
            if not ev._METRIC_NUMBER_RE.fullmatch(value):
                fail('Auth health metric is not a finite nonnegative number', 'invalid_evidence')
            num = float(value)
            if not math.isfinite(num):
                fail('Auth health metric is not finite', 'invalid_evidence')
            values[name] = num
    if set(values) != expected or types != expected:
        fail('Auth health metrics are incomplete', 'unknown_health')
    for name, required in _HEALTH_BOOLS.items():
        if '_provider_' not in name and values[name] != required:
            fail('Auth consumer/broker health not positively verified', 'consumer_not_ready')
    return values


def verify_auth_health_metrics(raw, *, observed_at, now, provider_preflight=None,
                               deployment_uid=None):
    """Require fresh consumer/broker evidence and fresh provider at preflight.

    A bounded typed preflight may carry forward the retained last successful
    Send while the provider has no new conclusive observation. This is
    explicitly unknown current provider readiness, not a fresh success.

    Caller must bind this scrape to the independently verified exact Auth
    container and trusted time. Does not itself prove application readiness,
    device receipt, shutdown, or a valid quiesce handle.
    """
    from scripts.vps import nats_quiesce_evidence as ev
    observed_at = ev._validate_now(observed_at)
    now = ev._validate_now(now)
    q._require_fresh(observed_at, now, 'Auth health scrape', code='stale_consumer_health')
    values = _health_samples(raw)
    provider = tuple(values[f'vault_push_provider_{part}'] for part in ('ready','fresh','unknown'))
    provider_name = 'vault_push_provider_last_success_timestamp_seconds'
    stamp = observed_at.timestamp()
    for name in _HEALTH_TIMES:
        age = stamp - values[name]
        if values[name] <= 0 or age < -q.MAX_FUTURE_SKEW_SECONDS or (name != provider_name and age > q.MAX_OBSERVATION_AGE_SECONDS):
            fail('Auth health positive observation is stale or future', 'stale_consumer_health')
    try:
        provider_last = datetime.fromtimestamp(values[provider_name], timezone.utc)
    except (OverflowError, OSError, ValueError):
        fail('Auth provider acceptance timestamp invalid', 'fcm_unavailable')
    if provider == (1,1,0):
        provider_ready = True
        q._require_fresh(provider_last, observed_at, 'provider acceptance', code='fcm_unavailable')
    elif provider == (0,0,1) and provider_preflight is not None:
        provider_ready = None
    else:
        fail('Auth provider health not positively verified', 'fcm_unavailable')
    if provider_preflight is not None:
        q._require_provider_continuity(provider_preflight, deployment_uid, observed_at,
                                       provider_last, ready=provider_ready)
    return AuthReadHealth(observed_at, ev.parse_auth_metrics(raw),
        tuple((name, values[name]) for name in sorted(_HEALTH_TIMES)), provider_ready, provider_last)
