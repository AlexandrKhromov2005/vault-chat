"""Pure source draft for planning a future standalone NATS -> HA migration.

This module is deliberately unactivated: it performs no file or network I/O,
runs no subprocesses, writes no logs, contains no credentials, and neither
applies manifests nor stops, starts or migrates any broker.  It has no caller
in the VPS, monitoring or cutover code.

The bounded monitoring parser accepts only the local NATS server
``/jsz?streams=true&consumers=true`` JSON response shape needed to inspect the
push-signal queue.  The nested account/stream/consumer shape was verified read-only against the
actual pinned standalone NATS server. The helper is not a migration executor.  Only
the documented count fields are consumed; missing, malformed, ambiguous,
partial or negative data raises ``NatsMigrationError`` rather than looking
like an empty queue.  No repository monitoring fixture or secret is read.

``build_migration_plan`` returns a manual checklist, not an executable plan
or a promise of automatic migration.  The checklist requires freezing every
producer before draining while the Auth consumer stays alive, bounded repeated
zero checks, aborting and restoring if Auth/FCM is unhealthy, and stopping the
standalone broker only after those checks.  It preserves the existing
standalone PVC and rollback guard, forbids deleting the PVC, and keeps stores
from overlapping.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from datetime import datetime
import math
import re
from typing import Any

NAMESPACE = 'vault-chat'
STREAM_NAME = 'PUSH_SIGNALS'
CONSUMER_NAME = 'auth-push'

STANDALONE_SERVICE = 'nats'
STANDALONE_METRICS_SERVICE = 'nats-metrics'
STANDALONE_STATEFULSET = 'nats'
STANDALONE_PVC = 'data-nats-0'
HA_SERVICE = 'nats'
HA_PEER_SERVICE = 'nats-ha-peer'
HA_METRICS_SERVICE = 'nats-ha-metrics'
HA_STATEFULSETS = ('nats-ha-a', 'nats-ha-b', 'nats-ha-c')

MAX_MONITORING_BYTES = 64 * 1024
MAX_JSON_DEPTH = 10
MAX_ARRAY_ITEMS = 64
MAX_OBJECT_KEYS = 64
MAX_STRING_LENGTH = 4096

DRAIN_ZERO_CHECKS = 3
MAX_DRAIN_CHECKS = 12

STANDALONE_IDENTITY_KEYS = frozenset({
    'namespace',
    'service_name',
    'service_selector',
    'statefulset_name',
    'pod_selector',
    'metrics_service_name',
    'metrics_selector',
    'pvc_names',
})
HA_IDENTITY_KEYS = frozenset({
    'namespace',
    'service_name',
    'service_selector',
    'peer_service_name',
    'peer_selector',
    'metrics_service_name',
    'metrics_selector',
    'statefulsets',
})
HA_STATEFULSET_KEYS = frozenset({
    'name',
    'pod_labels',
    'selector',
    'pvc_names',
})


class NatsMigrationError(ValueError):
    """Monitoring data or resource identity is missing, invalid or unsafe."""


def _monitoring_text(raw: Any) -> str:
    if isinstance(raw, bytes):
        if len(raw) > MAX_MONITORING_BYTES:
            raise NatsMigrationError('monitoring payload exceeds the size bound')
        try:
            return raw.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise NatsMigrationError('monitoring payload is not valid UTF-8') from exc
    if isinstance(raw, str):
        try:
            encoded = raw.encode('utf-8')
        except UnicodeEncodeError as exc:
            raise NatsMigrationError('monitoring payload is not valid text') from exc
        if len(encoded) > MAX_MONITORING_BYTES:
            raise NatsMigrationError('monitoring payload exceeds the size bound')
        return raw
    raise NatsMigrationError('monitoring payload must be text or bytes')


def _reject_json_constant(_value: str) -> None:
    raise NatsMigrationError('monitoring payload contains a non-finite number')


def _object_without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise NatsMigrationError('monitoring payload contains a duplicate JSON key')
        result[key] = value
    return result


def _bounded_json_shape(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise NatsMigrationError('monitoring payload exceeds the nesting bound')
    if isinstance(value, dict):
        if len(value) > MAX_OBJECT_KEYS:
            raise NatsMigrationError('monitoring payload object is too large')
        for item in value.values():
            _bounded_json_shape(item, depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_ARRAY_ITEMS:
            raise NatsMigrationError('monitoring payload array is too large')
        for item in value:
            _bounded_json_shape(item, depth + 1)
    elif isinstance(value, str):
        if len(value) > MAX_STRING_LENGTH:
            raise NatsMigrationError('monitoring payload string is too large')
    elif isinstance(value, float) and not math.isfinite(value):
        raise NatsMigrationError('monitoring payload contains a non-finite number')
    elif value is None or isinstance(value, (bool, int, float)):
        return
    else:
        raise NatsMigrationError('monitoring payload has an unsupported JSON value')


def _parse_monitoring_json(raw: Any) -> dict[str, Any]:
    text = _monitoring_text(raw)
    if not text.strip():
        raise NatsMigrationError('monitoring payload is empty')
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_object_without_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except NatsMigrationError:
        raise
    except (json.JSONDecodeError, RecursionError, UnicodeError) as exc:
        raise NatsMigrationError('monitoring payload is not valid JSON') from exc
    _bounded_json_shape(parsed)
    if not isinstance(parsed, dict):
        raise NatsMigrationError('monitoring payload must be a JSON object')
    return parsed


def _non_negative_count(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise NatsMigrationError(f'{field} must be a non-negative integer')
    return value


def _parse_snapshot(raw: Any) -> tuple[dict[str, Any], str, datetime]:
    """Strict schema of NATS 2.15 standalone /jsz?streams=true&consumers=true."""
    payload = _parse_monitoring_json(raw)
    for key in ('server_id', 'now', 'accounts', 'total', 'streams', 'consumers', 'messages', 'account_details'):
        if key not in payload:
            raise NatsMigrationError(f'monitoring payload is missing {key}')
    server = payload['server_id']
    now = payload['now']
    if not isinstance(server, str) or not re.fullmatch(r'N[A-Z2-7]{55}', server):
        raise NatsMigrationError('invalid monitoring server identity')
    if not isinstance(now, str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z', now):
        raise NatsMigrationError('invalid monitoring timestamp')
    try:
        stamp = datetime.fromisoformat(now.replace('Z', '+00:00'))
    except ValueError as exc:
        raise NatsMigrationError('invalid monitoring timestamp') from exc
    for key in ('accounts', 'total', 'streams', 'consumers'):
        if _non_negative_count(payload[key], key) != 1:
            raise NatsMigrationError('expected one global account, stream and consumer')
    # Reject partial pagination or the wrong namespace/account. Only exact
    # expected local global-account topology is supported by this migration.
    if 'offset' in payload and _non_negative_count(payload['offset'], 'offset') != 0:
        raise NatsMigrationError('partial monitoring page')
    accounts = payload['account_details']
    if not isinstance(accounts, list) or len(accounts) != 1 or not isinstance(accounts[0], dict) or accounts[0].get('name') != '$G':
        raise NatsMigrationError('monitoring account details are incomplete or unexpected')
    streams = accounts[0].get('stream_detail')
    if not isinstance(streams, list) or len(streams) != 1 or not isinstance(streams[0], dict):
        raise NatsMigrationError('monitoring stream details are incomplete or unexpected')
    stream = streams[0]
    if stream.get('name') != STREAM_NAME:
        raise NatsMigrationError('unexpected or missing stream name')
    state = stream.get('state')
    if not isinstance(state, dict) or not {'messages', 'consumer_count'} <= state.keys():
        raise NatsMigrationError('stream state counts are missing')
    stream_messages = _non_negative_count(state['messages'], 'stream state messages')
    if stream_messages != _non_negative_count(payload['messages'], 'total messages') or _non_negative_count(state['consumer_count'], 'stream consumer count') != 1:
        raise NatsMigrationError('inconsistent monitoring aggregate counts')
    consumers = stream.get('consumer_detail')
    if not isinstance(consumers, list) or len(consumers) != 1 or not isinstance(consumers[0], dict):
        raise NatsMigrationError('monitoring consumer details are incomplete or unexpected')
    consumer = consumers[0]
    if consumer.get('stream_name') != STREAM_NAME or consumer.get('name') != CONSUMER_NAME:
        raise NatsMigrationError('unexpected or missing consumer name')
    for field in ('num_pending', 'num_ack_pending', 'num_redelivered'):
        if field not in consumer:
            raise NatsMigrationError('consumer pending counts are missing')
    num_pending = _non_negative_count(consumer['num_pending'], 'consumer num_pending')
    num_ack_pending = _non_negative_count(consumer['num_ack_pending'], 'consumer num_ack_pending')
    num_redelivered = _non_negative_count(consumer['num_redelivered'], 'consumer num_redelivered')
    drained = stream_messages == 0 and num_pending == 0 and num_ack_pending == 0 and num_redelivered == 0
    return ({'stream': STREAM_NAME, 'consumer': CONSUMER_NAME, 'stream_messages': stream_messages,
             'num_pending': num_pending, 'num_ack_pending': num_ack_pending,
             'num_redelivered': num_redelivered, 'drained': drained,
             'status': 'drained' if drained else 'blocked'}, server, stamp)


def parse_drain_status(raw: Any) -> dict[str, Any]:
    """Parse one strict snapshot; never return raw server identity or timestamp."""
    return _parse_snapshot(raw)[0]


def verify_drain_checks(payloads: Any) -> dict[str, Any]:
    """Require bounded, fresh, same-broker observations all at zero counts."""
    if (isinstance(payloads, (str, bytes, bytearray, Mapping)) or not isinstance(payloads, Sequence)):
        raise NatsMigrationError('drain checks must be a bounded sequence of snapshots')
    if len(payloads) < DRAIN_ZERO_CHECKS:
        raise NatsMigrationError(f'at least {DRAIN_ZERO_CHECKS} repeated zero checks are required')
    if len(payloads) > MAX_DRAIN_CHECKS:
        raise NatsMigrationError('drain checks exceed the bounded maximum')
    parsed = [_parse_snapshot(raw) for raw in payloads]
    servers = {item[1] for item in parsed}
    stamps = [item[2] for item in parsed]
    if len(servers) != 1 or any((right-left).total_seconds() < 1 for left,right in zip(stamps,stamps[1:])):
        raise NatsMigrationError('drain checks must be fresh observations of the same broker')
    observations = [item[0] for item in parsed]
    drained = all(item['drained'] for item in observations)
    return {'status': 'drained' if drained else 'blocked', 'drained': drained,
            'checks': len(observations), 'observations': observations}



HA_PODS = tuple(f'{name}-0' for name in HA_STATEFULSETS)
MAX_HA_ROUND_SKEW_SECONDS = 10
MAX_HA_OBSERVATION_AGE_SECONDS = 30


def _ha_cluster_view(cluster: Any, observer: str) -> tuple[str, str, str]:
    """Only the leader's own /jsz view reports all actual followers.

    Non-leaders can include themselves and the leader instead; observed on
    real NATS 2.15. Never infer quorum or follower health from that view.
    """
    if not isinstance(cluster, dict):
        raise NatsMigrationError('missing HA cluster view')
    leader = cluster.get('leader')
    if leader not in HA_PODS:
        raise NatsMigrationError('unexpected or unknown HA leader')
    name, group = cluster.get('name'), cluster.get('raft_group')
    if not isinstance(name, str) or not name or not isinstance(group, str) or not group:
        raise NatsMigrationError('missing HA cluster or raft identity')
    replicas = cluster.get('replicas')
    if not isinstance(replicas, list) or len(replicas) != 2:
        raise NatsMigrationError('expected two HA peer entries')
    peer_names = []
    for peer in replicas:
        if not isinstance(peer, dict) or peer.get('name') not in HA_PODS:
            raise NatsMigrationError('unexpected HA replica')
        peer_names.append(peer['name'])
        if type(peer.get('current')) is not bool:
            raise NatsMigrationError('missing HA replica current status')
        if 'offline' in peer and type(peer['offline']) is not bool:
            raise NatsMigrationError('invalid HA replica offline status')
        if 'lag' in peer:
            _non_negative_count(peer['lag'], 'HA replica lag')
        if observer == leader and (not peer['current'] or peer.get('offline', False) or peer.get('lag', 0) != 0):
            raise NatsMigrationError('HA leader reports unhealthy or lagging replica')
    if len(set(peer_names)) != 2 or set(peer_names) != set(HA_PODS) - {observer}:
        # Non-leader views can include observer instead of another follower.
        if observer == leader or len(set(peer_names)) != 2:
            raise NatsMigrationError('HA leader replica identities are incomplete')
    return leader, name, group


def verify_ha_drain_checks(rounds: Any, *, observed_at: datetime) -> dict[str, Any]:
    """Validate three-or-more bounded fresh 3-broker observations.

    Caller must collect each named broker directly through a trusted channel,
    stop all producers, keep Auth consumer alive, and verify that separately.
    This is only queue/raft observation evidence, not proof of a frozen queue
    or authorization to perform backup, migration, or cutover.
    """
    if not isinstance(observed_at, datetime) or observed_at.tzinfo is None:
        raise NatsMigrationError('HA observation time must be timezone aware')
    if (isinstance(rounds, (str, bytes, bytearray, Mapping))
            or not isinstance(rounds, Sequence)
            or not DRAIN_ZERO_CHECKS <= len(rounds) <= MAX_DRAIN_CHECKS):
        raise NatsMigrationError('HA drain requires bounded repeated three-broker rounds')
    previous = {}
    identity = None
    all_drained = True
    for round_ in rounds:
        if not isinstance(round_, Mapping) or set(round_) != set(HA_PODS):
            raise NatsMigrationError('HA round must contain every fixed broker exactly once')
        servers, timestamps, stream_views, consumer_views = {}, {}, [], []
        for broker in HA_PODS:
            raw = round_[broker]
            observation, server, stamp = _parse_snapshot(raw)
            payload = _parse_monitoring_json(raw)
            age = (observed_at - stamp).total_seconds()
            if age < -2 or age > MAX_HA_OBSERVATION_AGE_SECONDS:
                raise NatsMigrationError('HA snapshot outside freshness bound')
            if broker in previous and (stamp - previous[broker]).total_seconds() < 1:
                raise NatsMigrationError('HA rounds must be fresh')
            servers[broker], timestamps[broker] = server, stamp
            stream = payload['account_details'][0]['stream_detail'][0]
            consumer = stream['consumer_detail'][0]
            stream_views.append(_ha_cluster_view(stream.get('cluster'), broker))
            consumer_views.append(_ha_cluster_view(consumer.get('cluster'), broker))
            all_drained &= observation['drained']
        if len(set(servers.values())) != 3:
            raise NatsMigrationError('HA observations must be from three distinct servers')
        if (max(timestamps.values()) - min(timestamps.values())).total_seconds() > MAX_HA_ROUND_SKEW_SECONDS:
            raise NatsMigrationError('HA round time skew exceeds bound')
        if len(set(stream_views)) != 1 or len(set(consumer_views)) != 1:
            raise NatsMigrationError('HA cluster views disagree on raft identity or leader')
        round_identity = (servers, stream_views[0], consumer_views[0])
        if identity is not None and round_identity != identity:
            raise NatsMigrationError('HA broker or leadership changed during observation')
        identity, previous = round_identity, timestamps
    return {'status': 'drained' if all_drained else 'blocked', 'drained': all_drained,
            'checks': len(rounds), 'brokers': len(HA_PODS)}


def _require_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not value:
        raise NatsMigrationError(f'{label} must be a non-empty mapping')
    return value


def _require_exact_keys(value: Mapping[str, Any], keys: frozenset[str], label: str) -> None:
    if set(value) != set(keys):
        raise NatsMigrationError(f'{label} has missing or unexpected fields')


def _require_text(value: Any, label: str) -> str:
    if (not isinstance(value, str) or not value or len(value) > 253
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise NatsMigrationError(f'{label} must be a bounded non-empty string')
    return value


def _require_labels(value: Any, label: str) -> dict[str, str]:
    mapping = _require_mapping(value, label)
    result: dict[str, str] = {}
    for key, item in mapping.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise NatsMigrationError(f'{label} must contain string labels')
        _require_text(key, f'{label} key')
        _require_text(item, f'{label} value')
        result[key] = item
    return result


def _require_text_list(value: Any, label: str) -> list[str]:
    if (isinstance(value, (str, bytes, bytearray, Mapping))
            or not isinstance(value, Sequence) or not value):
        raise NatsMigrationError(f'{label} must be a non-empty sequence')
    result: list[str] = []
    for item in value:
        name = _require_text(item, label)
        if name in result:
            raise NatsMigrationError(f'{label} contains a duplicate entry')
        result.append(name)
    return result


def selector_overlaps(first: Mapping[str, str], second: Mapping[str, str]) -> bool:
    """Return whether some Pod label set could match both selectors."""
    left = _require_labels(first, 'first selector')
    right = _require_labels(second, 'second selector')
    for key in left.keys() & right.keys():
        if left[key] != right[key]:
            return False
    return True


def validate_no_service_selector_overlap(
    first: Mapping[str, Any],
    second: Mapping[str, Any],
) -> None:
    """Reject two Service sets whose names or selectors overlap across stores."""
    left = _require_mapping(first, 'first Service set')
    right = _require_mapping(second, 'second Service set')
    if not all(isinstance(name, str) and name for name in left):
        raise NatsMigrationError('Service names must be non-empty strings')
    if not all(isinstance(name, str) and name for name in right):
        raise NatsMigrationError('Service names must be non-empty strings')
    if set(left) & set(right):
        raise NatsMigrationError('standalone and HA Service names overlap')
    for left_name, left_selector in left.items():
        for right_name, right_selector in right.items():
            if selector_overlaps(left_selector, right_selector):
                raise NatsMigrationError(
                    'standalone and HA Service selectors overlap across stores')


def _validate_standalone(identity: Any) -> dict[str, Any]:
    data = _require_mapping(identity, 'standalone identity')
    _require_exact_keys(data, STANDALONE_IDENTITY_KEYS, 'standalone identity')
    if _require_text(data['namespace'], 'namespace') != NAMESPACE:
        raise NatsMigrationError('standalone namespace is not vault-chat')
    if _require_text(data['service_name'], 'service name') != STANDALONE_SERVICE:
        raise NatsMigrationError('standalone Service name is not nats')
    if _require_text(data['statefulset_name'], 'statefulset name') != STANDALONE_STATEFULSET:
        raise NatsMigrationError('standalone StatefulSet name is not nats')
    if _require_text(data['metrics_service_name'], 'metrics Service name') != STANDALONE_METRICS_SERVICE:
        raise NatsMigrationError('standalone metrics Service name is not nats-metrics')
    expected_selector = {'app': 'nats'}
    service_selector = _require_labels(data['service_selector'], 'standalone Service selector')
    pod_selector = _require_labels(data['pod_selector'], 'standalone Pod labels')
    metrics_selector = _require_labels(data['metrics_selector'], 'standalone metrics selector')
    if (service_selector != expected_selector or pod_selector != expected_selector
            or metrics_selector != expected_selector):
        raise NatsMigrationError('standalone selectors do not match the known identity')
    pvc_names = _require_text_list(data['pvc_names'], 'standalone PVC names')
    if pvc_names != [STANDALONE_PVC]:
        raise NatsMigrationError('unexpected standalone retained PVC identity')
    return {
        'namespace': NAMESPACE,
        'service_name': STANDALONE_SERVICE,
        'service_selector': service_selector,
        'statefulset_name': STANDALONE_STATEFULSET,
        'pod_selector': pod_selector,
        'metrics_service_name': STANDALONE_METRICS_SERVICE,
        'metrics_selector': metrics_selector,
        'pvc_names': pvc_names,
    }


def _validate_ha(identity: Any) -> dict[str, Any]:
    data = _require_mapping(identity, 'HA identity')
    _require_exact_keys(data, HA_IDENTITY_KEYS, 'HA identity')
    if _require_text(data['namespace'], 'namespace') != NAMESPACE:
        raise NatsMigrationError('HA namespace is not vault-chat')
    if _require_text(data['service_name'], 'service name') != HA_SERVICE:
        raise NatsMigrationError('HA client Service name is not nats')
    if _require_text(data['peer_service_name'], 'peer Service name') != HA_PEER_SERVICE:
        raise NatsMigrationError('HA peer Service name is not nats-ha-peer')
    if _require_text(data['metrics_service_name'], 'metrics Service name') != HA_METRICS_SERVICE:
        raise NatsMigrationError('HA metrics Service name is not nats-ha-metrics')
    expected_service_selector = {'app': 'nats', 'broker': 'nats-ha'}
    service_selector = _require_labels(data['service_selector'], 'HA Service selector')
    peer_selector = _require_labels(data['peer_selector'], 'HA peer Service selector')
    metrics_selector = _require_labels(data['metrics_selector'], 'HA metrics Service selector')
    if (service_selector != expected_service_selector
            or peer_selector != expected_service_selector
            or metrics_selector != expected_service_selector):
        raise NatsMigrationError('HA Service selectors do not match the known identity')
    statefulsets = data['statefulsets']
    if (isinstance(statefulsets, (str, bytes, bytearray, Mapping))
            or not isinstance(statefulsets, Sequence) or len(statefulsets) != 3):
        raise NatsMigrationError('HA identity requires exactly three StatefulSets')
    validated: dict[str, dict[str, Any]] = {}
    for item in statefulsets:
        broker = _require_mapping(item, 'HA StatefulSet identity')
        _require_exact_keys(broker, HA_STATEFULSET_KEYS, 'HA StatefulSet identity')
        name = _require_text(broker['name'], 'HA StatefulSet name')
        if name not in HA_STATEFULSETS or name in validated:
            raise NatsMigrationError('HA StatefulSet name is unexpected or duplicated')
        labels = _require_labels(broker['pod_labels'], 'HA Pod labels')
        selector = _require_labels(broker['selector'], 'HA StatefulSet selector')
        expected_labels = {'app': 'nats', 'broker': 'nats-ha', 'peer': name}
        if labels != expected_labels or selector != expected_labels:
            raise NatsMigrationError('HA StatefulSet labels do not match the known identity')
        pvc_names = _require_text_list(broker['pvc_names'], 'HA PVC names')
        if pvc_names != [f'data-{name}-0']:
            raise NatsMigrationError('HA PVC identity is unexpected')
        validated[name] = {
            'name': name,
            'pod_labels': labels,
            'selector': selector,
            'pvc_names': pvc_names,
        }
    ordered = [validated[name] for name in HA_STATEFULSETS]
    return {
        'namespace': NAMESPACE,
        'service_name': HA_SERVICE,
        'service_selector': service_selector,
        'peer_service_name': HA_PEER_SERVICE,
        'peer_selector': peer_selector,
        'metrics_service_name': HA_METRICS_SERVICE,
        'metrics_selector': metrics_selector,
        'statefulsets': ordered,
    }


def build_migration_plan(
    standalone: Any,
    ha: Any,
    drain_payloads: Any,
) -> dict[str, Any]:
    """Validate identities and zero drain evidence; return a manual checklist.

    Nothing is executed.  Positive counts, malformed/missing snapshots or
    invalid resource identities raise ``NatsMigrationError``.
    """
    standalone_id = _validate_standalone(standalone)
    ha_id = _validate_ha(ha)
    standalone_pvcs = list(standalone_id['pvc_names'])
    ha_pvcs = [
        pvc
        for broker in ha_id['statefulsets']
        for pvc in broker['pvc_names']
    ]
    if len(set(ha_pvcs)) != len(ha_pvcs) or set(standalone_pvcs) & set(ha_pvcs):
        raise NatsMigrationError('standalone and HA PVC identities must be distinct')
    drain = verify_drain_checks(drain_payloads)
    if not drain['drained']:
        raise NatsMigrationError('drain evidence is not empty; migration is blocked')

    standalone_selectors = {
        'nats': standalone_id['service_selector'],
        'nats-metrics': standalone_id['metrics_selector'],
    }
    ha_selectors = {
        'nats': ha_id['service_selector'],
        'nats-ha-peer': ha_id['peer_selector'],
        'nats-ha-metrics': ha_id['metrics_selector'],
    }
    cross_overlap = any(
        selector_overlaps(left, right)
        for left in standalone_selectors.values()
        for right in ha_selectors.values()
    )

    return {
        'status': 'draft-manual-only',
        'automatic_execution': False,
        'activation_requires_separate_review': True,
        'production_acceptance': False,
        'namespace': NAMESPACE,
        'standalone': standalone_id,
        'ha': ha_id,
        'drain': drain,
        'preserve_pvcs': standalone_pvcs,
        'delete_pvcs': False,
        'cross_store_selector_overlap_detected': cross_overlap,
        'guards': {
            'freeze_all_producers_before_drain': True,
            'auth_consumer_alive_during_drain': True,
            'bounded_repeated_zero_checks': DRAIN_ZERO_CHECKS,
            'abort_and_restore_if_fcm_unhealthy': True,
            'stop_standalone_only_after_zero_drain': True,
            'never_delete_standalone_pvc': True,
            'no_overlapping_stores': True,
            'rollback_preserves_standalone_pvc': True,
            'rollback_requires_freeze_and_drain_ha_or_preserve_pending_data': True,
            'requires_standalone_services_removed_before_ha': True,
        },
        'steps': [
            'Review this draft manually in a later change; this helper executes nothing and activates nothing.',
            'Freeze all producers (stop new Chat push-signal publication) before draining; keep the Auth consumer alive and healthy.',
            'Monitor Auth/FCM delivery health; abort and restore the standalone path if FCM is unhealthy.',
            'Perform bounded repeated local /jsz?streams=true&consumers=true checks until PUSH_SIGNALS state.messages == 0 and auth-push num_pending == 0 and num_ack_pending == 0 and num_redelivered == 0.',
            'Only after every zero check passes, stop the standalone broker and remove its old Services/StatefulSet without deleting the retained standalone PVC.',
            'Verify no standalone and HA Service selectors overlap and no stores coexist; only then apply the reviewed HA overlay.',
            'Cut over application clients explicitly to the HA broker, validate PubAck/delivery, auth identity, and per-broker monitoring. Before rollback, freeze producers again and drain HA while its consumer stays alive; if unacknowledged signals remain, preserve HA PVCs and do not silently restore the old store.',
            'Keep the preserved standalone PVC and rollback path until HA validation is accepted; never delete the old PVC.',
        ],
        'rollback': {
            'retained_pvcs': standalone_pvcs,
            'delete_pvcs': False,
            'stop_ha_before_restoring_standalone': True,
            'drain_ha_or_preserve_pending_data': True,
            'retain_ha_pvcs_until_operator_verified': True,
            'restore_target': 'existing standalone StatefulSet and preserved PVC',
            'no_overlapping_stores': True,
        },
    }


__all__ = [
    'CONSUMER_NAME',
    'DRAIN_ZERO_CHECKS',
    'HA_METRICS_SERVICE',
    'HA_PEER_SERVICE',
    'HA_STATEFULSETS',
    'MAX_DRAIN_CHECKS',
    'NatsMigrationError',
    'STREAM_NAME',
    'build_migration_plan',
    'parse_drain_status',
    'selector_overlaps',
    'validate_no_service_selector_overlap',
    'verify_drain_checks',
]
