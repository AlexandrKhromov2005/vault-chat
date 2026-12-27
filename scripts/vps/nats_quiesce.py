"""Unactivated NATS topology-quiesce orchestration over an injected backend.

This module contains the bounded application-side workflow that must happen
before a later, separately reviewed NATS backup or cutover executor may touch a
broker.  It performs no I/O, runs no commands, talks to no Kubernetes or NATS
endpoint, modifies no broker, writes no marker and activates nothing.  Every
effect goes through an injected typed ``QuiesceBackend`` whose methods receive
only structured identities and a timeout bounded by the caller's budget.

The fixed workload set is the current Chat push deployment and the services
that can generate or forward Chat events: Gateway (ingress), Media, Calls and
Chat.  Auth is the sole push consumer and is verified, never stopped here.
Producers stop first and Chat drains last.  Success requires:

* the exact fixed inventory, with immutable Deployment UID and replica counts;
* healthy process and fresh consumer/broker checks, with a fresh FCM Send
  accepted before stopping producers and bounded continuity of that acceptance;
  expired idle provider evidence is explicitly unknown, never called healthy;
* verified graceful shutdown receipts for the exact original Pods, with no
  forced stop, timeout, or loss-counter change;
* three fresh, authenticated NATS observations of the exact standalone or HA
  topology, all zero;
* Auth, and every stopped producer, still matching the expected state.

Any failure before broker mutation restores only the originally stopped exact
Deployments in reverse order and verifies their UID, count and readiness.  A
restore failure returns an explicit intervention state.  Success returns a
bounded ``QuiescedHandle`` with an explicit resume method and topology identity;
it is not a marker or permission to mutate the broker.

This is not proof that no pre-existing events were already lost: Chat event
publication is best effort, graceful close can time out, and NATS ``/jsz`` zero
only reflects the broker.  Fresh zero checks plus verified shutdown evidence
and unchanged loss counters are required here, but production acceptance and a
broker action remain separate reviewed steps.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields
from datetime import datetime, timezone
from enum import Enum
import math
import threading
import time
from typing import Protocol

from scripts.vps import nats_ha_migration as _migration


NAMESPACE = 'vault-chat'
STOP_ORDER = ('gateway', 'media', 'calls', 'chat')
AUTH_DEPLOYMENT = 'auth'
FIXED_DEPLOYMENTS = (*STOP_ORDER, AUTH_DEPLOYMENT)

DRAIN_ZERO_CHECKS = _migration.DRAIN_ZERO_CHECKS
MAX_TRANSITION_TIMEOUT_SECONDS = 300.0
RECOVERY_TIMEOUT_SECONDS = 120.0
MAX_OBSERVATION_AGE_SECONDS = 30.0
MAX_FUTURE_SKEW_SECONDS = 2.0
MAX_REPLICAS = 1024
MAX_ID_LENGTH = 253

LOSS_FIELDS = (
    'chat_events_dropped',
    'chat_events_failed',
    'chat_events_encoding_failures',
    'chat_push_signals_lost',
    'chat_push_signal_encoding_failures',
    'auth_push_failures',
    'auth_push_dropped',
    'auth_push_invalid_tokens',
    'auth_push_malformed_signals',
    'auth_push_skipped',
    'auth_push_expired',
    'auth_push_signals_expired',
    'auth_push_signals_terminated',
    'auth_push_signals_exhausted',
)
PENDING_FIELDS = (
    'chat_event_queue_pending',
    'auth_push_pending',
    'auth_push_signals_in_work',
    'auth_push_stream_pending',
    'auth_push_stream_ack_pending',
)


class QuiesceError(RuntimeError):
    """Safe refusal or failure; ``intervention`` is set when manual action is needed."""

    def __init__(self, message: str, *, code: str,
                 intervention: InterventionState | None = None,
                 resumed: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.code = code
        self.intervention = intervention
        self.resumed = tuple(resumed)


@dataclass(frozen=True)
class InterventionState:
    cause: str
    unresolved: tuple[DeploymentTarget, ...]
    resumed: tuple[str, ...] = ()
    failures: tuple[str, ...] = ()


class TopologyKind(str, Enum):
    STANDALONE = 'standalone'
    HA = 'ha'


@dataclass(frozen=True)
class TopologyIdentity:
    kind: TopologyKind
    namespace: str
    client_service: str
    metrics_service: str
    statefulsets: tuple[str, ...]
    broker_pods: tuple[str, ...]
    pvcs: tuple[str, ...]
    peer_service: str | None = None


def expected_topology(kind: TopologyKind | str) -> TopologyIdentity:
    """Return the one exact fixed topology identity for ``kind``."""
    if isinstance(kind, TopologyKind):
        value = kind
    elif kind == TopologyKind.STANDALONE.value:
        value = TopologyKind.STANDALONE
    elif kind == TopologyKind.HA.value:
        value = TopologyKind.HA
    else:
        raise QuiesceError('unknown NATS topology', code='invalid_topology')
    if value is TopologyKind.STANDALONE:
        return TopologyIdentity(
            kind=TopologyKind.STANDALONE,
            namespace=NAMESPACE,
            client_service='nats',
            metrics_service='nats-metrics',
            statefulsets=('nats',),
            broker_pods=('nats-0',),
            pvcs=('data-nats-0',),
        )
    return TopologyIdentity(
        kind=TopologyKind.HA,
        namespace=NAMESPACE,
        client_service='nats',
        metrics_service='nats-ha-metrics',
        statefulsets=tuple(_migration.HA_STATEFULSETS),
        broker_pods=tuple(_migration.HA_PODS),
        pvcs=tuple(f'data-{name}-0' for name in _migration.HA_STATEFULSETS),
        peer_service='nats-ha-peer',
    )


@dataclass(frozen=True)
class PodIdentity:
    name: str
    uid: str


@dataclass(frozen=True)
class DeploymentState:
    namespace: str
    name: str
    uid: str
    replicas: int
    pods: tuple[PodIdentity, ...]
    ready: bool | None = None


@dataclass(frozen=True)
class DeploymentTarget:
    namespace: str
    name: str
    uid: str
    replicas: int
    original_pods: tuple[PodIdentity, ...]


@dataclass(frozen=True)
class ShutdownReceipt:
    deployment_name: str
    deployment_uid: str
    verified: bool | None = None
    graceful: bool | None = None
    forced: bool | None = None
    timed_out: bool | None = None
    events_dropped_delta: int | None = None
    signals_lost_delta: int | None = None
    events_failed_delta: int | None = None
    event_encoding_failures_delta: int | None = None
    signal_encoding_failures_delta: int | None = None
    pending_after: int | None = None
    stopped_pods: tuple[PodIdentity, ...] = ()
    observed_at: datetime | None = None


@dataclass(frozen=True)
class ResumeReceipt:
    deployment_name: str
    deployment_uid: str
    replicas: int | None = None
    verified: bool | None = None
    ready: bool | None = None
    observed_at: datetime | None = None


@dataclass(frozen=True)
class ConsumerMetrics:
    chat_event_queue_pending: int
    chat_events_dropped: int
    chat_events_failed: int
    chat_events_encoding_failures: int
    chat_push_signals_stored: int
    chat_push_signals_lost: int
    chat_push_signal_encoding_failures: int
    auth_push_pending: int
    auth_push_failures: int
    auth_push_dropped: int
    auth_push_invalid_tokens: int
    auth_push_malformed_signals: int
    auth_push_skipped: int
    auth_push_expired: int
    auth_push_signals_expired: int
    auth_push_signals_in_work: int
    auth_push_signal_deliveries: int
    auth_push_signals_acked: int
    auth_push_signals_retried: int
    auth_push_signals_terminated: int
    auth_push_signals_exhausted: int
    auth_push_stream_pending: int
    auth_push_stream_ack_pending: int


@dataclass(frozen=True)
class ProviderPreflight:
    """One fresh actual Send acceptance, scoped to a single bounded drain."""
    deployment_uid: str
    observed_at: datetime
    last_success: datetime


@dataclass(frozen=True)
class ConsumerHealth:
    namespace: str
    deployment_name: str
    deployment_uid: str
    process_ready: bool | None
    consumer_ready: bool | None
    fcm_available: bool | None
    observed_at: datetime | None
    metrics: ConsumerMetrics | None
    provider_last_success: datetime | None = None


@dataclass(frozen=True)
class NatsObservation:
    authenticated: bool | None
    topology: TopologyIdentity | None
    observed_at: datetime | None
    payloads: Mapping[str, str | bytes] | None


@dataclass(frozen=True)
class QuiesceEvidence:
    topology: TopologyIdentity
    drain_checks: int
    stopped: tuple[DeploymentTarget, ...]
    preserved_auth: DeploymentTarget
    shutdown_receipts: tuple[ShutdownReceipt, ...]
    final_consumer_metrics: ConsumerMetrics
    broker_identity: tuple
    provider_preflight: ProviderPreflight | None = None


@dataclass(frozen=True)
class ResumeResult:
    topology: TopologyIdentity
    resumed: tuple[str, ...]


class Clock(Protocol):
    def monotonic(self) -> float: ...
    def now(self) -> datetime: ...


class _SystemClock:
    def monotonic(self) -> float:
        return time.monotonic()

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class QuiesceBackend(Protocol):
    """Structured backend boundary; no command strings and no broker actions."""

    def list_deployments(self, namespace: str, *, timeout: float) -> Sequence[DeploymentState]: ...

    def consumer_health(self, namespace: str, *, timeout: float,
                        provider_preflight: ProviderPreflight | None = None) -> ConsumerHealth: ...

    def observe_nats(self, topology: TopologyIdentity, *, timeout: float) -> NatsObservation: ...

    def stop_deployment(self, namespace: str, target: DeploymentTarget, *,
                        graceful: bool, timeout: float) -> ShutdownReceipt: ...

    def resume_deployment(self, namespace: str, target: DeploymentTarget, *,
                          timeout: float) -> ResumeReceipt: ...


class QuiescedHandle:
    """Bounded quiesce receipt with an explicit, single-use resume method.

    It stores only the fixed topology, exact stopped targets and evidence.  It
    is not a cluster marker, activation record or permission to modify a broker.
    """

    __slots__ = ('_evidence', '_state', '_lock')

    def __init__(self, evidence: QuiesceEvidence) -> None:
        self._evidence = evidence
        self._state = 'quiesced'
        self._lock = threading.Lock()

    @property
    def topology(self) -> TopologyIdentity:
        return self._evidence.topology

    @property
    def evidence(self) -> QuiesceEvidence:
        return self._evidence

    @property
    def stopped_names(self) -> tuple[str, ...]:
        return tuple(target.name for target in self._evidence.stopped)

    def resume(self, backend: QuiesceBackend, *, timeout: float,
               clock: Clock | None = None) -> ResumeResult:
        clock = _resolve_clock(clock)
        limit = _validate_timeout(timeout)
        deadline = _monotonic(clock) + limit
        if not self._lock.acquire(blocking=False):
            raise QuiesceError('quiesced handle is already being resumed', code='handle_reused')
        try:
            if self._state != 'quiesced':
                code = 'handle_reused' if self._state in ('resuming', 'resumed') else 'handle_needs_intervention'
                raise QuiesceError('quiesced handle cannot be reused', code=code)
            self._state = 'resuming'
        finally:
            self._lock.release()

        targets = self._evidence.stopped
        resumed: list[str] = []
        try:
            inventory = _read_inventory(backend, deadline, clock)
            for target in targets:
                state = inventory[target.name]
                if state.uid != target.uid:
                    raise QuiesceError(f'deployment {target.name} was replaced',
                                       code='unexpected_replacement')
                if state.replicas != 0 or state.pods:
                    raise QuiesceError(f'deployment {target.name} is not quiesced',
                                       code='producer_recreated')
            for target in reversed(targets):
                inventory = _read_inventory(backend, deadline, clock)
                state = inventory[target.name]
                if state.uid != target.uid:
                    raise QuiesceError(f'deployment {target.name} was replaced',
                                       code='unexpected_replacement')
                if state.replicas != 0 or state.pods:
                    raise QuiesceError(f'deployment {target.name} is not quiesced',
                                       code='producer_recreated')
                receipt = _call(
                    backend.resume_deployment,
                    deadline=deadline, clock=clock,
                    error_code='resume_failed', label=f'resume {target.name}',
                    namespace=NAMESPACE, target=target,
                )
                _validate_resume_receipt(receipt, target, clock)
                inventory = _read_inventory(backend, deadline, clock)
                _verify_resumed_state(inventory, target, require_new_pods=True)
                resumed.append(target.name)
            inventory = _read_inventory(backend, deadline, clock)
            for target in targets:
                _verify_resumed_state(inventory, target, require_new_pods=True)
        except QuiesceError as exc:
            unresolved = tuple(
                target for target in reversed(targets)
                if target.name not in resumed
            ) or tuple(targets)
            intervention = InterventionState(
                cause=exc.code,
                unresolved=unresolved,
                resumed=tuple(resumed),
                failures=(exc.code,),
            )
            self._state = 'intervention'
            raise QuiesceError(
                f'resume aborted ({exc.code}); intervention required',
                code=exc.code, intervention=intervention, resumed=tuple(resumed),
            ) from None
        self._state = 'resumed'
        return ResumeResult(topology=self.topology, resumed=tuple(resumed))


def quiesce(backend: QuiesceBackend, *, topology: TopologyKind | str,
            timeout: float, clock: Clock | None = None) -> QuiescedHandle:
    """Drain producers through the injected backend and return a bounded handle."""
    clock = _resolve_clock(clock)
    expected = expected_topology(topology)
    limit = _validate_timeout(timeout)
    deadline = _monotonic(clock) + limit
    stopped: list[DeploymentTarget] = []
    receipts: list[ShutdownReceipt] = []
    targets: dict[str, DeploymentTarget] = {}
    current: DeploymentTarget | None = None

    try:
        inventory = _read_inventory(backend, deadline, clock)
        if any(state.replicas == 0 for state in inventory.values()):
            raise QuiesceError('initial deployment is already quiesced', code='producer_changed')
        targets = {name: _target_from_state(state) for name, state in inventory.items()}
        auth_target = targets[AUTH_DEPLOYMENT]
        initial_health = _read_consumer_health(
            backend, auth_target, None, deadline, clock, final=False,
        )
        baseline = initial_health.metrics
        provider_preflight = None
        if initial_health.provider_last_success is not None:
            provider_preflight = ProviderPreflight(auth_target.uid,
                initial_health.observed_at, initial_health.provider_last_success)
            _require_provider_continuity(provider_preflight, auth_target.uid,
                initial_health.observed_at, initial_health.provider_last_success, ready=True)

        # Establish identity before stopping anything; zero only at the end.
        initial_observation = _read_nats_observation(backend, expected, deadline, clock)
        initial_brokers = _broker_identity(initial_observation, expected, clock)
        _verify_inventory(_read_inventory(backend, deadline, clock), targets, set(), stopped_error='producer_changed')
        for name in STOP_ORDER:
            target = targets[name]
            current = target
            receipt = _call(
                backend.stop_deployment,
                deadline=deadline, clock=clock,
                error_code='stop_failed', label=f'stop {name}',
                namespace=NAMESPACE, target=target, graceful=True,
            )
            _validate_shutdown_receipt(receipt, target, clock)
            inventory = _read_inventory(backend, deadline, clock)
            stopped_names = {item.name for item in stopped} | {name}
            _verify_inventory(inventory, targets, stopped_names, stopped_error='partial_stop')
            stopped.append(target)
            receipts.append(receipt)
            current = None

        _read_consumer_health(
            backend, auth_target, baseline, deadline, clock, final=False,
            provider_preflight=provider_preflight,
        )
        observations: list[NatsObservation] = []
        for _ in range(DRAIN_ZERO_CHECKS):
            observation = _read_nats_observation(backend, expected, deadline, clock)
            if _broker_identity(observation, expected, clock) != initial_brokers:
                raise QuiesceError('NATS identity changed since preflight', code='invalid_nats_observation')
            observations.append(observation)
            _read_consumer_health(
                backend, auth_target, baseline, deadline, clock, final=False,
                provider_preflight=provider_preflight,
            )
        _validate_drain_observations(observations, expected, clock)
        final_health = _read_consumer_health(
            backend, auth_target, baseline, deadline, clock, final=True,
            provider_preflight=provider_preflight,
        )
        final_metrics = final_health.metrics
        inventory = _read_inventory(backend, deadline, clock)
        _verify_inventory(
            inventory, targets, set(STOP_ORDER), stopped_error='producer_recreated',
        )

        evidence = QuiesceEvidence(
            topology=expected,
            drain_checks=DRAIN_ZERO_CHECKS,
            stopped=tuple(stopped),
            preserved_auth=targets[AUTH_DEPLOYMENT],
            shutdown_receipts=tuple(receipts), final_consumer_metrics=final_metrics,
            broker_identity=initial_brokers,
            provider_preflight=provider_preflight,
        )
        return QuiescedHandle(evidence)
    except QuiesceError as exc:
        if not stopped and current is None:
            raise
        # Forward timeout must not strand applications at replicas=0.
        # A separate bounded recovery window applies only to original targets.
        recovery_deadline = _monotonic(clock) + RECOVERY_TIMEOUT_SECONDS
        rollback_targets = list(stopped)
        extra_unresolved: list[DeploymentTarget] = []
        if current is not None and current.name not in {item.name for item in stopped}:
            try:
                inventory = _read_inventory(backend, recovery_deadline, clock)
                state = inventory[current.name]
                if state.uid != current.uid:
                    extra_unresolved.append(current)
                elif (state.replicas != current.replicas
                      or state.pods != current.original_pods):
                    rollback_targets.append(current)
            except QuiesceError:
                extra_unresolved.append(current)
        resumed, intervention = _perform_rollback(
            backend, rollback_targets, recovery_deadline, clock, cause=exc.code,
        )
        if extra_unresolved:
            if intervention is None:
                intervention = InterventionState(
                    cause=exc.code,
                    unresolved=tuple(extra_unresolved),
                    resumed=tuple(resumed),
                )
            else:
                intervention = InterventionState(
                    cause=exc.code,
                    unresolved=intervention.unresolved + tuple(extra_unresolved),
                    resumed=intervention.resumed,
                    failures=intervention.failures,
                )
        if intervention is None:
            raise QuiesceError(
                f'quiesce aborted ({exc.code}); producers restored',
                code=exc.code, resumed=tuple(resumed),
            ) from None
        raise QuiesceError(
            f'quiesce aborted ({exc.code}); intervention required',
            code=exc.code, intervention=intervention, resumed=tuple(resumed),
        ) from None


def _resolve_clock(clock: Clock | None) -> Clock:
    value = _SystemClock() if clock is None else clock
    if not hasattr(value, 'monotonic') or not hasattr(value, 'now'):
        raise QuiesceError('clock is missing monotonic or now', code='invalid_clock')
    return value


def _monotonic(clock: Clock) -> float:
    try:
        value = clock.monotonic()
    except Exception as exc:
        raise QuiesceError(
            f'clock monotonic failed ({type(exc).__name__})', code='invalid_clock',
        ) from None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise QuiesceError('clock monotonic must be finite', code='invalid_clock')
    return float(value)


def _now(clock: Clock) -> datetime:
    try:
        value = clock.now()
    except Exception as exc:
        raise QuiesceError(
            f'clock now failed ({type(exc).__name__})', code='invalid_clock',
        ) from None
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise QuiesceError('clock now must be timezone aware', code='invalid_clock')
    return value


def _validate_timeout(timeout: float) -> float:
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or timeout <= 0
            or timeout > MAX_TRANSITION_TIMEOUT_SECONDS):
        raise QuiesceError('timeout must be positive and bounded', code='invalid_timeout')
    return float(timeout)


def _remaining(deadline: float, clock: Clock) -> float:
    remaining = deadline - _monotonic(clock)
    if not math.isfinite(remaining) or remaining <= 0:
        raise QuiesceError('caller timeout exhausted', code='timeout')
    return remaining


def _call(method, *, deadline: float, clock: Clock, error_code: str,
          label: str, **kwargs):
    timeout = _remaining(deadline, clock)
    try:
        result = method(timeout=timeout, **kwargs)
        _remaining(deadline, clock)
        return result
    except QuiesceError:
        raise
    except Exception as exc:
        raise QuiesceError(
            f'{label} failed ({type(exc).__name__})', code=error_code,
        ) from None


def _bounded_text(value, label: str) -> str:
    if (not isinstance(value, str) or not value or len(value) > MAX_ID_LENGTH
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise QuiesceError(f'{label} must be a bounded non-empty string',
                           code='invalid_evidence')
    return value


def _strict_count(value, label: str, *, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise QuiesceError(f'{label} must be a non-negative integer',
                           code='invalid_evidence')
    if maximum is not None and value > maximum:
        raise QuiesceError(f'{label} exceeds the bound', code='invalid_evidence')
    return value


def _require_fresh(stamp, now: datetime, label: str, *, code: str) -> datetime:
    if not isinstance(stamp, datetime) or stamp.tzinfo is None:
        raise QuiesceError(f'{label} timestamp is missing or not timezone aware',
                           code=code)
    age = (now - stamp).total_seconds()
    if age < -MAX_FUTURE_SKEW_SECONDS or age > MAX_OBSERVATION_AGE_SECONDS:
        raise QuiesceError(f'{label} is outside the freshness bound', code=code)
    return stamp


def _validate_deployment_state(state, expected_name: str) -> DeploymentState:
    if not isinstance(state, DeploymentState):
        raise QuiesceError('missing deployment state', code='invalid_inventory')
    if state.namespace != NAMESPACE or state.name != expected_name:
        raise QuiesceError('deployment identity does not match the fixed namespace/name',
                           code='unauthorized_workload')
    uid = _bounded_text(state.uid, 'deployment UID')
    replicas = _strict_count(state.replicas, 'deployment replicas', maximum=MAX_REPLICAS)
    raw_pods = state.pods
    if (isinstance(raw_pods, (str, bytes, bytearray, Mapping))
            or not isinstance(raw_pods, Sequence)):
        raise QuiesceError('deployment pods must be a sequence', code='invalid_inventory')
    pods: list[PodIdentity] = []
    names: set[str] = set()
    uids: set[str] = set()
    for pod in raw_pods:
        if not isinstance(pod, PodIdentity):
            raise QuiesceError('invalid pod identity', code='invalid_inventory')
        pod_name = _bounded_text(pod.name, 'pod name')
        pod_uid = _bounded_text(pod.uid, 'pod UID')
        if pod_name in names or pod_uid in uids:
            raise QuiesceError('duplicate pod identity', code='invalid_inventory')
        names.add(pod_name)
        uids.add(pod_uid)
        pods.append(PodIdentity(name=pod_name, uid=pod_uid))
    if len(pods) != replicas:
        raise QuiesceError('deployment replica and pod counts disagree',
                           code='invalid_inventory')
    if replicas > 0 and state.ready is not True:
        if state.ready is None:
            raise QuiesceError('deployment readiness is unknown',
                               code='unknown_health')
        raise QuiesceError('deployment is not ready', code='producer_not_ready')
    return DeploymentState(
        namespace=NAMESPACE, name=expected_name, uid=uid, replicas=replicas,
        pods=tuple(pods), ready=state.ready,
    )


def _read_inventory(backend: QuiesceBackend, deadline: float,
                    clock: Clock) -> dict[str, DeploymentState]:
    raw = _call(
        backend.list_deployments,
        deadline=deadline, clock=clock,
        error_code='inventory_failed', label='list deployments',
        namespace=NAMESPACE,
    )
    if (isinstance(raw, (str, bytes, bytearray, Mapping))
            or not isinstance(raw, Sequence)):
        raise QuiesceError('deployment inventory must be a sequence',
                           code='invalid_inventory')
    inventory: dict[str, DeploymentState] = {}
    all_pod_names: set[str] = set()
    all_pod_uids: set[str] = set()
    for item in raw:
        if not isinstance(item, DeploymentState):
            raise QuiesceError('invalid deployment inventory entry',
                               code='invalid_inventory')
        if not isinstance(item.name, str) or item.name not in FIXED_DEPLOYMENTS:
            raise QuiesceError('unauthorized workload name in inventory',
                               code='unauthorized_workload')
        if item.name in inventory:
            raise QuiesceError('duplicate deployment in inventory',
                               code='invalid_inventory')
        state = _validate_deployment_state(item, item.name)
        for pod in state.pods:
            if pod.name in all_pod_names or pod.uid in all_pod_uids:
                raise QuiesceError('pod identity is shared across workloads',
                                   code='invalid_inventory')
            all_pod_names.add(pod.name)
            all_pod_uids.add(pod.uid)
        inventory[state.name] = state
    if set(inventory) != set(FIXED_DEPLOYMENTS):
        raise QuiesceError('deployment inventory is incomplete',
                           code='invalid_inventory')
    return inventory


def _target_from_state(state: DeploymentState) -> DeploymentTarget:
    return DeploymentTarget(
        namespace=state.namespace, name=state.name, uid=state.uid,
        replicas=state.replicas, original_pods=state.pods,
    )


def _validate_shutdown_receipt(receipt, target: DeploymentTarget, clock: Clock) -> None:
    if not isinstance(receipt, ShutdownReceipt):
        raise QuiesceError('shutdown receipt is missing', code='unverified_receipt')
    if receipt.deployment_name != target.name or receipt.deployment_uid != target.uid:
        raise QuiesceError('shutdown receipt identity mismatch',
                           code='unverified_receipt')
    if (receipt.verified is not True or receipt.graceful is not True
            or receipt.forced is not False or receipt.timed_out is not False):
        raise QuiesceError('shutdown receipt is not verified clean and graceful',
                           code='unverified_receipt')
    for value, label in (
        (receipt.events_dropped_delta, 'events dropped delta'),
        (receipt.signals_lost_delta, 'signals lost delta'),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value != 0:
            raise QuiesceError(f'shutdown receipt shows non-zero {label}',
                               code='shutdown_loss')
    if target.name == 'chat':
        for value, label in ((receipt.events_failed_delta, 'events failed'),
                             (receipt.event_encoding_failures_delta, 'event encoding failures'),
                             (receipt.signal_encoding_failures_delta, 'signal encoding failures'),
                             (receipt.pending_after, 'pending after stop')):
            if type(value) is not int or value != 0:
                raise QuiesceError(f'Chat shutdown receipt shows non-zero or absent {label}',code='shutdown_loss')
    raw_pods = receipt.stopped_pods
    if (isinstance(raw_pods, (str, bytes, bytearray, Mapping))
            or not isinstance(raw_pods, Sequence)):
        raise QuiesceError('shutdown receipt lacks exact stopped pods',
                           code='unverified_receipt')
    stopped_pods = []
    for pod in raw_pods:
        if not isinstance(pod, PodIdentity):
            raise QuiesceError('invalid stopped pod receipt',
                               code='unverified_receipt')
        stopped_pods.append((pod.name, pod.uid))
    expected_pods = [(pod.name, pod.uid) for pod in target.original_pods]
    if sorted(stopped_pods) != sorted(expected_pods):
        raise QuiesceError('shutdown receipt does not account for exact original pods',
                           code='partial_stop')
    _require_fresh(receipt.observed_at, _now(clock), 'shutdown receipt',
                   code='unverified_receipt')


def _validate_resume_receipt(receipt, target: DeploymentTarget, clock: Clock) -> None:
    if not isinstance(receipt, ResumeReceipt):
        raise QuiesceError('resume receipt is missing', code='unverified_receipt')
    if receipt.deployment_name != target.name or receipt.deployment_uid != target.uid:
        raise QuiesceError('resume receipt identity mismatch', code='unverified_receipt')
    if receipt.verified is not True or receipt.ready is not True:
        raise QuiesceError('resume receipt is not verified ready',
                           code='unverified_receipt')
    if (isinstance(receipt.replicas, bool) or not isinstance(receipt.replicas, int)
            or receipt.replicas != target.replicas):
        raise QuiesceError('resume receipt replica count mismatch',
                           code='unverified_receipt')
    _require_fresh(receipt.observed_at, _now(clock), 'resume receipt',
                   code='unverified_receipt')


def _verify_inventory(inventory: dict[str, DeploymentState],
                      targets: dict[str, DeploymentTarget], stopped_names: set[str],
                      *, stopped_error: str) -> None:
    for name in FIXED_DEPLOYMENTS:
        state = inventory[name]
        target = targets[name]
        if state.uid != target.uid:
            raise QuiesceError(f'deployment {name} was replaced',
                               code='unexpected_replacement')
        if name in stopped_names:
            if state.replicas != 0 or state.pods:
                raise QuiesceError(f'deployment {name} did not disappear cleanly',
                                   code=stopped_error)
        else:
            if state.replicas != target.replicas or state.pods != target.original_pods:
                raise QuiesceError(f'running deployment {name} changed during transition',
                                   code='producer_changed')


def _verify_resumed_state(inventory: dict[str, DeploymentState],
                          target: DeploymentTarget, *, require_new_pods: bool) -> None:
    state = inventory[target.name]
    if state.uid != target.uid:
        raise QuiesceError(f'deployment {target.name} was replaced',
                           code='unexpected_replacement')
    if state.replicas != target.replicas:
        raise QuiesceError(f'deployment {target.name} replica count was not restored',
                           code='resume_failed')
    if require_new_pods:
        old_uids = {pod.uid for pod in target.original_pods}
        if any(pod.uid in old_uids for pod in state.pods):
            raise QuiesceError(f'deployment {target.name} still has an original pod',
                               code='resume_failed')


def _validate_metrics(metrics) -> ConsumerMetrics:
    if not isinstance(metrics, ConsumerMetrics):
        raise QuiesceError('consumer metrics are missing', code='invalid_evidence')
    for item in fields(ConsumerMetrics):
        _strict_count(getattr(metrics, item.name), f'metric {item.name}')
    return metrics


def _require_provider_continuity(preflight, deployment_uid, observed_at,
                                 last_success, *, ready):
    # A provider failure resets LastSuccess to zero in the Go client. A stale
    # positive timestamp is usable only inside this one preflight-bound drain,
    # never as a new health observation or standalone readiness proof.
    if not isinstance(preflight, ProviderPreflight) or preflight.deployment_uid != deployment_uid:
        raise QuiesceError('provider preflight identity is missing or changed', code='fcm_unavailable')
    for stamp in (preflight.observed_at, preflight.last_success, observed_at, last_success):
        if not isinstance(stamp, datetime) or stamp.tzinfo is None or stamp.utcoffset() is None:
            raise QuiesceError('provider acceptance timestamp missing', code='fcm_unavailable')
    _require_fresh(preflight.last_success, preflight.observed_at, 'initial provider acceptance', code='fcm_unavailable')
    elapsed = (observed_at-preflight.observed_at).total_seconds()
    age = (observed_at-last_success).total_seconds()
    if (elapsed < 0 or elapsed > MAX_TRANSITION_TIMEOUT_SECONDS
            or last_success < preflight.last_success or age < -MAX_FUTURE_SKEW_SECONDS):
        raise QuiesceError('provider preflight continuity expired or regressed', code='fcm_unavailable')
    if ready is True:
        _require_fresh(last_success, observed_at, 'latest provider acceptance', code='fcm_unavailable')
    elif ready is None:
        if age <= MAX_OBSERVATION_AGE_SECONDS:
            raise QuiesceError('provider unknown despite a fresh retained timestamp', code='fcm_unavailable')
    else:
        raise QuiesceError('FCM provider is unavailable', code='fcm_unavailable')


def _read_consumer_health(backend: QuiesceBackend, auth_target: DeploymentTarget,
                          baseline: ConsumerMetrics | None, deadline: float,
                          clock: Clock, *, final: bool,
                          provider_preflight: ProviderPreflight | None = None) -> ConsumerHealth:
    context = {} if provider_preflight is None else {'provider_preflight': provider_preflight}
    health = _call(
        backend.consumer_health,
        deadline=deadline, clock=clock,
        error_code='consumer_health_failed', label='consumer health',
        namespace=NAMESPACE, **context,
    )
    if not isinstance(health, ConsumerHealth):
        raise QuiesceError('consumer health evidence is missing', code='invalid_evidence')
    if health.namespace != NAMESPACE or health.deployment_name != AUTH_DEPLOYMENT:
        raise QuiesceError('consumer health identity mismatch', code='unauthorized_workload')
    if health.deployment_uid != auth_target.uid:
        raise QuiesceError('Auth deployment UID changed', code='unexpected_replacement')
    if (health.process_ready is None or health.consumer_ready is None
            or (health.fcm_available is None and provider_preflight is None)):
        raise QuiesceError('consumer or provider health is unknown', code='unknown_health')
    if health.process_ready is not True:
        raise QuiesceError('Auth process readiness is false', code='auth_not_ready')
    if health.consumer_ready is not True:
        raise QuiesceError('Auth push consumer readiness is false',
                           code='consumer_not_ready')
    _require_fresh(health.observed_at, _now(clock), 'consumer health',
                   code='stale_consumer_health')
    if provider_preflight is None:
        if health.fcm_available is not True:
            raise QuiesceError('FCM provider is unavailable', code='fcm_unavailable')
    else:
        _require_provider_continuity(provider_preflight, auth_target.uid,
            health.observed_at, health.provider_last_success, ready=health.fcm_available)
    metrics = _validate_metrics(health.metrics)
    if baseline is not None:
        for name in LOSS_FIELDS:
            if getattr(metrics, name) != getattr(baseline, name):
                raise QuiesceError(f'loss counter {name} changed during quiesce',
                                   code='metrics_loss_changed')
        for name in PENDING_FIELDS:
            if getattr(metrics, name) > getattr(baseline, name):
                raise QuiesceError(f'pending metric {name} increased during quiesce',
                                   code='metrics_pending_increased')
    if final:
        for name in PENDING_FIELDS:
            if getattr(metrics, name) != 0:
                raise QuiesceError(f'pending metric {name} is not zero after drain',
                                   code='pending_not_zero')
    return health


def _read_nats_observation(backend: QuiesceBackend, topology: TopologyIdentity,
                           deadline: float, clock: Clock) -> NatsObservation:
    observation = _call(
        backend.observe_nats,
        deadline=deadline, clock=clock,
        error_code='nats_observation_failed', label='NATS observation',
        topology=topology,
    )
    if not isinstance(observation, NatsObservation):
        raise QuiesceError('NATS observation evidence is missing',
                           code='invalid_nats_observation')
    if observation.authenticated is not True:
        raise QuiesceError('NATS observation is not authenticated',
                           code='unauthenticated_nats')
    if observation.topology != topology:
        raise QuiesceError('NATS topology identity changed',
                           code='topology_mismatch')
    _require_fresh(observation.observed_at, _now(clock), 'NATS observation',
                   code='stale_nats_observation')
    raw_payloads = observation.payloads
    if (not isinstance(raw_payloads, Mapping)
            or set(raw_payloads) != set(topology.broker_pods)):
        raise QuiesceError('NATS observation brokers do not match topology',
                           code='invalid_nats_observation')
    payloads: dict[str, str | bytes] = {}
    for pod in topology.broker_pods:
        raw = raw_payloads[pod]
        if not isinstance(raw, (str, bytes)):
            raise QuiesceError('NATS observation payload is missing',
                               code='invalid_nats_observation')
        payloads[pod] = raw
    return NatsObservation(
        authenticated=True, topology=topology,
        observed_at=observation.observed_at, payloads=payloads,
    )


def _parse_nats_stamp(raw) -> datetime:
    try:
        _observation, _server, stamp = _migration._parse_snapshot(raw)
    except _migration.NatsMigrationError:
        raise QuiesceError('NATS observation payload was rejected',
                           code='invalid_nats_observation') from None
    return stamp



def _broker_identity(observation: NatsObservation, topology: TopologyIdentity,
                     clock: Clock) -> tuple:
    # Parse the complete bounded schema even before quiescing; counts may be
    # nonzero then, but no replacement broker/raft group can become a clean
    # zero during the transition. Fail closed on unhealthy leader replicas.
    servers, stream_views, consumer_views = [], [], []
    now = _now(clock)
    try:
        for broker in topology.broker_pods:
            raw = observation.payloads[broker]
            _, server, stamp = _migration._parse_snapshot(raw)
            _require_fresh(stamp, now, 'NATS snapshot', code='stale_nats_observation')
            servers.append(server)
            if topology.kind is TopologyKind.HA:
                body = _migration._parse_monitoring_json(raw)
                stream = body['account_details'][0]['stream_detail'][0]
                consumer = stream['consumer_detail'][0]
                stream_views.append(_migration._ha_cluster_view(stream.get('cluster'), broker))
                consumer_views.append(_migration._ha_cluster_view(consumer.get('cluster'), broker))
        if len(set(servers)) != len(servers):
            raise _migration.NatsMigrationError('duplicate broker identity')
        if topology.kind is TopologyKind.HA and (len(set(stream_views)) != 1 or len(set(consumer_views)) != 1):
            raise _migration.NatsMigrationError('inconsistent Preflight raft views')
    except _migration.NatsMigrationError:
        raise QuiesceError('NATS broker identity evidence rejected', code='invalid_nats_observation') from None
    return tuple(servers), tuple(stream_views), tuple(consumer_views)


def _validate_drain_observations(observations: list[NatsObservation],
                                 topology: TopologyIdentity, clock: Clock) -> None:
    if len(observations) != DRAIN_ZERO_CHECKS:
        raise QuiesceError('bounded three-check drain evidence is required',
                           code='invalid_nats_observation')
    now = _now(clock)
    if topology.kind is TopologyKind.STANDALONE:
        payloads = [observation.payloads['nats-0'] for observation in observations]
        try:
            result = _migration.verify_drain_checks(payloads)
        except _migration.NatsMigrationError:
            raise QuiesceError('standalone NATS drain evidence was rejected',
                               code='invalid_nats_observation') from None
        for payload in payloads:
            stamp = _parse_nats_stamp(payload)
            _require_fresh(stamp, now, 'NATS snapshot', code='stale_nats_observation')
        if result.get('drained') is not True:
            raise QuiesceError('standalone NATS queue is not zero',
                               code='drain_not_zero')
        return
    rounds = [
        {pod: observation.payloads[pod] for pod in topology.broker_pods}
        for observation in observations
    ]
    try:
        result = _migration.verify_ha_drain_checks(rounds, observed_at=now)
    except _migration.NatsMigrationError:
        raise QuiesceError('HA NATS drain evidence was rejected',
                           code='invalid_nats_observation') from None
    if result.get('drained') is not True:
        raise QuiesceError('HA NATS queue is not zero', code='drain_not_zero')


def _perform_rollback(backend: QuiesceBackend, targets: list[DeploymentTarget],
                      deadline: float, clock: Clock, *,
                      cause: str) -> tuple[list[str], InterventionState | None]:
    resumed: list[str] = []
    failures: list[str] = []
    for target in reversed(targets):
        try:
            inventory = _read_inventory(backend, deadline, clock)
            state = inventory[target.name]
            if state.uid != target.uid:
                raise QuiesceError(f'deployment {target.name} was replaced',
                                   code='unexpected_replacement')
            receipt = _call(
                backend.resume_deployment,
                deadline=deadline, clock=clock,
                error_code='resume_failed', label=f'resume {target.name}',
                namespace=NAMESPACE, target=target,
            )
            _validate_resume_receipt(receipt, target, clock)
            inventory = _read_inventory(backend, deadline, clock)
            _verify_resumed_state(inventory, target, require_new_pods=False)
            resumed.append(target.name)
        except QuiesceError as exc:
            failures.append(exc.code)
            unresolved = tuple(
                item for item in reversed(targets)
                if item.name not in resumed
            )
            return resumed, InterventionState(
                cause=cause, unresolved=unresolved,
                resumed=tuple(resumed), failures=tuple(failures),
            )
    return resumed, None


__all__ = [
    'AUTH_DEPLOYMENT',
    'Clock',
    'ConsumerHealth',
    'ConsumerMetrics',
    'DRAIN_ZERO_CHECKS',
    'DeploymentState',
    'DeploymentTarget',
    'FIXED_DEPLOYMENTS',
    'InterventionState',
    'NAMESPACE',
    'NatsObservation',
    'PodIdentity',
    'QuiesceBackend',
    'QuiesceError',
    'QuiesceEvidence',
    'QuiescedHandle',
    'ResumeReceipt',
    'ResumeResult',
    'STOP_ORDER',
    'ShutdownReceipt',
    'TopologyIdentity',
    'TopologyKind',
    'expected_topology',
    'quiesce',
]
