"""Pure source-only evidence parsing for the NATS quiesce backend contract.

This module performs no I/O, executes no command or network operation, reads no
files, contacts no cluster and writes no marker.  It turns already-collected,
synthetic or operator-supplied text into the strict evidence types used by
``scripts/vps/nats_quiesce.py``:

* ``parse_chat_metrics`` parses the exact unlabelled single-Pod Chat metrics
  actually registered by ``cmd/chat/main.go``: queue pending, dropped, failed,
  encoding failures, push stored, push lost and push signal encoding failures.
* ``parse_auth_metrics`` parses the exact unlabelled single-Pod Auth metrics
  actually registered by ``cmd/auth/push.go``.  Negative values, including the
  stream ``-1`` unknown sentinel, are refused; zero pending is not interpreted
  as consumer or FCM-provider health.
* ``parse_chat_shutdown_receipt`` parses the one versioned JSON slog receipt
  emitted by ``closePublisher`` in ``cmd/chat/main.go``.  Missing, duplicate,
  extra, non-boolean, non-integer, negative, inconsistent, unknown-version or
  stale fields are rejected.
* ``verify_chat_shutdown`` compares that final receipt with the pre-stop exact
  counters from one Chat Pod and binds the result to caller-supplied trusted
  identity metadata.  Pod or Deployment identities are never inferred from log
  text, metrics or a guessed source.

This module does not prove that Gateway, Media or Calls shut down gracefully
and does not prove Auth process readiness, Auth push-consumer health or FCM
provider availability.  Those boundaries still require separately verified
application instrumentation and trusted identity binding.  In particular, zero
pending gauges and unchanged counters are not proof of consumer or FCM health.
"""
from __future__ import annotations

from dataclasses import dataclass, fields
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, localcontext
import json
import re

from scripts.vps import nats_quiesce as _q


CHAT_DEPLOYMENT = 'chat'

MAX_RECEIPT_BYTES = 16 * 1024
MAX_METRICS_BYTES = 256 * 1024
MAX_METRICS_LINES = 4096
MAX_METRIC_LINE_LENGTH = 4096
MAX_METRIC_TOKEN_LENGTH = 32
MAX_JSON_INT_DIGITS = 20
MAX_COUNT = (1 << 64) - 1

DRAINED_MESSAGE = 'chat events drained'
NOT_DRAINED_MESSAGE = 'chat events not drained'

_METRIC_NAME_RE = re.compile(r'[A-Za-z_:][A-Za-z0-9_:]*')
_METRIC_NUMBER_RE = re.compile(
    r'(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?'
)
_TYPE_LINE_RE = re.compile(
    r'# TYPE ([A-Za-z_:][A-Za-z0-9_:]*) '
    r'(counter|gauge|histogram|summary|untyped)'
)
_TIMESTAMP_RE = re.compile(
    r'(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})'
    r'(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})'
)

_CHAT_METRICS = (
    ('vault_event_queue_pending', 'chat_event_queue_pending', 'gauge'),
    ('vault_events_dropped_total', 'chat_events_dropped', 'counter'),
    ('vault_events_publish_failures_total', 'chat_events_failed', 'counter'),
    (
        'vault_events_encoding_failures_total',
        'chat_events_encoding_failures',
        'counter',
    ),
    ('vault_push_signals_stored_total', 'chat_push_signals_stored', 'counter'),
    ('vault_push_signals_lost_total', 'chat_push_signals_lost', 'counter'),
    (
        'vault_push_signal_encoding_failures_total',
        'chat_push_signal_encoding_failures',
        'counter',
    ),
)

_AUTH_METRICS = (
    ('vault_push_pending', 'auth_push_pending', 'gauge'),
    ('vault_push_failures_total', 'auth_push_failures', 'counter'),
    ('vault_push_dropped_total', 'auth_push_dropped', 'counter'),
    (
        'vault_push_invalid_tokens_total',
        'auth_push_invalid_tokens',
        'counter',
    ),
    (
        'vault_push_malformed_signals_total',
        'auth_push_malformed_signals',
        'counter',
    ),
    ('vault_push_skipped_total', 'auth_push_skipped', 'counter'),
    ('vault_push_expired_total', 'auth_push_expired', 'counter'),
    ('vault_push_signals_expired_total', 'auth_push_signals_expired', 'counter'),
    ('vault_push_signals_in_work', 'auth_push_signals_in_work', 'gauge'),
    (
        'vault_push_signal_deliveries_total',
        'auth_push_signal_deliveries',
        'counter',
    ),
    (
        'vault_push_signals_acked_total',
        'auth_push_signals_acked',
        'counter',
    ),
    (
        'vault_push_signals_retried_total',
        'auth_push_signals_retried',
        'counter',
    ),
    (
        'vault_push_signals_terminated_total',
        'auth_push_signals_terminated',
        'counter',
    ),
    (
        'vault_push_signals_exhausted_total',
        'auth_push_signals_exhausted',
        'counter',
    ),
    ('vault_push_stream_pending', 'auth_push_stream_pending', 'gauge'),
    (
        'vault_push_stream_ack_pending',
        'auth_push_stream_ack_pending',
        'gauge',
    ),
)

_RECEIPT_KEYS = frozenset({
    'time',
    'level',
    'msg',
    'receipt_version',
    'grpc_graceful',
    'queue_drained',
    'queue_pending',
    'dropped_total',
    'events_failed_total',
    'event_encoding_failures_total',
    'signals_stored_total',
    'signals_lost_total',
    'signal_encoding_failures_total',
})


@dataclass(frozen=True)
class TrustedChatPodIdentity:
    """Caller-supplied trusted identity; never inferred from evidence text."""

    namespace: str
    deployment_name: str
    deployment_uid: str
    pod_name: str
    pod_uid: str


@dataclass(frozen=True)
class ChatPodMetrics:
    """Exact unlabelled Chat Pod metrics from one scrape, unbound to identity."""

    chat_event_queue_pending: int
    chat_events_dropped: int
    chat_events_failed: int
    chat_events_encoding_failures: int
    chat_push_signals_stored: int
    chat_push_signals_lost: int
    chat_push_signal_encoding_failures: int


@dataclass(frozen=True)
class AuthPodMetrics:
    """Exact unlabelled Auth Pod metrics; metrics only, never health proof."""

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
class ChatShutdownReceipt:
    """Strictly parsed final receipt for ``closePublisher``'s slog record."""

    receipt_version: int
    grpc_graceful: bool
    queue_drained: bool
    queue_pending: int
    dropped_total: int
    events_failed_total: int
    event_encoding_failures_total: int
    signals_stored_total: int
    signals_lost_total: int
    signal_encoding_failures_total: int
    level: str
    message: str
    observed_at: datetime


@dataclass(frozen=True)
class VerifiedChatShutdown:
    """Verified Chat Pod shutdown evidence bound to trusted caller identity."""

    identity: TrustedChatPodIdentity
    observed_at: datetime
    grpc_graceful: bool
    queue_drained: bool
    queue_pending_before: int
    queue_pending_after: int
    events_dropped_delta: int
    events_failed_delta: int
    event_encoding_failures_delta: int
    signals_stored_delta: int
    signals_lost_delta: int
    signal_encoding_failures_delta: int
    baseline: ChatPodMetrics
    receipt: ChatShutdownReceipt


def _metric_count(value, label: str) -> int:
    count = _q._strict_count(value, label)
    if count > MAX_COUNT:
        raise _q.QuiesceError(
            f'{label} exceeds the bound', code='invalid_evidence',
        )
    return count


def _receipt_count(value, label: str) -> int:
    if type(value) is not int or value < 0 or value > MAX_COUNT:
        raise _q.QuiesceError(
            f'shutdown receipt {label} must be an exact non-negative integer',
            code='unverified_receipt',
        )
    return value


def _validate_chat_metrics(metrics) -> ChatPodMetrics:
    if not isinstance(metrics, ChatPodMetrics):
        raise _q.QuiesceError(
            'Chat Pod metrics are missing', code='invalid_evidence',
        )
    for item in fields(ChatPodMetrics):
        _metric_count(getattr(metrics, item.name), f'Chat metric {item.name}')
    return metrics


def _validate_auth_metrics(metrics) -> AuthPodMetrics:
    if not isinstance(metrics, AuthPodMetrics):
        raise _q.QuiesceError(
            'Auth Pod metrics are missing', code='invalid_evidence',
        )
    for item in fields(AuthPodMetrics):
        _metric_count(getattr(metrics, item.name), f'Auth metric {item.name}')
    return metrics


def _validate_identity(identity) -> TrustedChatPodIdentity:
    if not isinstance(identity, TrustedChatPodIdentity):
        raise _q.QuiesceError(
            'trusted Chat Pod identity is missing', code='invalid_evidence',
        )
    namespace = _q._bounded_text(identity.namespace, 'identity namespace')
    if namespace != _q.NAMESPACE:
        raise _q.QuiesceError(
            'trusted identity namespace is not the fixed namespace',
            code='unauthorized_workload',
        )
    deployment_name = _q._bounded_text(
        identity.deployment_name, 'identity deployment name',
    )
    if deployment_name != CHAT_DEPLOYMENT:
        raise _q.QuiesceError(
            'trusted identity is not the Chat Deployment',
            code='unauthorized_workload',
        )
    deployment_uid = _q._bounded_text(
        identity.deployment_uid, 'deployment UID',
    )
    pod_name = _q._bounded_text(identity.pod_name, 'pod name')
    pod_uid = _q._bounded_text(identity.pod_uid, 'pod UID')
    return TrustedChatPodIdentity(
        namespace=namespace,
        deployment_name=deployment_name,
        deployment_uid=deployment_uid,
        pod_name=pod_name,
        pod_uid=pod_uid,
    )


def _bounded_input_text(raw, limit: int, label: str, code: str) -> str:
    if isinstance(raw, bytes):
        if len(raw) > limit:
            raise _q.QuiesceError(
                f'{label} exceeds the size bound', code=code,
            )
        try:
            return raw.decode('utf-8')
        except UnicodeDecodeError:
            raise _q.QuiesceError(
                f'{label} is not valid UTF-8', code=code,
            ) from None
    if isinstance(raw, str):
        try:
            encoded = raw.encode('utf-8')
        except UnicodeEncodeError:
            raise _q.QuiesceError(
                f'{label} is not valid text', code=code,
            ) from None
        if len(encoded) > limit:
            raise _q.QuiesceError(
                f'{label} exceeds the size bound', code=code,
            )
        return raw
    raise _q.QuiesceError(
        f'{label} must be text or bytes', code=code,
    )


def _parse_metric_integer(token: str, metric: str) -> int:
    if (not token or len(token) > MAX_METRIC_TOKEN_LENGTH
            or _METRIC_NUMBER_RE.fullmatch(token) is None):
        raise _q.QuiesceError(
            f'metric {metric} must be an exact non-negative integer',
            code='invalid_evidence',
        )
    try:
        value = Decimal(token)
    except InvalidOperation:
        raise _q.QuiesceError(
            f'metric {metric} is not a valid number', code='invalid_evidence',
        ) from None
    with localcontext() as context:
        context.prec = max(64, len(token) + 4)
        if (not value.is_finite() or value < 0
                or value > MAX_COUNT
                or value != value.to_integral_value()):
            raise _q.QuiesceError(
                f'metric {metric} must be a bounded non-negative integer',
                code='invalid_evidence',
            )
    return int(value)


def _skip_labels(line: str, start: int, line_number: int) -> int:
    index = start + 1
    in_quote = False
    escaped = False
    while index < len(line):
        char = line[index]
        if in_quote:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                in_quote = False
        else:
            if char == '"':
                in_quote = True
            elif char == '}':
                return index + 1
            elif char == '{':
                raise _q.QuiesceError(
                    f'malformed metric labels on line {line_number}',
                    code='invalid_evidence',
                )
        index += 1
    raise _q.QuiesceError(
        f'unterminated metric labels on line {line_number}',
        code='invalid_evidence',
    )


def _parse_metric_sample(line: str, line_number: int):
    match = _METRIC_NAME_RE.match(line)
    if match is None:
        raise _q.QuiesceError(
            f'malformed metric sample on line {line_number}',
            code='invalid_evidence',
        )
    name = match.group(0)
    position = match.end()
    labelled = False
    if position < len(line) and line[position] == '{':
        labelled = True
        position = _skip_labels(line, position, line_number)
    if position >= len(line) or line[position] not in ' \t':
        raise _q.QuiesceError(
            f'malformed metric sample on line {line_number}',
            code='invalid_evidence',
        )
    tokens = line[position:].split()
    if len(tokens) not in (1, 2):
        raise _q.QuiesceError(
            f'malformed metric sample on line {line_number}',
            code='invalid_evidence',
        )
    return name, labelled, tokens


def _parse_metrics(raw, specification: tuple, label: str) -> dict[str, int]:
    expected = {
        name: (field_name, kind)
        for name, field_name, kind in specification
    }
    text = _bounded_input_text(
        raw, MAX_METRICS_BYTES, label, 'invalid_evidence',
    )
    if not text.strip():
        raise _q.QuiesceError(f'{label} is empty', code='invalid_evidence')
    lines = text.split('\n')
    if lines and lines[-1] == '':
        lines.pop()
    if len(lines) > MAX_METRICS_LINES:
        raise _q.QuiesceError(
            f'{label} exceeds the line bound', code='invalid_evidence',
        )
    samples: dict[str, int] = {}
    declared_types: set[str] = set()
    for line_number, raw_line in enumerate(lines, 1):
        line = raw_line[:-1] if raw_line.endswith('\r') else raw_line
        if '\r' in line:
            raise _q.QuiesceError(
                f'{label} contains an invalid carriage return',
                code='invalid_evidence',
            )
        if len(line) > MAX_METRIC_LINE_LENGTH:
            raise _q.QuiesceError(
                f'{label} line exceeds the bound on line {line_number}',
                code='invalid_evidence',
            )
        if not line:
            continue
        if line.startswith('#'):
            if line.startswith('# TYPE'):
                type_match = _TYPE_LINE_RE.fullmatch(line)
                if type_match is None:
                    raise _q.QuiesceError(
                        f'{label} has a malformed TYPE comment on line '
                        f'{line_number}',
                        code='invalid_evidence',
                    )
                name, kind = type_match.groups()
                if name in expected:
                    if kind != expected[name][1]:
                        raise _q.QuiesceError(
                            f'{label} declares wrong metric type for {name}',
                            code='invalid_evidence',
                        )
                    if name in declared_types:
                        raise _q.QuiesceError(
                            f'{label} duplicates metric type for {name}',
                            code='invalid_evidence',
                        )
                    declared_types.add(name)
            continue
        name, labelled, tokens = _parse_metric_sample(line, line_number)
        if name not in expected:
            continue
        if labelled:
            raise _q.QuiesceError(
                f'{label} metric {name} must be unlabelled',
                code='invalid_evidence',
            )
        if len(tokens) != 1:
            raise _q.QuiesceError(
                f'{label} metric {name} must not carry a timestamp',
                code='invalid_evidence',
            )
        if name in samples:
            raise _q.QuiesceError(
                f'{label} duplicates metric {name}', code='invalid_evidence',
            )
        samples[name] = _parse_metric_integer(tokens[0], name)
    values: dict[str, int] = {}
    for name, (field_name, _kind) in expected.items():
        if name not in samples:
            raise _q.QuiesceError(
                f'{label} is missing required metric {name}',
                code='invalid_evidence',
            )
        values[field_name] = samples[name]
    return values


def parse_chat_metrics(raw) -> ChatPodMetrics:
    """Parse one bounded Prometheus text body of exact Chat metrics only."""
    values = _parse_metrics(raw, _CHAT_METRICS, 'Chat metrics')
    return _validate_chat_metrics(ChatPodMetrics(**values))


def parse_auth_metrics(raw) -> AuthPodMetrics:
    """Parse one bounded Prometheus text body of exact Auth metrics only.

    This returns a metric snapshot, never process readiness, consumer
    readiness or FCM-provider health evidence.  Metrics are unlabelled and
    must be bound to the exact Pod by trusted caller metadata elsewhere.
    """
    values = _parse_metrics(raw, _AUTH_METRICS, 'Auth metrics')
    return _validate_auth_metrics(AuthPodMetrics(**values))


def combine_consumer_metrics(
    chat: ChatPodMetrics, auth: AuthPodMetrics,
) -> _q.ConsumerMetrics:
    """Combine Chat and Auth metric snapshots into the existing q contract.

    This is only the ``ConsumerMetrics`` value object.  It does not create a
    ``ConsumerHealth`` and does not attest process readiness, consumer
    readiness, FCM availability, observation freshness or Pod identity.
    """
    chat = _validate_chat_metrics(chat)
    auth = _validate_auth_metrics(auth)
    return _q.ConsumerMetrics(
        chat_event_queue_pending=chat.chat_event_queue_pending,
        chat_events_dropped=chat.chat_events_dropped,
        chat_events_failed=chat.chat_events_failed,
        chat_events_encoding_failures=chat.chat_events_encoding_failures,
        chat_push_signals_stored=chat.chat_push_signals_stored,
        chat_push_signals_lost=chat.chat_push_signals_lost,
        chat_push_signal_encoding_failures=(
            chat.chat_push_signal_encoding_failures
        ),
        auth_push_pending=auth.auth_push_pending,
        auth_push_failures=auth.auth_push_failures,
        auth_push_dropped=auth.auth_push_dropped,
        auth_push_invalid_tokens=auth.auth_push_invalid_tokens,
        auth_push_malformed_signals=auth.auth_push_malformed_signals,
        auth_push_skipped=auth.auth_push_skipped,
        auth_push_expired=auth.auth_push_expired,
        auth_push_signals_expired=auth.auth_push_signals_expired,
        auth_push_signals_in_work=auth.auth_push_signals_in_work,
        auth_push_signal_deliveries=auth.auth_push_signal_deliveries,
        auth_push_signals_acked=auth.auth_push_signals_acked,
        auth_push_signals_retried=auth.auth_push_signals_retried,
        auth_push_signals_terminated=auth.auth_push_signals_terminated,
        auth_push_signals_exhausted=auth.auth_push_signals_exhausted,
        auth_push_stream_pending=auth.auth_push_stream_pending,
        auth_push_stream_ack_pending=auth.auth_push_stream_ack_pending,
    )


def _parse_slog_time(value) -> datetime:
    if not isinstance(value, str):
        raise _q.QuiesceError(
            'shutdown receipt time must be a string',
            code='unverified_receipt',
        )
    match = _TIMESTAMP_RE.fullmatch(value)
    if match is None:
        raise _q.QuiesceError(
            'shutdown receipt time is not a strict RFC3339 timestamp',
            code='unverified_receipt',
        )
    (
        year_text,
        month_text,
        day_text,
        hour_text,
        minute_text,
        second_text,
        fraction_text,
        zone_text,
    ) = match.groups()
    microsecond = 0
    if fraction_text is not None:
        microsecond = int((fraction_text + '000000')[:6])
    if zone_text == 'Z':
        tzinfo = timezone.utc
    else:
        sign = 1 if zone_text[0] == '+' else -1
        offset_hours = int(zone_text[1:3])
        offset_minutes = int(zone_text[4:6])
        if offset_hours > 23 or offset_minutes > 59:
            raise _q.QuiesceError(
                'shutdown receipt timezone offset is invalid',
                code='unverified_receipt',
            )
        tzinfo = timezone(
            sign * timedelta(hours=offset_hours, minutes=offset_minutes),
        )
    try:
        return datetime(
            int(year_text),
            int(month_text),
            int(day_text),
            int(hour_text),
            int(minute_text),
            int(second_text),
            microsecond,
            tzinfo=tzinfo,
        )
    except ValueError:
        raise _q.QuiesceError(
            'shutdown receipt time is invalid', code='unverified_receipt',
        ) from None


def _validate_now(now) -> datetime:
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise _q.QuiesceError(
            'trusted current time must be timezone aware',
            code='invalid_evidence',
        )
    try:
        offset = now.utcoffset()
    except Exception:
        raise _q.QuiesceError(
            'trusted current time is invalid', code='invalid_evidence',
        ) from None
    if offset is None:
        raise _q.QuiesceError(
            'trusted current time must be timezone aware',
            code='invalid_evidence',
        )
    return now


def _receipt_object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _q.QuiesceError(
                'shutdown receipt contains a duplicate JSON key',
                code='unverified_receipt',
            )
        result[key] = value
    return result


def _receipt_parse_int(token: str) -> int:
    if len(token) > MAX_JSON_INT_DIGITS + 1:
        raise _q.QuiesceError(
            'shutdown receipt integer exceeds the bound',
            code='unverified_receipt',
        )
    value = int(token)
    if value < -MAX_COUNT or value > MAX_COUNT:
        raise _q.QuiesceError(
            'shutdown receipt integer exceeds the bound',
            code='unverified_receipt',
        )
    return value


def _receipt_parse_float(_token: str):
    raise _q.QuiesceError(
        'shutdown receipt numbers must be exact integers',
        code='unverified_receipt',
    )


def _receipt_parse_constant(_token: str):
    raise _q.QuiesceError(
        'shutdown receipt contains a non-finite number',
        code='unverified_receipt',
    )


def _validate_receipt(receipt) -> ChatShutdownReceipt:
    if not isinstance(receipt, ChatShutdownReceipt):
        raise _q.QuiesceError(
            'shutdown receipt is missing', code='unverified_receipt',
        )
    version = _receipt_count(receipt.receipt_version, 'receipt_version')
    if version != 1:
        raise _q.QuiesceError(
            'unsupported shutdown receipt version', code='unverified_receipt',
        )
    if type(receipt.grpc_graceful) is not bool:
        raise _q.QuiesceError(
            'shutdown receipt grpc_graceful must be boolean',
            code='unverified_receipt',
        )
    if type(receipt.queue_drained) is not bool:
        raise _q.QuiesceError(
            'shutdown receipt queue_drained must be boolean',
            code='unverified_receipt',
        )
    for label, value in (
        ('queue_pending', receipt.queue_pending),
        ('dropped_total', receipt.dropped_total),
        ('events_failed_total', receipt.events_failed_total),
        (
            'event_encoding_failures_total',
            receipt.event_encoding_failures_total,
        ),
        ('signals_stored_total', receipt.signals_stored_total),
        ('signals_lost_total', receipt.signals_lost_total),
        (
            'signal_encoding_failures_total',
            receipt.signal_encoding_failures_total,
        ),
    ):
        _receipt_count(value, label)
    if receipt.level not in ('INFO', 'WARN'):
        raise _q.QuiesceError(
            'shutdown receipt has an unknown log level',
            code='unverified_receipt',
        )
    if receipt.message not in (DRAINED_MESSAGE, NOT_DRAINED_MESSAGE):
        raise _q.QuiesceError(
            'shutdown receipt has an unknown message',
            code='unverified_receipt',
        )
    if not isinstance(receipt.observed_at, datetime):
        raise _q.QuiesceError(
            'shutdown receipt time is missing', code='unverified_receipt',
        )
    try:
        offset = receipt.observed_at.utcoffset()
    except Exception:
        raise _q.QuiesceError(
            'shutdown receipt time is invalid', code='unverified_receipt',
        ) from None
    if receipt.observed_at.tzinfo is None or offset is None:
        raise _q.QuiesceError(
            'shutdown receipt time must be timezone aware',
            code='unverified_receipt',
        )
    if receipt.queue_drained and receipt.queue_pending != 0:
        raise _q.QuiesceError(
            'shutdown receipt queue_drained contradicts non-zero pending',
            code='unverified_receipt',
        )
    clean = (
        receipt.grpc_graceful is True
        and receipt.queue_drained is True
        and receipt.queue_pending == 0
    )
    if clean:
        if receipt.level != 'INFO' or receipt.message != DRAINED_MESSAGE:
            raise _q.QuiesceError(
                'shutdown receipt clean fields contradict log level/message',
                code='unverified_receipt',
            )
    else:
        if receipt.level != 'WARN' or receipt.message != NOT_DRAINED_MESSAGE:
            raise _q.QuiesceError(
                'shutdown receipt non-clean fields contradict log level/message',
                code='unverified_receipt',
            )
    return receipt


def parse_chat_shutdown_receipt(raw, *, now: datetime) -> ChatShutdownReceipt:
    """Strictly parse one final JSON slog receipt and check its freshness."""
    trusted_now = _validate_now(now)
    text = _bounded_input_text(
        raw, MAX_RECEIPT_BYTES, 'shutdown receipt', 'unverified_receipt',
    )
    if not text.strip():
        raise _q.QuiesceError(
            'shutdown receipt is empty', code='unverified_receipt',
        )
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_receipt_object_pairs,
            parse_int=_receipt_parse_int,
            parse_float=_receipt_parse_float,
            parse_constant=_receipt_parse_constant,
        )
    except _q.QuiesceError:
        raise
    except (ValueError, RecursionError, UnicodeError):
        raise _q.QuiesceError(
            'shutdown receipt is not valid JSON', code='unverified_receipt',
        ) from None
    if not isinstance(parsed, dict):
        raise _q.QuiesceError(
            'shutdown receipt must be a JSON object',
            code='unverified_receipt',
        )
    keys = set(parsed)
    if keys != _RECEIPT_KEYS:
        missing = _RECEIPT_KEYS - keys
        if missing:
            raise _q.QuiesceError(
                f'shutdown receipt is missing field {sorted(missing)[0]}',
                code='unverified_receipt',
            )
        raise _q.QuiesceError(
            'shutdown receipt contains unexpected fields',
            code='unverified_receipt',
        )
    observed_at = _parse_slog_time(parsed['time'])
    receipt = ChatShutdownReceipt(
        receipt_version=parsed['receipt_version'],
        grpc_graceful=parsed['grpc_graceful'],
        queue_drained=parsed['queue_drained'],
        queue_pending=parsed['queue_pending'],
        dropped_total=parsed['dropped_total'],
        events_failed_total=parsed['events_failed_total'],
        event_encoding_failures_total=parsed['event_encoding_failures_total'],
        signals_stored_total=parsed['signals_stored_total'],
        signals_lost_total=parsed['signals_lost_total'],
        signal_encoding_failures_total=(
            parsed['signal_encoding_failures_total']
        ),
        level=parsed['level'],
        message=parsed['msg'],
        observed_at=observed_at,
    )
    _validate_receipt(receipt)
    _q._require_fresh(
        receipt.observed_at, trusted_now, 'shutdown receipt',
        code='unverified_receipt',
    )
    return receipt


def verify_chat_shutdown(
    identity: TrustedChatPodIdentity,
    baseline: ChatPodMetrics,
    receipt: ChatShutdownReceipt,
    *,
    now: datetime,
) -> VerifiedChatShutdown:
    """Verify one Chat Pod receipt against its exact pre-stop metrics."""
    trusted_identity = _validate_identity(identity)
    trusted_baseline = _validate_chat_metrics(baseline)
    trusted_receipt = _validate_receipt(receipt)
    trusted_now = _validate_now(now)
    _q._require_fresh(
        trusted_receipt.observed_at, trusted_now, 'shutdown receipt',
        code='unverified_receipt',
    )
    if trusted_receipt.grpc_graceful is not True:
        raise _q.QuiesceError(
            'Chat gRPC shutdown was not graceful', code='unverified_receipt',
        )
    if trusted_receipt.queue_drained is not True:
        raise _q.QuiesceError(
            'Chat event queue was not drained', code='unverified_receipt',
        )
    if trusted_receipt.queue_pending != 0:
        raise _q.QuiesceError(
            'Chat event queue pending after shutdown is not zero',
            code='shutdown_loss',
        )
    loss_pairs = (
        (
            'events dropped',
            trusted_baseline.chat_events_dropped,
            trusted_receipt.dropped_total,
        ),
        (
            'events failed',
            trusted_baseline.chat_events_failed,
            trusted_receipt.events_failed_total,
        ),
        (
            'event encoding failures',
            trusted_baseline.chat_events_encoding_failures,
            trusted_receipt.event_encoding_failures_total,
        ),
        (
            'push signals lost',
            trusted_baseline.chat_push_signals_lost,
            trusted_receipt.signals_lost_total,
        ),
        (
            'push signal encoding failures',
            trusted_baseline.chat_push_signal_encoding_failures,
            trusted_receipt.signal_encoding_failures_total,
        ),
    )
    stored_pair = (
        'push signals stored',
        trusted_baseline.chat_push_signals_stored,
        trusted_receipt.signals_stored_total,
    )
    for label, before, after in (*loss_pairs, stored_pair):
        if after < before:
            raise _q.QuiesceError(
                f'Chat {label} counter reset or decreased',
                code='shutdown_loss',
            )
    for label, before, after in loss_pairs:
        if after != before:
            raise _q.QuiesceError(
                f'Chat {label} increased during shutdown',
                code='shutdown_loss',
            )
    return VerifiedChatShutdown(
        identity=trusted_identity,
        observed_at=trusted_receipt.observed_at,
        grpc_graceful=True,
        queue_drained=True,
        queue_pending_before=trusted_baseline.chat_event_queue_pending,
        queue_pending_after=trusted_receipt.queue_pending,
        events_dropped_delta=(
            trusted_receipt.dropped_total
            - trusted_baseline.chat_events_dropped
        ),
        events_failed_delta=(
            trusted_receipt.events_failed_total
            - trusted_baseline.chat_events_failed
        ),
        event_encoding_failures_delta=(
            trusted_receipt.event_encoding_failures_total
            - trusted_baseline.chat_events_encoding_failures
        ),
        signals_stored_delta=(
            trusted_receipt.signals_stored_total
            - trusted_baseline.chat_push_signals_stored
        ),
        signals_lost_delta=(
            trusted_receipt.signals_lost_total
            - trusted_baseline.chat_push_signals_lost
        ),
        signal_encoding_failures_delta=(
            trusted_receipt.signal_encoding_failures_total
            - trusted_baseline.chat_push_signal_encoding_failures
        ),
        baseline=trusted_baseline,
        receipt=trusted_receipt,
    )


def verify_bound_chat_shutdown(
    baseline_identity: TrustedChatPodIdentity,
    baseline: ChatPodMetrics,
    baseline_observed_at: datetime,
    receipt_identity: TrustedChatPodIdentity,
    receipt: ChatShutdownReceipt,
    *,
    stop_requested_at: datetime,
    now: datetime,
) -> VerifiedChatShutdown:
    """Bind the baseline and final receipt to the same trusted Pod and stop.

    The collection adapter must obtain both identities and times independently
    from the controlled workload/transport, not from caller-provided log text.
    This still does not establish Kubernetes exit status or authorize mutation.
    """
    before = _validate_identity(baseline_identity)
    after = _validate_identity(receipt_identity)
    if before != after:
        raise _q.QuiesceError('Chat Pod identity changed during stop', code='unexpected_replacement')
    observed_before = _validate_now(baseline_observed_at)
    stopped = _validate_now(stop_requested_at)
    current = _validate_now(now)
    parsed_receipt = _validate_receipt(receipt)
    if not (observed_before <= stopped <= parsed_receipt.observed_at <= current):
        raise _q.QuiesceError('Chat baseline/stop/receipt timing is inconsistent', code='unverified_receipt')
    if (stopped - observed_before).total_seconds() > _q.MAX_OBSERVATION_AGE_SECONDS:
        raise _q.QuiesceError('Chat baseline was stale at stop time', code='unverified_receipt')
    if (parsed_receipt.observed_at - stopped).total_seconds() > _q.RECOVERY_TIMEOUT_SECONDS:
        raise _q.QuiesceError('Chat receipt exceeds bounded stop window', code='unverified_receipt')
    return verify_chat_shutdown(before, baseline, parsed_receipt, now=current)


def parse_and_verify_chat_shutdown(
    identity: TrustedChatPodIdentity,
    raw_baseline: str | bytes,
    raw_receipt: str | bytes,
    *,
    now: datetime,
) -> VerifiedChatShutdown:
    """Parse Chat baseline metrics and final receipt, then verify both."""
    baseline = parse_chat_metrics(raw_baseline)
    receipt = parse_chat_shutdown_receipt(raw_receipt, now=now)
    return verify_chat_shutdown(
        identity, baseline, receipt, now=now,
    )


__all__ = [
    'AuthPodMetrics',
    'CHAT_DEPLOYMENT',
    'ChatPodMetrics',
    'ChatShutdownReceipt',
    'DRAINED_MESSAGE',
    'MAX_COUNT',
    'MAX_JSON_INT_DIGITS',
    'MAX_METRICS_BYTES',
    'MAX_METRICS_LINES',
    'MAX_METRIC_LINE_LENGTH',
    'MAX_METRIC_TOKEN_LENGTH',
    'MAX_RECEIPT_BYTES',
    'NOT_DRAINED_MESSAGE',
    'TrustedChatPodIdentity',
    'VerifiedChatShutdown',
    'combine_consumer_metrics',
    'parse_and_verify_chat_shutdown',
    'parse_auth_metrics',
    'parse_chat_metrics',
    'parse_chat_shutdown_receipt',
    'verify_chat_shutdown',
    'verify_bound_chat_shutdown',
]
