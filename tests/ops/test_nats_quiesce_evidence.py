"""Pure synthetic tests for the source-only NATS quiesce evidence parser."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_evidence as ev


NOW = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
STAMP = NOW - timedelta(seconds=5)

CHAT_TYPES = {
    'vault_event_queue_pending': 'gauge',
    'vault_events_dropped_total': 'counter',
    'vault_events_publish_failures_total': 'counter',
    'vault_events_encoding_failures_total': 'counter',
    'vault_push_signals_stored_total': 'counter',
    'vault_push_signals_lost_total': 'counter',
    'vault_push_signal_encoding_failures_total': 'counter',
}

AUTH_TYPES = {
    'vault_push_pending': 'gauge',
    'vault_push_failures_total': 'counter',
    'vault_push_dropped_total': 'counter',
    'vault_push_invalid_tokens_total': 'counter',
    'vault_push_malformed_signals_total': 'counter',
    'vault_push_skipped_total': 'counter',
    'vault_push_expired_total': 'counter',
    'vault_push_signals_expired_total': 'counter',
    'vault_push_signals_in_work': 'gauge',
    'vault_push_signal_deliveries_total': 'counter',
    'vault_push_signals_acked_total': 'counter',
    'vault_push_signals_retried_total': 'counter',
    'vault_push_signals_terminated_total': 'counter',
    'vault_push_signals_exhausted_total': 'counter',
    'vault_push_stream_pending': 'gauge',
    'vault_push_stream_ack_pending': 'gauge',
}


def chat_values(**overrides):
    values = {
        'vault_event_queue_pending': 2,
        'vault_events_dropped_total': 5,
        'vault_events_publish_failures_total': 6,
        'vault_events_encoding_failures_total': 7,
        'vault_push_signals_stored_total': 8,
        'vault_push_signals_lost_total': 9,
        'vault_push_signal_encoding_failures_total': 10,
    }
    values.update(overrides)
    return values


def auth_values(**overrides):
    values = {
        'vault_push_pending': 20,
        'vault_push_failures_total': 21,
        'vault_push_dropped_total': 22,
        'vault_push_invalid_tokens_total': 23,
        'vault_push_malformed_signals_total': 24,
        'vault_push_skipped_total': 25,
        'vault_push_expired_total': 26,
        'vault_push_signals_expired_total': 35,
        'vault_push_signals_in_work': 27,
        'vault_push_signal_deliveries_total': 28,
        'vault_push_signals_acked_total': 29,
        'vault_push_signals_retried_total': 30,
        'vault_push_signals_terminated_total': 31,
        'vault_push_signals_exhausted_total': 32,
        'vault_push_stream_pending': 33,
        'vault_push_stream_ack_pending': 34,
    }
    values.update(overrides)
    return values


def prometheus_text(values, types, service, *, extra_lines=()):
    lines = [
        '# HELP vault_service_info Application service identity.',
        '# TYPE vault_service_info gauge',
        f'vault_service_info{{service="{service}"}} 1',
        'go_goroutines 12',
        'vault_http_requests_total{kind="api",method="GET",status="200"} 3',
    ]
    for name, value in values.items():
        lines.append(f'# HELP {name} Synthetic metric.')
        lines.append(f'# TYPE {name} {types[name]}')
        lines.append(f'{name} {value}')
    lines.extend(extra_lines)
    return '\n'.join(lines) + '\n'


def chat_metrics_text(**kwargs):
    values = kwargs.pop('values', None) or chat_values()
    types = dict(CHAT_TYPES)
    types.update(kwargs.pop('types', {}))
    return prometheus_text(values, types, 'chat', **kwargs)


def auth_metrics_text(**kwargs):
    values = kwargs.pop('values', None) or auth_values()
    types = dict(AUTH_TYPES)
    types.update(kwargs.pop('types', {}))
    return prometheus_text(values, types, 'auth', **kwargs)


def receipt_dict(**overrides):
    result = {
        'time': STAMP.isoformat().replace('+00:00', 'Z'),
        'level': 'INFO',
        'msg': 'chat events drained',
        'receipt_version': 1,
        'grpc_graceful': True,
        'queue_drained': True,
        'queue_pending': 0,
        'dropped_total': 5,
        'events_failed_total': 6,
        'event_encoding_failures_total': 7,
        'signals_stored_total': 8,
        'signals_lost_total': 9,
        'signal_encoding_failures_total': 10,
    }
    result.update(overrides)
    return result


def receipt_text(**overrides):
    return json.dumps(receipt_dict(**overrides))


def trusted_identity(**overrides):
    values = {
        'namespace': q.NAMESPACE,
        'deployment_name': 'chat',
        'deployment_uid': 'uid-chat-deployment',
        'pod_name': 'chat-abc123',
        'pod_uid': 'uid-chat-pod-abc123',
    }
    values.update(overrides)
    return ev.TrustedChatPodIdentity(**values)


class ChatMetricsParserTests(unittest.TestCase):
    def test_parses_exact_unlabelled_chat_metrics_and_ignores_noise(self):
        raw = chat_metrics_text()
        parsed = ev.parse_chat_metrics(raw)
        self.assertEqual(parsed, ev.ChatPodMetrics(
            chat_event_queue_pending=2,
            chat_events_dropped=5,
            chat_events_failed=6,
            chat_events_encoding_failures=7,
            chat_push_signals_stored=8,
            chat_push_signals_lost=9,
            chat_push_signal_encoding_failures=10,
        ))
        self.assertEqual(ev.parse_chat_metrics(raw.encode('utf-8')), parsed)

    def test_accepts_exact_integral_scientific_notation(self):
        parsed = ev.parse_chat_metrics(chat_metrics_text(
            values=chat_values(vault_events_dropped_total='1e+06'),
        ))
        self.assertEqual(parsed.chat_events_dropped, 1_000_000)

    def test_rejects_missing_duplicate_or_labelled_required_metrics(self):
        all_names = tuple(CHAT_TYPES)
        for name in all_names:
            with self.subTest(missing=name):
                values = chat_values()
                del values[name]
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_chat_metrics(chat_metrics_text(values=values))
                self.assertEqual(caught.exception.code, 'invalid_evidence')

        for name in all_names:
            with self.subTest(labelled=name):
                values = chat_values()
                del values[name]
                line = f'{name}{{service="chat"}} {chat_values()[name]}'
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_chat_metrics(chat_metrics_text(
                        values=values, extra_lines=[line],
                    ))
                self.assertEqual(caught.exception.code, 'invalid_evidence')

        with self.assertRaises(q.QuiesceError) as caught:
            ev.parse_chat_metrics(chat_metrics_text(
                extra_lines=['vault_events_dropped_total 5'],
            ))
        self.assertEqual(caught.exception.code, 'invalid_evidence')

        with self.assertRaises(q.QuiesceError) as caught:
            ev.parse_chat_metrics(chat_metrics_text(
                extra_lines=['vault_events_dropped_total 5 1700000000'],
            ))
        self.assertEqual(caught.exception.code, 'invalid_evidence')

    def test_rejects_bad_values_type_comments_and_bounds(self):
        bad_values = {
            'negative': '-1',
            'fractional': '1.5',
            'nan': 'NaN',
            'positive_inf': '+Inf',
            'negative_inf': '-Inf',
            'huge': str(1 << 64),
            'hex': '0x10',
        }
        for label, value in bad_values.items():
            with self.subTest(value=label):
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_chat_metrics(chat_metrics_text(
                        values=chat_values(
                            vault_events_dropped_total=value,
                        ),
                    ))
                self.assertEqual(caught.exception.code, 'invalid_evidence')

        with self.assertRaises(q.QuiesceError) as caught:
            ev.parse_chat_metrics(chat_metrics_text(
                types={'vault_events_dropped_total': 'gauge'},
            ))
        self.assertEqual(caught.exception.code, 'invalid_evidence')

        with self.assertRaises(q.QuiesceError) as caught:
            ev.parse_chat_metrics(chat_metrics_text(
                extra_lines=['# TYPE vault_events_dropped_total counter'],
            ))
        self.assertEqual(caught.exception.code, 'invalid_evidence')

        with self.assertRaises(q.QuiesceError):
            ev.parse_chat_metrics(chat_metrics_text(
                extra_lines=['# TYPE vault_events_dropped_total'],
            ))

        with self.assertRaises(q.QuiesceError):
            ev.parse_chat_metrics(chat_metrics_text(
                extra_lines=['vault_http_requests_total{bad="x" 1'],
            ))

        for raw in (
            '',
            '   \n',
            b'\xff',
            None,
            123,
            'x' * (ev.MAX_METRICS_BYTES + 1),
            '#' + 'x' * ev.MAX_METRIC_LINE_LENGTH + '\n',
        ):
            with self.subTest(raw_type=type(raw).__name__):
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_chat_metrics(raw)
                self.assertEqual(caught.exception.code, 'invalid_evidence')


class AuthMetricsParserTests(unittest.TestCase):
    def test_parses_exact_auth_metrics_and_combines_contract_value(self):
        auth = ev.parse_auth_metrics(auth_metrics_text())
        self.assertEqual(auth.auth_push_pending, 20)
        self.assertEqual(auth.auth_push_failures, 21)
        self.assertEqual(auth.auth_push_dropped, 22)
        self.assertEqual(auth.auth_push_invalid_tokens, 23)
        self.assertEqual(auth.auth_push_malformed_signals, 24)
        self.assertEqual(auth.auth_push_skipped, 25)
        self.assertEqual(auth.auth_push_expired, 26)
        self.assertEqual(auth.auth_push_signals_expired, 35)
        self.assertEqual(auth.auth_push_signals_in_work, 27)
        self.assertEqual(auth.auth_push_signal_deliveries, 28)
        self.assertEqual(auth.auth_push_signals_acked, 29)
        self.assertEqual(auth.auth_push_signals_retried, 30)
        self.assertEqual(auth.auth_push_signals_terminated, 31)
        self.assertEqual(auth.auth_push_signals_exhausted, 32)
        self.assertEqual(auth.auth_push_stream_pending, 33)
        self.assertEqual(auth.auth_push_stream_ack_pending, 34)

        chat = ev.parse_chat_metrics(chat_metrics_text())
        combined = ev.combine_consumer_metrics(chat, auth)
        self.assertIsInstance(combined, q.ConsumerMetrics)
        self.assertNotIsInstance(combined, q.ConsumerHealth)
        self.assertEqual(combined.chat_events_dropped, 5)
        self.assertEqual(combined.auth_push_stream_ack_pending, 34)
        self.assertFalse(hasattr(combined, 'process_ready'))
        self.assertFalse(hasattr(combined, 'consumer_ready'))
        self.assertFalse(hasattr(combined, 'fcm_available'))

        zero_pending = ev.parse_auth_metrics(auth_metrics_text(values=auth_values(
            vault_push_pending=0,
            vault_push_signals_in_work=0,
            vault_push_stream_pending=0,
            vault_push_stream_ack_pending=0,
        )))
        combined_zero = ev.combine_consumer_metrics(chat, zero_pending)
        self.assertIsInstance(combined_zero, q.ConsumerMetrics)
        self.assertNotIsInstance(combined_zero, q.ConsumerHealth)

    def test_rejects_negative_unknown_sentinel_missing_duplicate_and_labelled(self):
        for field_name in (
            'vault_push_stream_pending',
            'vault_push_stream_ack_pending',
            'vault_push_pending',
            'vault_push_failures_total',
        ):
            with self.subTest(negative=field_name):
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_auth_metrics(auth_metrics_text(
                        values=auth_values(**{field_name: -1}),
                    ))
                self.assertEqual(caught.exception.code, 'invalid_evidence')

        for name in AUTH_TYPES:
            with self.subTest(missing=name):
                values = auth_values()
                del values[name]
                with self.assertRaises(q.QuiesceError):
                    ev.parse_auth_metrics(auth_metrics_text(values=values))

        with self.assertRaises(q.QuiesceError):
            ev.parse_auth_metrics(auth_metrics_text(
                extra_lines=['vault_push_pending 20'],
            ))
        with self.assertRaises(q.QuiesceError):
            ev.parse_auth_metrics(auth_metrics_text(
                extra_lines=['vault_push_pending{service="auth"} 20'],
            ))
        with self.assertRaises(q.QuiesceError):
            ev.parse_auth_metrics(auth_metrics_text(
                types={'vault_push_stream_pending': 'counter'},
            ))

    def test_combine_rejects_invalid_or_foreign_metric_types(self):
        chat = ev.parse_chat_metrics(chat_metrics_text())
        auth = ev.parse_auth_metrics(auth_metrics_text())
        with self.assertRaises(q.QuiesceError):
            ev.combine_consumer_metrics(
                replace(chat, chat_events_dropped=-1), auth,
            )
        with self.assertRaises(q.QuiesceError):
            ev.combine_consumer_metrics(chat, replace(auth, auth_push_pending=True))
        with self.assertRaises(q.QuiesceError):
            ev.combine_consumer_metrics({}, auth)
        with self.assertRaises(q.QuiesceError):
            ev.combine_consumer_metrics(chat, None)


class ChatReceiptParserTests(unittest.TestCase):
    def test_parses_happy_path_and_strict_timestamp_forms(self):
        receipt = ev.parse_chat_shutdown_receipt(receipt_text(), now=NOW)
        self.assertEqual(receipt.receipt_version, 1)
        self.assertTrue(receipt.grpc_graceful)
        self.assertTrue(receipt.queue_drained)
        self.assertEqual(receipt.queue_pending, 0)
        self.assertEqual(receipt.dropped_total, 5)
        self.assertEqual(receipt.events_failed_total, 6)
        self.assertEqual(receipt.event_encoding_failures_total, 7)
        self.assertEqual(receipt.signals_stored_total, 8)
        self.assertEqual(receipt.signals_lost_total, 9)
        self.assertEqual(receipt.signal_encoding_failures_total, 10)
        self.assertEqual(receipt.level, 'INFO')
        self.assertEqual(receipt.message, ev.DRAINED_MESSAGE)
        self.assertEqual(receipt.observed_at, STAMP)

        nano = ev.parse_chat_shutdown_receipt(
            receipt_text(time='2026-12-26T11:59:55.123456789Z'),
            now=NOW,
        )
        self.assertEqual(nano.observed_at.microsecond, 123456)
        offset = ev.parse_chat_shutdown_receipt(
            receipt_text(time='2026-12-26T14:59:55.123456+03:00'),
            now=NOW,
        )
        self.assertEqual(offset.observed_at, nano.observed_at)
        self.assertEqual(
            ev.parse_chat_shutdown_receipt(
                receipt_text().encode('utf-8'), now=NOW,
            ),
            receipt,
        )

    def test_parses_well_formed_non_clean_receipts_for_verification_refusal(self):
        forced = ev.parse_chat_shutdown_receipt(receipt_text(
            grpc_graceful=False,
            level='WARN',
            msg=ev.NOT_DRAINED_MESSAGE,
        ), now=NOW)
        self.assertFalse(forced.grpc_graceful)
        self.assertTrue(forced.queue_drained)

        pending = ev.parse_chat_shutdown_receipt(receipt_text(
            queue_drained=False,
            queue_pending=1,
            level='WARN',
            msg=ev.NOT_DRAINED_MESSAGE,
        ), now=NOW)
        self.assertFalse(pending.queue_drained)
        self.assertEqual(pending.queue_pending, 1)

    def test_rejects_missing_extra_duplicate_and_malformed_receipts(self):
        all_keys = (
            'time', 'level', 'msg', 'receipt_version', 'grpc_graceful',
            'queue_drained', 'queue_pending', 'dropped_total',
            'events_failed_total', 'event_encoding_failures_total',
            'signals_stored_total', 'signals_lost_total',
            'signal_encoding_failures_total',
        )
        for key in all_keys:
            with self.subTest(missing=key):
                data = receipt_dict()
                del data[key]
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_chat_shutdown_receipt(
                        json.dumps(data), now=NOW,
                    )
                self.assertEqual(
                    caught.exception.code, 'unverified_receipt',
                )

        for extra in (
            {'pod_uid': 'uid-chat-pod-abc123'},
            {'pod_name': 'chat-abc123'},
            {'proof': True},
        ):
            with self.subTest(extra=extra):
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_chat_shutdown_receipt(
                        receipt_text(**extra), now=NOW,
                    )
                self.assertEqual(
                    caught.exception.code, 'unverified_receipt',
                )

        base = receipt_text()
        duplicate = base[:-1] + ', "queue_pending": 0}'
        with self.assertRaises(q.QuiesceError) as caught:
            ev.parse_chat_shutdown_receipt(duplicate, now=NOW)
        self.assertEqual(caught.exception.code, 'unverified_receipt')

        for raw in (
            '', '   ', '{', '[]', 'null', '123', '"text"', 'not json',
            b'\xff', None, 123, ' ' * (ev.MAX_RECEIPT_BYTES + 1),
        ):
            with self.subTest(malformed=type(raw).__name__):
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_chat_shutdown_receipt(raw, now=NOW)
                self.assertEqual(
                    caught.exception.code, 'unverified_receipt',
                )

        for literal in ('NaN', 'Infinity', '-Infinity'):
            with self.subTest(constant=literal):
                raw = base.replace(
                    '"queue_pending": 0', f'"queue_pending": {literal}',
                )
                with self.assertRaises(q.QuiesceError):
                    ev.parse_chat_shutdown_receipt(raw, now=NOW)

    def test_rejects_wrong_types_versions_negative_and_non_integer_values(self):
        for version in (0, 2, -1, True, False, '1'):
            with self.subTest(version=version):
                with self.assertRaises(q.QuiesceError):
                    ev.parse_chat_shutdown_receipt(
                        receipt_text(receipt_version=version), now=NOW,
                    )
        with self.assertRaises(q.QuiesceError):
            ev.parse_chat_shutdown_receipt(
                receipt_text(receipt_version=1.0), now=NOW,
            )

        for field_name in ('grpc_graceful', 'queue_drained'):
            for bad in (1, 0, 'true', 'false', None, [], {}):
                with self.subTest(field=field_name, bad=bad):
                    with self.assertRaises(q.QuiesceError):
                        ev.parse_chat_shutdown_receipt(
                            receipt_text(**{field_name: bad}), now=NOW,
                        )

        count_fields = (
            'queue_pending', 'dropped_total', 'events_failed_total',
            'event_encoding_failures_total', 'signals_stored_total',
            'signals_lost_total', 'signal_encoding_failures_total',
        )
        for field_name in count_fields:
            for bad in (-1, True, False, '0', None):
                with self.subTest(field=field_name, bad=bad):
                    with self.assertRaises(q.QuiesceError):
                        ev.parse_chat_shutdown_receipt(
                            receipt_text(**{field_name: bad}), now=NOW,
                        )
            with self.subTest(field=field_name, bad='float'):
                with self.assertRaises(q.QuiesceError):
                    ev.parse_chat_shutdown_receipt(
                        receipt_text(**{field_name: 0.0}), now=NOW,
                    )

        with self.assertRaises(q.QuiesceError):
            ev.parse_chat_shutdown_receipt(
                receipt_text(dropped_total=1 << 64), now=NOW,
            )

    def test_rejects_inconsistent_level_message_booleans_and_pending(self):
        bad_receipts = (
            {'msg': ev.NOT_DRAINED_MESSAGE},
            {'level': 'WARN'},
            {'level': 'ERROR'},
            {'msg': 'unknown'},
            {
                'msg': ev.NOT_DRAINED_MESSAGE,
                'level': 'WARN',
            },
            {
                'grpc_graceful': False,
                'queue_drained': True,
                'queue_pending': 0,
                'level': 'INFO',
                'msg': ev.DRAINED_MESSAGE,
            },
            {
                'queue_drained': True,
                'queue_pending': 1,
                'level': 'WARN',
                'msg': ev.NOT_DRAINED_MESSAGE,
            },
        )
        for overrides in bad_receipts:
            with self.subTest(overrides=overrides):
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_chat_shutdown_receipt(
                        receipt_text(**overrides), now=NOW,
                    )
                self.assertEqual(
                    caught.exception.code, 'unverified_receipt',
                )

    def test_rejects_stale_future_invalid_and_naive_timestamps(self):
        stale = (NOW - timedelta(seconds=31)).isoformat().replace(
            '+00:00', 'Z',
        )
        future = (NOW + timedelta(seconds=3)).isoformat().replace(
            '+00:00', 'Z',
        )
        for label, time_value in (
            ('stale', stale),
            ('future', future),
            ('space', '2026-12-26 11:59:55Z'),
            ('naive', '2026-12-26T11:59:55'),
            ('bad_date', '2026-02-30T11:59:55Z'),
            ('lower_z', '2026-12-26T11:59:55z'),
            ('empty_fraction', '2026-12-26T11:59:55.Z'),
            ('bad_offset_hour', '2026-12-26T11:59:55+24:00'),
            ('bad_offset_minute', '2026-12-26T11:59:55+03:60'),
            ('non_string', 123),
        ):
            with self.subTest(timestamp=label):
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.parse_chat_shutdown_receipt(
                        receipt_text(time=time_value), now=NOW,
                    )
                self.assertEqual(
                    caught.exception.code, 'unverified_receipt',
                )

        with self.assertRaises(q.QuiesceError) as caught:
            ev.parse_chat_shutdown_receipt(
                receipt_text(), now=NOW.replace(tzinfo=None),
            )
        self.assertEqual(caught.exception.code, 'invalid_evidence')
        with self.assertRaises(q.QuiesceError):
            ev.parse_chat_shutdown_receipt(receipt_text(), now=None)


class ChatShutdownVerificationTests(unittest.TestCase):
    def test_happy_path_binds_trusted_identity_and_allows_stored_growth(self):
        baseline = ev.parse_chat_metrics(chat_metrics_text())
        receipt = ev.parse_chat_shutdown_receipt(
            receipt_text(signals_stored_total=11), now=NOW,
        )
        identity = trusted_identity()
        verified = ev.verify_chat_shutdown(
            identity, baseline, receipt, now=NOW,
        )
        self.assertIsInstance(verified, ev.VerifiedChatShutdown)
        self.assertEqual(verified.identity, identity)
        self.assertEqual(verified.observed_at, STAMP)
        self.assertTrue(verified.grpc_graceful)
        self.assertTrue(verified.queue_drained)
        self.assertEqual(verified.queue_pending_before, 2)
        self.assertEqual(verified.queue_pending_after, 0)
        self.assertEqual(verified.events_dropped_delta, 0)
        self.assertEqual(verified.events_failed_delta, 0)
        self.assertEqual(verified.event_encoding_failures_delta, 0)
        self.assertEqual(verified.signals_lost_delta, 0)
        self.assertEqual(verified.signal_encoding_failures_delta, 0)
        self.assertEqual(verified.signals_stored_delta, 3)
        self.assertEqual(verified.baseline, baseline)
        self.assertEqual(verified.receipt, receipt)

        parsed = ev.parse_and_verify_chat_shutdown(
            identity,
            chat_metrics_text().encode('utf-8'),
            receipt_text(signals_stored_total=11).encode('utf-8'),
            now=NOW,
        )
        self.assertEqual(parsed, verified)

    def test_bound_receipt_requires_same_pod_and_fresh_pre_stop_baseline(self):
        baseline = ev.parse_chat_metrics(chat_metrics_text())
        receipt = ev.parse_chat_shutdown_receipt(receipt_text(), now=NOW)
        identity = trusted_identity()
        captured = STAMP - timedelta(seconds=5)
        stopped = STAMP - timedelta(seconds=2)
        result = ev.verify_bound_chat_shutdown(
            identity, baseline, captured, identity, receipt,
            stop_requested_at=stopped, now=NOW,
        )
        self.assertEqual(result.identity, identity)
        for before, after, baseline_time, stop_time in (
            (identity, trusted_identity(pod_uid='other'), captured, stopped),
            (identity, identity, stopped - timedelta(seconds=31), stopped),
            (identity, identity, stopped + timedelta(seconds=1), stopped),
            (identity, identity, captured, STAMP + timedelta(seconds=1)),
        ):
            with self.subTest(baseline_time=baseline_time, stop_time=stop_time, after=after):
                with self.assertRaises(q.QuiesceError):
                    ev.verify_bound_chat_shutdown(
                        before, baseline, baseline_time, after, receipt,
                        stop_requested_at=stop_time, now=NOW,
                    )

    def test_never_infers_identity_and_refuses_identity_metadata_in_receipt(self):
        baseline = ev.parse_chat_metrics(chat_metrics_text())
        receipt = ev.parse_chat_shutdown_receipt(receipt_text(), now=NOW)
        first = ev.verify_chat_shutdown(
            trusted_identity(), baseline, receipt, now=NOW,
        )
        second = ev.verify_chat_shutdown(
            trusted_identity(
                pod_name='chat-other',
                pod_uid='uid-chat-pod-other',
                deployment_uid='uid-other-deployment',
            ),
            baseline,
            receipt,
            now=NOW,
        )
        self.assertEqual(first.identity.pod_uid, 'uid-chat-pod-abc123')
        self.assertEqual(second.identity.pod_uid, 'uid-chat-pod-other')
        self.assertNotEqual(first.identity, second.identity)

        with self.assertRaises(q.QuiesceError) as caught:
            ev.parse_chat_shutdown_receipt(
                receipt_text(pod_uid='uid-chat-pod-abc123'), now=NOW,
            )
        self.assertEqual(caught.exception.code, 'unverified_receipt')

    def test_rejects_each_loss_delta_and_each_counter_reset(self):
        baseline = ev.parse_chat_metrics(chat_metrics_text())
        loss_values = {
            'dropped_total': 5,
            'events_failed_total': 6,
            'event_encoding_failures_total': 7,
            'signals_lost_total': 9,
            'signal_encoding_failures_total': 10,
        }
        for field_name, baseline_value in loss_values.items():
            with self.subTest(increased=field_name):
                receipt = ev.parse_chat_shutdown_receipt(
                    receipt_text(**{field_name: baseline_value + 1}),
                    now=NOW,
                )
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.verify_chat_shutdown(
                        trusted_identity(), baseline, receipt, now=NOW,
                    )
                self.assertEqual(caught.exception.code, 'shutdown_loss')

        monotonic_values = {
            **loss_values,
            'signals_stored_total': 8,
        }
        for field_name, baseline_value in monotonic_values.items():
            with self.subTest(reset=field_name):
                receipt = ev.parse_chat_shutdown_receipt(
                    receipt_text(**{field_name: baseline_value - 1}),
                    now=NOW,
                )
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.verify_chat_shutdown(
                        trusted_identity(), baseline, receipt, now=NOW,
                    )
                self.assertEqual(caught.exception.code, 'shutdown_loss')

    def test_rejects_non_clean_or_stale_receipts_at_verification(self):
        baseline = ev.parse_chat_metrics(chat_metrics_text())
        for label, overrides in (
            (
                'forcing_rpc',
                {
                    'grpc_graceful': False,
                    'level': 'WARN',
                    'msg': ev.NOT_DRAINED_MESSAGE,
                },
            ),
            (
                'timeout_drain',
                {
                    'queue_drained': False,
                    'level': 'WARN',
                    'msg': ev.NOT_DRAINED_MESSAGE,
                },
            ),
            (
                'nonzero_pending',
                {
                    'queue_drained': False,
                    'queue_pending': 1,
                    'level': 'WARN',
                    'msg': ev.NOT_DRAINED_MESSAGE,
                },
            ),
        ):
            with self.subTest(receipt=label):
                receipt = ev.parse_chat_shutdown_receipt(
                    receipt_text(**overrides), now=NOW,
                )
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.verify_chat_shutdown(
                        trusted_identity(), baseline, receipt, now=NOW,
                    )
                self.assertEqual(
                    caught.exception.code, 'unverified_receipt',
                )

        receipt = ev.parse_chat_shutdown_receipt(receipt_text(), now=NOW)
        with self.assertRaises(q.QuiesceError) as caught:
            ev.verify_chat_shutdown(
                trusted_identity(), baseline, receipt,
                now=NOW + timedelta(seconds=31),
            )
        self.assertEqual(caught.exception.code, 'unverified_receipt')

        with self.assertRaises(q.QuiesceError):
            ev.verify_chat_shutdown(
                trusted_identity(), baseline, {'invalid': True}, now=NOW,
            )
        with self.assertRaises(q.QuiesceError):
            ev.verify_chat_shutdown(
                trusted_identity(), None, receipt, now=NOW,
            )

    def test_rejects_invalid_trusted_identity_shapes_and_workloads(self):
        baseline = ev.parse_chat_metrics(chat_metrics_text())
        receipt = ev.parse_chat_shutdown_receipt(receipt_text(), now=NOW)
        for bad in (None, {}, q.PodIdentity('chat-abc', 'uid-pod')):
            with self.subTest(bad_type=type(bad).__name__):
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.verify_chat_shutdown(bad, baseline, receipt, now=NOW)
                self.assertEqual(caught.exception.code, 'invalid_evidence')

        for overrides, expected_code in (
            ({'namespace': 'other'}, 'unauthorized_workload'),
            ({'deployment_name': 'auth'}, 'unauthorized_workload'),
            ({'deployment_uid': ''}, 'invalid_evidence'),
            ({'pod_name': ''}, 'invalid_evidence'),
            ({'pod_uid': ''}, 'invalid_evidence'),
            ({'pod_uid': 'bad\x00uid'}, 'invalid_evidence'),
            ({'deployment_uid': 'x' * (q.MAX_ID_LENGTH + 1)}, 'invalid_evidence'),
            ({'pod_name': 'x' * (q.MAX_ID_LENGTH + 1)}, 'invalid_evidence'),
        ):
            with self.subTest(identity=overrides):
                with self.assertRaises(q.QuiesceError) as caught:
                    ev.verify_chat_shutdown(
                        trusted_identity(**overrides),
                        baseline, receipt, now=NOW,
                    )
                self.assertEqual(caught.exception.code, expected_code)


class SourceBoundaryTests(unittest.TestCase):
    def test_module_is_source_only_and_documents_missing_evidence(self):
        source = (
            ROOT / 'scripts' / 'vps' / 'nats_quiesce_evidence.py'
        ).read_text()
        for forbidden in (
            'import os', 'import subprocess', 'import socket',
            'import requests', 'import logging', 'import urllib',
            'import http.client', 'subprocess.', 'os.system', 'os.popen',
            'Popen', 'shell=True', 'open(', 'print(', 'socket.',
            'requests.', 'urllib.', 'write_marker', 'mark_marker',
            'activate(', 'kubernetes', 'kubectl',
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)
        for surface in ('Gateway', 'Media', 'Calls', 'Auth', 'FCM'):
            with self.subTest(surface=surface):
                self.assertIn(surface, ev.__doc__)


if __name__ == '__main__':
    unittest.main()
