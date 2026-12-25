"""Focused pure-source tests for the unactivated NATS HA migration helper."""
import importlib.util
import json
from datetime import datetime, timezone, timedelta
from itertools import count
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / 'scripts' / 'vps' / 'nats_ha_migration.py'
SPEC = importlib.util.spec_from_file_location('vps_nats_ha_migration', MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
migration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(migration)


_clock = count()

def raw_payload(*, stream_messages=0, num_pending=0, num_ack_pending=0, num_redelivered=0,
                stream_name='PUSH_SIGNALS', consumer_name='auth-push',
                stream_detail=None, consumer_detail=None, top_streams=None, top_consumers=None):
    consumers = [{'stream_name': stream_name, 'name': consumer_name,
                  'num_pending': num_pending, 'num_ack_pending': num_ack_pending,
                  'num_redelivered': num_redelivered}] if consumer_detail is None else consumer_detail
    streams = [{'name': stream_name, 'state': {'messages': stream_messages, 'consumer_count': 1},
                'consumer_detail': consumers}] if stream_detail is None else stream_detail
    return {'server_id': 'N'+'A'*55,
            'now': (datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=next(_clock)*2)).isoformat().replace('+00:00','Z'),
            'accounts': 1, 'total': 1, 'messages': stream_messages,
            'streams': len(streams) if top_streams is None else top_streams,
            'consumers': len(consumers) if top_consumers is None else top_consumers,
            'account_details': [{'name':'$G','stream_detail':streams}]}


def snapshot(**overrides):
    return json.dumps(raw_payload(**overrides))


def standalone_identity(**overrides):
    value = {
        'namespace': 'vault-chat',
        'service_name': 'nats',
        'service_selector': {'app': 'nats'},
        'statefulset_name': 'nats',
        'pod_selector': {'app': 'nats'},
        'metrics_service_name': 'nats-metrics',
        'metrics_selector': {'app': 'nats'},
        'pvc_names': ['data-nats-0'],
    }
    value.update(overrides)
    return value


def ha_identity(**overrides):
    statefulsets = []
    for name in ('nats-ha-a', 'nats-ha-b', 'nats-ha-c'):
        labels = {'app': 'nats', 'broker': 'nats-ha', 'peer': name}
        statefulsets.append({
            'name': name,
            'pod_labels': dict(labels),
            'selector': dict(labels),
            'pvc_names': [f'data-{name}-0'],
        })
    value = {
        'namespace': 'vault-chat',
        'service_name': 'nats',
        'service_selector': {'app': 'nats', 'broker': 'nats-ha'},
        'peer_service_name': 'nats-ha-peer',
        'peer_selector': {'app': 'nats', 'broker': 'nats-ha'},
        'metrics_service_name': 'nats-ha-metrics',
        'metrics_selector': {'app': 'nats', 'broker': 'nats-ha'},
        'statefulsets': statefulsets,
    }
    value.update(overrides)
    return value


class DrainParserTests(unittest.TestCase):
    def test_zero_snapshot_is_drained_and_positive_counts_are_blocked(self):
        self.assertEqual(migration.parse_drain_status(snapshot()), {
            'stream': 'PUSH_SIGNALS',
            'consumer': 'auth-push',
            'stream_messages': 0,
            'num_pending': 0,
            'num_ack_pending': 0,
            'num_redelivered': 0,
            'drained': True,
            'status': 'drained',
        })
        for field, count in (
            ('stream_messages', 1),
            ('num_pending', 2),
            ('num_ack_pending', 3),
            ('num_redelivered', 4),
        ):
            with self.subTest(field=field):
                result = migration.parse_drain_status(snapshot(**{field: count}))
                self.assertFalse(result['drained'])
                self.assertEqual(result['status'], 'blocked')
                self.assertEqual(result[field], count)

    def test_missing_partial_or_unexpected_entities_fail_closed(self):
        for field in ('streams', 'consumers', 'account_details', 'accounts', 'total', 'messages', 'now', 'server_id'):
            with self.subTest(missing=field):
                payload = raw_payload()
                del payload[field]
                with self.assertRaises(migration.NatsMigrationError):
                    migration.parse_drain_status(json.dumps(payload))
        for overrides in (
            {'top_streams': 0},
            {'top_streams': 2},
            {'top_consumers': 0},
            {'top_consumers': 2},
            {'stream_detail': []},
            {'consumer_detail': []},
            {'stream_name': 'OTHER'},
            {'consumer_name': 'other-auth'},
            {'stream_detail': [{'name': 'PUSH_SIGNALS'}]},
            {'stream_detail': [{'name': 'PUSH_SIGNALS', 'state': {}}]},
            {'consumer_detail': [{
                'stream_name': 'PUSH_SIGNALS',
                'name': 'auth-push',
                'num_pending': 0,
            }]},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(migration.NatsMigrationError):
                    migration.parse_drain_status(snapshot(**overrides))
        extra_stream = {'name': 'OTHER', 'state': {'messages': 0}}
        extra_consumer = {
            'stream_name': 'OTHER',
            'name': 'other',
            'num_pending': 0,
            'num_ack_pending': 0,
        }
        for overrides in (
            {'stream_detail': [
                {'name': 'PUSH_SIGNALS', 'state': {'messages': 0}}, extra_stream]},
            {'consumer_detail': [{
                'stream_name': 'PUSH_SIGNALS',
                'name': 'auth-push',
                'num_pending': 0,
                'num_ack_pending': 0,
            }, extra_consumer]},
        ):
            with self.subTest(unexpected=overrides):
                with self.assertRaises(migration.NatsMigrationError):
                    migration.parse_drain_status(snapshot(**overrides))

    def test_negative_bool_float_and_wrong_types_are_rejected(self):
        for field in ('stream_messages', 'num_pending', 'num_ack_pending', 'num_redelivered'):
            for bad in (-1, True, False, 0.0, '0', None):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(migration.NatsMigrationError):
                        migration.parse_drain_status(snapshot(**{field: bad}))
        for top_field in ('streams', 'consumers'):
            for bad in (-1, True, 1.0, '1', None):
                payload = raw_payload()
                payload[top_field] = bad
                with self.subTest(field=top_field, bad=bad):
                    with self.assertRaises(migration.NatsMigrationError):
                        migration.parse_drain_status(json.dumps(payload))
        for bad_detail in ({}, 'detail', 1):
            for field in ('stream_detail', 'consumer_detail'):
                payload = raw_payload()
                if field == 'stream_detail':
                    payload['account_details'][0][field] = bad_detail
                else:
                    payload['account_details'][0]['stream_detail'][0][field] = bad_detail
                with self.subTest(field=field, bad=bad_detail):
                    with self.assertRaises(migration.NatsMigrationError):
                        migration.parse_drain_status(json.dumps(payload))
        for bad_state in (None, [], 'state', 1):
            payload = raw_payload()
            payload['account_details'][0]['stream_detail'][0]['state'] = bad_state
            with self.subTest(state=bad_state):
                with self.assertRaises(migration.NatsMigrationError):
                    migration.parse_drain_status(json.dumps(payload))

    def test_malformed_ambiguous_or_unbounded_payloads_fail_closed(self):
        for raw in ('', '   ', b'{', '[]', 'null', 'true', '1', 42, None, object()):
            with self.subTest(raw=raw):
                with self.assertRaises(migration.NatsMigrationError):
                    migration.parse_drain_status(raw)
        with self.assertRaises(migration.NatsMigrationError):
            migration.parse_drain_status(b'\xff')
        with self.assertRaises(migration.NatsMigrationError):
            migration.parse_drain_status('{"streams": 1, "streams": 1}')
        with self.assertRaises(migration.NatsMigrationError):
            migration.parse_drain_status('{"streams": NaN}')
        with self.assertRaises(migration.NatsMigrationError):
            migration.parse_drain_status(
                ' ' * (migration.MAX_MONITORING_BYTES + 1))
        deep = '[' * (migration.MAX_JSON_DEPTH + 2) + '0' + ']' * (
            migration.MAX_JSON_DEPTH + 2)
        with self.assertRaises(migration.NatsMigrationError):
            migration.parse_drain_status(deep)

    def test_no_credentials_or_raw_payload_values_enter_results_or_errors(self):
        marker = 'synthetic-sensitive-marker'
        payload = raw_payload()
        payload['unused'] = marker
        result = migration.parse_drain_status(json.dumps(payload))
        self.assertNotIn(marker, json.dumps(result))
        raw = snapshot()
        broken = raw.replace('"PUSH_SIGNALS"', '"' + marker + '"', 1)
        with self.assertRaises(migration.NatsMigrationError) as caught:
            migration.parse_drain_status(broken)
        self.assertNotIn(marker, str(caught.exception))


class DrainSequenceTests(unittest.TestCase):
    def test_requires_bounded_repeated_zero_checks(self):
        result = migration.verify_drain_checks([snapshot(), snapshot(), snapshot()])
        self.assertEqual(result['status'], 'drained')
        self.assertTrue(result['drained'])
        self.assertEqual(result['checks'], 3)
        self.assertEqual(len(result['observations']), 3)
        with self.assertRaises(migration.NatsMigrationError):
            migration.verify_drain_checks([snapshot(), snapshot()])
        with self.assertRaises(migration.NatsMigrationError):
            migration.verify_drain_checks(
                [snapshot()] * (migration.MAX_DRAIN_CHECKS + 1))
        for not_sequence in ('abc', b'abc', {'a': 1}, None, 1,
                             (item for item in [snapshot(), snapshot(), snapshot()])):
            with self.subTest(not_sequence=type(not_sequence).__name__):
                with self.assertRaises(migration.NatsMigrationError):
                    migration.verify_drain_checks(not_sequence)

    def test_duplicate_or_different_broker_and_inconsistent_aggregates_rejected(self):
        sample = snapshot()
        with self.assertRaises(migration.NatsMigrationError):
            migration.verify_drain_checks([sample]*3)
        changed = raw_payload(); changed['server_id']='N'+'B'*55
        with self.assertRaises(migration.NatsMigrationError):
            migration.verify_drain_checks([sample,json.dumps(changed),snapshot()])
        payload=raw_payload(); payload['messages']=1
        with self.assertRaises(migration.NatsMigrationError):
            migration.parse_drain_status(json.dumps(payload))
        payload=raw_payload(); payload['account_details'][0]['name']='other'
        with self.assertRaises(migration.NatsMigrationError):
            migration.parse_drain_status(json.dumps(payload))

    def test_any_pending_or_invalid_check_blocks_or_raises(self):
        blocked = migration.verify_drain_checks([
            snapshot(),
            snapshot(num_pending=1),
            snapshot(),
        ])
        self.assertEqual(blocked['status'], 'blocked')
        self.assertFalse(blocked['drained'])
        self.assertEqual(blocked['observations'][1]['num_pending'], 1)
        with self.assertRaises(migration.NatsMigrationError):
            migration.verify_drain_checks([
                snapshot(), '{invalid', snapshot(),
            ])


class ResourceIdentityAndPlanTests(unittest.TestCase):
    def test_selector_overlap_is_semantic_subset_matching(self):
        self.assertTrue(migration.selector_overlaps(
            {'app': 'nats'}, {'app': 'nats', 'broker': 'nats-ha'}))
        self.assertFalse(migration.selector_overlaps(
            {'app': 'nats', 'broker': 'legacy'},
            {'app': 'nats', 'broker': 'nats-ha'}))
        self.assertTrue(migration.selector_overlaps(
            {'app': 'nats'}, {'tier': 'web'}))
        with self.assertRaises(migration.NatsMigrationError):
            migration.selector_overlaps({}, {'app': 'nats'})

    def test_coexistence_validation_rejects_shared_names_or_selectors(self):
        with self.assertRaises(migration.NatsMigrationError):
            migration.validate_no_service_selector_overlap(
                {'nats': {'app': 'nats'}},
                {'nats': {'app': 'nats', 'broker': 'nats-ha'}},
            )
        with self.assertRaises(migration.NatsMigrationError):
            migration.validate_no_service_selector_overlap(
                {'nats': {'app': 'nats'}},
                {'ha-client': {'app': 'nats', 'broker': 'nats-ha'}},
            )
        with self.assertRaises(migration.NatsMigrationError):
            migration.validate_no_service_selector_overlap(
                {'shared': {'app': 'other'}},
                {'shared': {'app': 'third'}},
            )
        migration.validate_no_service_selector_overlap(
            {'nats': {'app': 'nats', 'broker': 'legacy'}},
            {'ha-client': {'app': 'nats', 'broker': 'nats-ha'}},
        )

    def test_identity_validation_rejects_partial_or_changed_resources(self):
        for key in migration.STANDALONE_IDENTITY_KEYS:
            with self.subTest(missing_standalone=key):
                value = standalone_identity()
                del value[key]
                with self.assertRaises(migration.NatsMigrationError):
                    migration.build_migration_plan(
                        value, ha_identity(), [snapshot(), snapshot(), snapshot()])
        bad_standalone = (
            {'namespace': 'other'},
            {'service_name': 'nats-ha'},
            {'statefulset_name': 'nats-ha'},
            {'metrics_service_name': 'nats-ha-metrics'},
            {'service_selector': {'app': 'other'}},
            {'pod_selector': {'app': 'other'}},
            {'metrics_selector': {'app': 'other'}},
            {'pvc_names': []},
            {'pvc_names': ['data-nats-0', 'data-nats-0']},
            {'pvc_names': ['data-other-0']},
            {'unexpected': 'field'},
        )
        for overrides in bad_standalone:
            with self.subTest(bad_standalone=overrides):
                with self.assertRaises(migration.NatsMigrationError):
                    migration.build_migration_plan(
                        standalone_identity(**overrides),
                        ha_identity(),
                        [snapshot(), snapshot(), snapshot()],
                    )
        bad_ha = (
            {'namespace': 'other'},
            {'service_name': 'nats-ha'},
            {'peer_service_name': 'nats-peer'},
            {'metrics_service_name': 'nats-metrics'},
            {'service_selector': {'app': 'nats'}},
            {'peer_selector': {'app': 'nats'}},
            {'metrics_selector': {'app': 'nats'}},
            {'statefulsets': []},
            {'statefulsets': ha_identity()['statefulsets'][:2]},
            {'unexpected': 'field'},
        )
        for overrides in bad_ha:
            with self.subTest(bad_ha=overrides):
                with self.assertRaises(migration.NatsMigrationError):
                    migration.build_migration_plan(
                        standalone_identity(),
                        ha_identity(**overrides),
                        [snapshot(), snapshot(), snapshot()],
                    )
        for statefulsets in (
            ha_identity()['statefulsets'] * 2,
            [dict(item, name='nats-ha-a') for item in ha_identity()['statefulsets']],
            [dict(item, pvc_names=['data-nats-0']) for item in ha_identity()['statefulsets']],
            [dict(item, pod_labels={'app': 'nats'}) for item in ha_identity()['statefulsets']],
        ):
            with self.subTest(statefulsets=statefulsets):
                with self.assertRaises(migration.NatsMigrationError):
                    migration.build_migration_plan(
                        standalone_identity(),
                        ha_identity(statefulsets=statefulsets),
                        [snapshot(), snapshot(), snapshot()],
                    )

    def test_plan_is_manual_documented_and_preserves_pvc_and_rollback(self):
        plan = migration.build_migration_plan(
            standalone_identity(),
            ha_identity(),
            [snapshot(), snapshot(), snapshot()],
        )
        self.assertEqual(plan['status'], 'draft-manual-only')
        self.assertFalse(plan['automatic_execution'])
        self.assertTrue(plan['activation_requires_separate_review'])
        self.assertFalse(plan['production_acceptance'])
        self.assertEqual(plan['preserve_pvcs'], ['data-nats-0'])
        self.assertFalse(plan['delete_pvcs'])
        self.assertTrue(plan['cross_store_selector_overlap_detected'])
        for guard in (
            'freeze_all_producers_before_drain',
            'auth_consumer_alive_during_drain',
            'abort_and_restore_if_fcm_unhealthy',
            'stop_standalone_only_after_zero_drain',
            'never_delete_standalone_pvc',
            'no_overlapping_stores',
            'rollback_preserves_standalone_pvc',
            'rollback_requires_freeze_and_drain_ha_or_preserve_pending_data',
            'requires_standalone_services_removed_before_ha',
        ):
            self.assertTrue(plan['guards'][guard], guard)
        self.assertEqual(plan['guards']['bounded_repeated_zero_checks'], 3)
        self.assertEqual(plan['rollback']['retained_pvcs'], ['data-nats-0'])
        self.assertFalse(plan['rollback']['delete_pvcs'])
        self.assertTrue(plan['rollback']['stop_ha_before_restoring_standalone'])
        self.assertTrue(plan['rollback']['drain_ha_or_preserve_pending_data'])
        self.assertTrue(plan['rollback']['retain_ha_pvcs_until_operator_verified'])
        self.assertTrue(plan['rollback']['no_overlapping_stores'])
        steps = '\n'.join(plan['steps']).lower()
        for phrase in (
            'freeze all producers',
            'auth consumer',
            'fcm',
            '/jsz?streams=true&consumers=true',
            'push_signals',
            'auth-push',
            'num_pending == 0',
            'num_ack_pending == 0',
            'stop the standalone broker',
            'never delete',
            'selectors overlap',
            'rollback',
        ):
            self.assertIn(phrase, steps)
        self.assertNotIn('automatic migration', steps)
        self.assertEqual(json.loads(json.dumps(plan)), plan)

    def test_plan_requires_zero_valid_drain_evidence(self):
        with self.assertRaises(migration.NatsMigrationError):
            migration.build_migration_plan(
                standalone_identity(), ha_identity(), [snapshot(), snapshot()])
        with self.assertRaises(migration.NatsMigrationError):
            migration.build_migration_plan(
                standalone_identity(),
                ha_identity(),
                [snapshot(), snapshot(num_ack_pending=1), snapshot()],
            )
        with self.assertRaises(migration.NatsMigrationError):
            migration.build_migration_plan(
                standalone_identity(),
                ha_identity(),
                [snapshot(), '{"bad": true}', snapshot()],
            )

    def test_helper_source_has_no_execution_or_logging_imports(self):
        source = MODULE_PATH.read_text()
        for forbidden in (
            'import os',
            'import subprocess',
            'import socket',
            'import requests',
            'import logging',
            'subprocess.run',
            'os.system',
            'open(',
            'print(',
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
