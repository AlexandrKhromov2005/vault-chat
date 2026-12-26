"""Focused pure tests for the source-only SIEM backup receipt validator.

No OpenSearch, Kubernetes, age, network or production files are touched.
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import unittest

from scripts.vps import siem_backup_receipt as receipt

BACKUP_ID = '20261226T120000Z'
BASE_TS = int(datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc).timestamp())
UUID = 'AbCdEfGhIjKlMnOpQrStUv'  # 22-character synthetic OpenSearch snapshot UUID


class SiemBackupReceiptTests(unittest.TestCase):
    def setUp(self):
        self.manifest_obj = {
            'version': 1,
            'kind': receipt.MANIFEST_KIND,
            'backup_id': BACKUP_ID,
            'repository': {
                'name': f'vault-siem-repo-{BACKUP_ID.lower()}',
                'type': 'fs',
                'location': f'{receipt.REPOSITORY_ROOT}/{BACKUP_ID}/repository',
            },
            'snapshot': {
                'name': f'vault-siem-{BACKUP_ID.lower()}',
                'uuid': UUID,
                'state': 'SUCCESS',
                'include_global_state': False,
                'indices': ['vault-siem-2026.12.24', 'vault-siem-2026.12.25'],
                'shards': {'total': 2, 'successful': 2, 'failed': 0},
                'failures': [],
                'started_at': BASE_TS + 10,
                'completed_at': BASE_TS + 40,
            },
            'excluded': list(receipt.EXCLUSIONS),
        }
        self.manifest_text = receipt.canonical_json(self.manifest_obj)
        self.verified_at = BASE_TS + 100
        self.artifacts = {
            'siem-manifest.json.age': receipt.hash_artifact(b'age-encrypted-manifest'),
            'siem-repository.tar.gz.age': receipt.hash_artifact(b'age-encrypted-repository'),
        }
        self.receipt_text = receipt.build_receipt(
            self.manifest_text, self.artifacts, self.verified_at,
        )
        self.now = self.verified_at + 30

    def verify(self, **overrides):
        arguments = {
            'manifest_text': self.manifest_text,
            'receipt_text': self.receipt_text,
            'artifacts': self.artifacts,
            'expected_backup_id': BACKUP_ID,
            'now': self.now,
            'allow_historical': False,
        }
        arguments.update(overrides)
        return receipt.verify_receipt(
            arguments['manifest_text'],
            arguments['receipt_text'],
            arguments['artifacts'],
            arguments['expected_backup_id'],
            now=arguments['now'],
            allow_historical=arguments['allow_historical'],
        )

    def manifest_with(self, mutate):
        obj = deepcopy(self.manifest_obj)
        mutate(obj)
        return receipt.canonical_json(obj)

    def assert_manifest_rejected(self, mutate):
        with self.assertRaises(receipt.SiemBackupReceiptError):
            receipt.validate_manifest(self.manifest_with(mutate))

    def receipt_obj(self):
        return json.loads(self.receipt_text)

    def receipt_with(self, mutate):
        obj = self.receipt_obj()
        mutate(obj)
        return receipt.canonical_json(obj)

    def test_valid_receipt_binds_exact_manifest_identity_and_digests(self):
        verified = self.verify()
        self.assertEqual(verified.backup_id, BACKUP_ID)
        self.assertEqual(verified.snapshot_uuid, UUID)
        self.assertEqual(
            verified.indices,
            ('vault-siem-2026.12.24', 'vault-siem-2026.12.25'),
        )
        self.assertEqual(verified.manifest_sha256, receipt.sha256_text(self.manifest_text))
        self.assertEqual(verified.verified_at, self.verified_at)
        self.assertEqual(
            receipt.build_receipt(self.manifest_text, self.artifacts, self.verified_at),
            self.receipt_text,
        )

    def test_schema_size_encoding_and_duplicate_key_failures(self):
        invalid_manifests = [
            '[]',
            '{}',
            '{"version":1,"version":1}',
            '{"version":NaN}',
            self.manifest_text + '\n',
            ' ' + self.manifest_text,
            'x' * (receipt.MAX_MANIFEST_BYTES + 1),
        ]
        for text in invalid_manifests:
            with self.subTest(text=text[:30]):
                with self.assertRaises(receipt.SiemBackupReceiptError):
                    receipt.validate_manifest(text)
        for mutate in (
            lambda obj: obj.update({'extra': 1}),
            lambda obj: obj.pop('excluded'),
            lambda obj: obj.update({'version': True}),
            lambda obj: obj.update({'version': 2}),
            lambda obj: obj.update({'kind': 'other'}),
            lambda obj: obj.update({'backup_id': 123}),
        ):
            self.assert_manifest_rejected(mutate)

        invalid_receipts = [
            '[]',
            self.receipt_text + ' ',
            '{"version":1,"version":1}',
            'y' * (receipt.MAX_RECEIPT_BYTES + 1),
        ]
        for text in invalid_receipts:
            with self.subTest(receipt=text[:30]):
                with self.assertRaises(receipt.SiemBackupReceiptError):
                    self.verify(receipt_text=text)
        for mutate in (
            lambda obj: obj.update({'extra': 1}),
            lambda obj: obj.pop('artifacts'),
            lambda obj: obj.update({'version': True}),
            lambda obj: obj.update({'version': 2}),
            lambda obj: obj.update({'kind': 'other'}),
            lambda obj: obj['artifacts'][receipt.BUNDLE_FILES[0]].update({'extra': 1}),
        ):
            with self.subTest(mutation=mutate):
                with self.assertRaises(receipt.SiemBackupReceiptError):
                    self.verify(receipt_text=self.receipt_with(mutate))

    def test_snapshot_state_global_state_shards_and_failures_fail_closed(self):
        for state in ('PARTIAL', 'FAILED', 'IN_PROGRESS', 'success', ''):
            self.assert_manifest_rejected(
                lambda obj, state=state: obj['snapshot'].update({'state': state}),
            )
        self.assert_manifest_rejected(
            lambda obj: obj['snapshot'].update({'include_global_state': True}),
        )
        self.assert_manifest_rejected(
            lambda obj: obj['snapshot'].update({'include_global_state': 0}),
        )
        for shards in (
            {'total': 2, 'successful': 2, 'failed': 1},
            {'total': 2, 'successful': 1, 'failed': 0},
            {'total': 1, 'successful': 1, 'failed': 0},
            {'total': 2, 'successful': 2, 'failed': 0, 'ignored': 0},
            {'total': True, 'successful': 2, 'failed': 0},
            {'total': -2, 'successful': -2, 'failed': 0},
        ):
            self.assert_manifest_rejected(
                lambda obj, shards=shards: obj['snapshot'].update({'shards': shards}),
            )
        for failures in (['shard failed'], [{}], None):
            self.assert_manifest_rejected(
                lambda obj, failures=failures: obj['snapshot'].update({'failures': failures}),
            )

    def test_only_exact_bounded_strict_data_indices_are_representable(self):
        rejected_indices = [
            [],
            ['vault-siem-*'],
            ['.opendistro_security'],
            ['security'],
            ['.opendistro-alerting-alert'],
            ['.opendistro-alerting-config'],
            ['.opendistro-ism-config'],
            ['vault-siem-2026.12.32'],
            ['vault-siem-2026.02.30'],
            ['vault-siem-2026.1.01'],
            ['vault-siem-2026.12.25', 'vault-siem-2026.12.25'],
            ['vault-siem-2026.12.25', 'vault-siem-2026.12.24'],
            ['vault-siem-2026.12.25', 1],
        ]
        for indices in rejected_indices:
            with self.subTest(indices=indices):
                self.assert_manifest_rejected(
                    lambda obj, indices=indices: (
                        obj['snapshot'].update({'indices': indices}),
                        obj['snapshot'].update({
                            'shards': {
                                'total': len(indices),
                                'successful': len(indices),
                                'failed': 0,
                            },
                        }),
                    ),
                )
        start = datetime(2026, 10, 1, tzinfo=timezone.utc).date()
        forty = [
            'vault-siem-' + (start + timedelta(days=offset)).strftime('%Y.%m.%d')
            for offset in range(receipt.MAX_INDICES)
        ]
        forty_one = [
            'vault-siem-' + (start + timedelta(days=offset)).strftime('%Y.%m.%d')
            for offset in range(receipt.MAX_INDICES + 1)
        ]

        def set_indices(obj, indices):
            obj['snapshot']['indices'] = indices
            obj['snapshot']['shards'] = {
                'total': len(indices), 'successful': len(indices), 'failed': 0,
            }

        text = self.manifest_with(lambda obj: set_indices(obj, forty))
        validated = receipt.validate_manifest(text, expected_backup_id=BACKUP_ID)
        self.assertEqual(validated['snapshot']['indices'], forty)
        with self.assertRaises(receipt.SiemBackupReceiptError):
            receipt.validate_manifest(self.manifest_with(
                lambda obj: set_indices(obj, forty_one),
            ))

    def test_repository_snapshot_identity_and_timestamp_identity(self):
        for mutate in (
            lambda obj: obj['repository'].update({'type': 's3'}),
            lambda obj: obj['repository'].update({'name': 'foreign-repository'}),
            lambda obj: obj['repository'].update({'location': '/tmp/repository'}),
            lambda obj: obj['repository'].update({'location': '../repository'}),
            lambda obj: obj['repository'].update({'extra': 'x'}),
            lambda obj: obj['snapshot'].update({'name': 'foreign-snapshot'}),
            lambda obj: obj['snapshot'].update({'uuid': 'short'}),
            lambda obj: obj['snapshot'].update({'uuid': '!' * 22}),
            lambda obj: obj['snapshot'].update({'uuid': 'A' * 23}),
            lambda obj: obj.update({'backup_id': '20261226t120000z'}),
            lambda obj: obj.update({'backup_id': '20260230T120000Z'}),
            lambda obj: obj.update({'backup_id': '20261226T120000'}),
        ):
            self.assert_manifest_rejected(mutate)
        with self.assertRaises(receipt.SiemBackupReceiptError):
            receipt.validate_manifest(self.manifest_text, expected_backup_id='20261226T130000Z')
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(expected_backup_id='20261226T130000Z')
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(expected_backup_id='bad-identity')

    def test_timestamps_freshness_clock_skew_and_historical_modes(self):
        for mutate in (
            lambda obj: obj['snapshot'].update({'started_at': BASE_TS - receipt.MAX_CLOCK_SKEW - 1}),
            lambda obj: obj['snapshot'].update({'started_at': BASE_TS + receipt.MAX_BACKUP_SECONDS + 1}),
            lambda obj: obj['snapshot'].update({'completed_at': BASE_TS + 9}),
            lambda obj: obj['snapshot'].update({
                'started_at': BASE_TS + 10,
                'completed_at': BASE_TS + 10 + receipt.MAX_SNAPSHOT_SECONDS + 1,
            }),
            lambda obj: obj['snapshot'].update({'started_at': True}),
            lambda obj: obj['snapshot'].update({'completed_at': 0}),
        ):
            self.assert_manifest_rejected(mutate)

        for verify_time in (
            BASE_TS + 39 - receipt.MAX_CLOCK_SKEW - 1,
            BASE_TS + 40 + receipt.MAX_VERIFY_DELAY + 1,
        ):
            with self.assertRaises(receipt.SiemBackupReceiptError):
                receipt.build_receipt(self.manifest_text, self.artifacts, verify_time)

        stale = self.verified_at + receipt.MAX_FRESH_AGE + 1
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(now=stale)
        historical = self.verify(now=stale, allow_historical=True)
        self.assertEqual(historical.backup_id, BACKUP_ID)
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(now=self.verified_at - receipt.MAX_CLOCK_SKEW - 1, allow_historical=True)
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(now=BASE_TS + 40 - receipt.MAX_CLOCK_SKEW - 2, allow_historical=True)
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(
                receipt_text=self.receipt_with(
                    lambda obj: obj.update({'verified_at': BASE_TS + 40 - receipt.MAX_CLOCK_SKEW - 1}),
                ),
            )
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(
                receipt_text=self.receipt_with(
                    lambda obj: obj.update({'verified_at': BASE_TS + 40 + receipt.MAX_VERIFY_DELAY + 1}),
                ),
                allow_historical=True,
            )
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(now='not-an-integer')

    def test_artifact_digest_size_set_and_bundle_bounds(self):
        first, second = receipt.BUNDLE_FILES
        tampered = dict(self.artifacts)
        tampered[first] = receipt.hash_artifact(b'changed-ciphertext')
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(artifacts=tampered)
        size_changed = dict(self.artifacts)
        size_changed[second] = (self.artifacts[second][0] + 1, self.artifacts[second][1])
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(artifacts=size_changed)
        for bad_artifacts in (
            {first: self.artifacts[first]},
            {first: self.artifacts[first], second: self.artifacts[second], 'extra.age': (1, 'a' * 64)},
            {first: (0, 'a' * 64), second: self.artifacts[second]},
            {first: (-1, 'a' * 64), second: self.artifacts[second]},
            {first: (True, 'a' * 64), second: self.artifacts[second]},
            {first: (1, 'A' * 64), second: self.artifacts[second]},
            {first: (1, 'a' * 63), second: self.artifacts[second]},
            {first: [1, 'a' * 64], second: self.artifacts[second]},
            {first: self.artifacts[first], second: self.artifacts[second], 'x': (1, 'a' * 64)},
        ):
            with self.subTest(artifacts=bad_artifacts):
                with self.assertRaises(receipt.SiemBackupReceiptError):
                    self.verify(artifacts=bad_artifacts)
                with self.assertRaises(receipt.SiemBackupReceiptError):
                    receipt.build_receipt(self.manifest_text, bad_artifacts, self.verified_at)

        max_entry = (receipt.MAX_ARTIFACT_BYTES, 'a' * 64)
        oversized = {first: max_entry, second: (receipt.MAX_BUNDLE_BYTES - receipt.MAX_ARTIFACT_BYTES + 1, 'a' * 64)}
        with self.assertRaises(receipt.SiemBackupReceiptError):
            receipt.build_receipt(self.manifest_text, oversized, self.verified_at)
        for text in (
            self.receipt_with(lambda obj: obj['artifacts'][first].update({'bytes': 0})),
            self.receipt_with(lambda obj: obj['artifacts'][first].update({'sha256': 'A' * 64})),
            self.receipt_with(lambda obj: obj['artifacts'].pop(second)),
            self.receipt_with(lambda obj: obj['artifacts'].update({'extra.age': obj['artifacts'][first]})),
        ):
            with self.assertRaises(receipt.SiemBackupReceiptError):
                self.verify(receipt_text=text)

    def test_manifest_receipt_binding_summary_and_exclusions_fail_closed(self):
        changed_manifest = self.manifest_with(
            lambda obj: obj['snapshot'].update({'uuid': 'Z' * 22}),
        )
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(manifest_text=changed_manifest)
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(receipt_text=self.receipt_with(
                lambda obj: obj.update({'manifest_sha256': '0' * 64}),
            ))
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(receipt_text=self.receipt_with(
                lambda obj: obj['snapshot'].update({'uuid': 'Q' * 22}),
            ))
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(receipt_text=self.receipt_with(
                lambda obj: obj['repository'].update({'location': '/tmp/foreign'}),
            ))
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(receipt_text=self.receipt_with(
                lambda obj: obj['excluded'].reverse(),
            ))
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(receipt_text=self.receipt_with(
                lambda obj: obj['excluded'].pop(),
            ))
        for mutate in (
            lambda obj: obj['excluded'].pop(),
            lambda obj: obj['excluded'].reverse(),
            lambda obj: obj['excluded'].append('security-index'),
        ):
            self.assert_manifest_rejected(mutate)
        with self.assertRaises(receipt.SiemBackupReceiptError):
            self.verify(allow_historical='yes')


if __name__ == '__main__':
    unittest.main()
