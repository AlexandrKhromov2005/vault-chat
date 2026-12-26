"""Focused source-only tests for the guarded CNPG activation coordinator.

No live Kubernetes, SSH, credentials, subprocess, shell or network access is
used.  Real temporary files exercise the O_EXCL/O_NOFOLLOW journal and marker
paths, with only file ownership observations adapted for non-root test runs.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import cnpg_active_profile as active  # noqa: E402
from scripts.vps import cnpg_activation as activation  # noqa: E402
from scripts.vps import cnpg_four_profile as profiles  # noqa: E402

POSTGRES = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
OPERATOR = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'c' * 64
OP = '1' * 32
SECRET = 'synthetic-activation-secret-do-not-echo'
_DEFAULT = object()


def stage_profile():
    return active.parse_stage_only_profile(
        postgres_image=POSTGRES,
        operator_image=OPERATOR,
    )


def active_profile():
    return active.parse_active_profile(json.dumps({
        'version': 1,
        'postgres_image': POSTGRES,
        'operator_image': OPERATOR,
        'storage_profile': 'four-independent-strict-sync-3',
        'nats_profile': 'standalone',
    }))


def journal_document(profile=None, *, operation_id=OP, phase='preflight'):
    profile = profile or stage_profile()
    return {
        'version': activation.SCHEMA_VERSION,
        'operation_id': operation_id,
        'phase': phase,
        **profile.as_dict(),
    }


def journal_text(profile=None, *, operation_id=OP, phase='preflight'):
    return json.dumps(journal_document(profile, operation_id=operation_id, phase=phase))


def root_stat(real, *, uid=0, gid=0):
    return SimpleNamespace(
        st_mode=real.st_mode,
        st_uid=uid,
        st_gid=gid,
        st_nlink=real.st_nlink,
        st_size=real.st_size,
        st_dev=real.st_dev,
        st_ino=real.st_ino,
    )


class ActivationTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.profile = stage_profile()

    @contextlib.contextmanager
    def root_owned_fs(self):
        # Tests run unprivileged; adapt only uid/gid observations while keeping
        # real modes, links, sizes, devices and inode identities.
        def fake_lstat(path):
            return root_stat(os.lstat(path))

        def fake_fstat(fd):
            return root_stat(os.fstat(fd))

        with mock.patch.object(activation, '_lstat', side_effect=fake_lstat), \
                mock.patch.object(activation, '_fstat', side_effect=fake_fstat), \
                mock.patch.object(active, '_lstat', side_effect=fake_lstat), \
                mock.patch.object(active, '_fstat', side_effect=fake_fstat):
            yield

    def read_journal(self, root):
        with self.root_owned_fs():
            return activation.read_transition_journal(root)

    def boot_allowed(self, root):
        with self.root_owned_fs():
            return activation.legacy_boot_allowed(root)

    def write_journal(self, text=None):
        path = activation.journal_path(self.root)
        path.write_text(journal_text(self.profile) if text is None else text, encoding='utf-8')
        path.chmod(0o600)
        return path

    def write_marker(self, profile=None):
        path = active.marker_path(self.root)
        path.write_text(json.dumps((profile or self.profile).as_dict()), encoding='utf-8')
        path.chmod(0o600)
        return path


class JournalTests(ActivationTestCase):
    def test_parse_journal_accepts_only_exact_bounded_schema(self):
        parsed = activation.parse_transition_journal(journal_text())
        self.assertIsInstance(parsed, activation.TransitionJournal)
        self.assertEqual(parsed.operation_id, OP)
        self.assertEqual(parsed.phase, 'preflight')
        self.assertEqual(
            parsed.as_dict(),
            journal_document(),
        )
        self.assertEqual(set(parsed.as_dict()), activation.EXACT_JOURNAL_KEYS)
        self.assertIsInstance(
            activation.parse_transition_journal(journal_text().encode('utf-8')),
            activation.TransitionJournal,
        )
        invalid = [
            ('empty', ''),
            ('malformed', '{'),
            ('list', '[]'),
            ('missing field', json.dumps({
                key: value for key, value in journal_document().items() if key != 'phase'
            })),
            ('extra secret', json.dumps({**journal_document(), 'token': SECRET})),
            ('bad version', json.dumps({**journal_document(), 'version': True})),
            ('bad phase', json.dumps({**journal_document(), 'phase': 'unknown'})),
            ('bad op', json.dumps({**journal_document(), 'operation_id': 'A' * 32})),
            ('bad image', json.dumps({**journal_document(), 'postgres_image': 'postgres:latest'})),
            ('duplicate', journal_text()[:-1] + ',"phase":"preflight"}'),
            ('oversized', ' ' * (activation.MAX_JOURNAL_BYTES + 1)),
            ('cr', journal_text() + '\r\n'),
            ('nul', journal_text() + '\x00'),
        ]
        for name, raw in invalid:
            with self.subTest(name=name):
                with self.assertRaises(activation.CnpgActivationError) as raised:
                    activation.parse_transition_journal(raw)
                self.assertNotIn(SECRET, str(raised.exception))

    def test_journal_file_requires_root_owned_0600_single_link_regular_no_symlink(self):
        path = self.write_journal()
        with self.root_owned_fs():
            self.assertEqual(activation.read_transition_journal(self.root).operation_id, OP)

        def lstat_wrong_owner(target):
            info = os.lstat(target)
            if Path(target).name == activation.JOURNAL_NAME:
                return root_stat(info, uid=1234)
            return root_stat(info)

        with mock.patch.object(
            activation, '_lstat', side_effect=lstat_wrong_owner,
        ):
            with self.assertRaises(activation.CnpgActivationError):
                activation.read_transition_journal(self.root)

        path.chmod(0o644)
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.read_transition_journal(self.root)
        path.chmod(0o600)

        extra = self.root / 'extra-link'
        os.link(path, extra)
        try:
            with self.root_owned_fs():
                with self.assertRaises(activation.CnpgActivationError):
                    activation.read_transition_journal(self.root)
        finally:
            extra.unlink()

        target = self.root / 'target'
        target.write_text(journal_text(), encoding='utf-8')
        target.chmod(0o600)
        path.unlink()
        path.symlink_to(target)
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.read_transition_journal(self.root)
        self.assertTrue(path.is_symlink())

        path.unlink()
        path.mkdir()
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.read_transition_journal(self.root)

    def test_bounded_read_and_legacy_guard_block_pending_malformed_and_active(self):
        with self.root_owned_fs():
            self.assertIsNone(self.read_journal(self.root))
            activation.require_legacy_boot_allowed(self.root)
            self.assertTrue(self.boot_allowed(self.root))

        self.write_journal()
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.require_legacy_boot_allowed(self.root)
            self.assertFalse(activation.legacy_boot_allowed(self.root))

        activation.journal_path(self.root).write_text('{bad', encoding='utf-8')
        activation.journal_path(self.root).chmod(0o600)
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.require_legacy_boot_allowed(self.root)

        activation.journal_path(self.root).unlink()
        self.write_marker()
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.require_legacy_boot_allowed(self.root)

        marker = active.marker_path(self.root)
        other = self.root / 'other'
        other.write_text(journal_text(), encoding='utf-8')
        marker.unlink()
        marker.symlink_to(other)
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.require_legacy_boot_allowed(self.root)

        activation.journal_path(self.root).write_text(journal_text(), encoding='utf-8')
        activation.journal_path(self.root).chmod(0o600)
        activation.journal_path(self.root).write_bytes(b'x' * (activation.MAX_JOURNAL_BYTES + 1))
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.read_transition_journal(self.root)


class Harness:
    def __init__(self, profile=None):
        self.profile = profile or stage_profile()
        self.order = []
        self.phases = []
        self.raw_journals = []
        self.fail_stage = None
        self.invalid_stage = None
        self.fail_rollback = False
        self.invalid_rollback = False
        self.partial_restore = False
        self.marker_present_at_start = None

    def _record(self, stage):
        self.order.append(stage)
        path = activation.journal_path(self.root)
        journal = activation.read_transition_journal(self.root)
        self.phases.append((stage, None if journal is None else journal.phase))
        self.raw_journals.append(path.read_bytes() if path.exists() else b'')
        if self.fail_stage == stage:
            raise RuntimeError(f'synthetic {stage} failure {SECRET}')
        if self.invalid_stage == stage:
            return True
        return None

    def preflight(self, *, operation_id, profile, root):
        invalid = self._record('preflight')
        if invalid:
            return invalid
        return activation.PreflightReceipt(operation_id=operation_id, root=root)

    def stage_operator(self, *, operation_id, profile):
        invalid = self._record('stage_operator')
        if invalid:
            return invalid
        return activation.OperatorReceipt(
            operation_id=operation_id,
            postgres_image=profile.postgres_image,
            operator_image=profile.operator_image,
        )

    def backup(self, *, operation_id, profile):
        invalid = self._record('backup')
        if invalid:
            return invalid
        return activation.BackupReceipt(
            operation_id=operation_id,
            archive_sha256='b' * 64,
            archive_bytes=4096,
        )

    def freeze_gateway(self, *, operation_id):
        invalid = self._record('freeze_gateway')
        if invalid:
            return invalid
        return activation.GatewayFrozenReceipt(operation_id=operation_id)

    def freeze_writers(self, *, operation_id):
        invalid = self._record('freeze_writers')
        if invalid:
            return invalid
        return activation.WritersFrozenReceipt(operation_id=operation_id)

    def capture_sources(self, *, operation_id):
        invalid = self._record('capture_sources')
        if invalid:
            return invalid
        captures = []
        for index, domain in enumerate(profiles.DOMAINS, 1):
            captures.append(activation.DomainCapture(
                domain=domain,
                old_pvc_uid=f'pvc-{domain}-uid',
                dump_sha256=f'{index:064x}',
                fingerprint=f'{index+10:064x}',
                sequence=f'{index+20:064x}',
            ))
        return activation.CaptureReceipt(
            operation_id=operation_id, domains=tuple(captures),
        )

    def restore(self, *, operation_id, profile, backup, capture):
        invalid = self._record('restore')
        if invalid:
            return invalid
        restored = []
        for captured in capture.domains:
            base = profiles.DOMAIN_PROFILES[captured.domain].base
            sequence = captured.sequence
            if self.partial_restore and captured.domain == 'calls':
                sequence = "f" * 64
            restored.append(activation.RestoredDomain(
                domain=captured.domain,
                postgres_image=profile.postgres_image,
                members=(
                    activation.MemberRestoreProof(
                        f'{base}-1', f'uid-{captured.domain}-1', 'primary',
                        captured.fingerprint, captured.sequence,
                    ),
                    activation.MemberRestoreProof(
                        f'{base}-2', f'uid-{captured.domain}-2', 'replica',
                        captured.fingerprint, captured.sequence,
                    ),
                    activation.MemberRestoreProof(
                        f'{base}-3', f'uid-{captured.domain}-3', 'replica',
                        captured.fingerprint, sequence,
                    ),
                ),
            ))
        return activation.RestoreReceipt(
            operation_id=operation_id, domains=tuple(restored),
        )

    def fence_old(self, *, operation_id, capture):
        invalid = self._record('fence_old')
        if invalid:
            return invalid
        return activation.FenceReceipt(
            operation_id=operation_id,
            domains=tuple(
                activation.DomainFenceProof(
                    domain=captured.domain,
                    old_pvc_uid=captured.old_pvc_uid,
                )
                for captured in capture.domains
            ),
        )

    def start_application(self, *, operation_id, profile):
        invalid = self._record('start_application')
        if invalid:
            return invalid
        self.marker_present_at_start = os.path.lexists(active.marker_path(self.root))
        return activation.ServeReceipt(operation_id=operation_id)

    def verify_application(self, *, operation_id, profile):
        invalid = self._record('verify_application')
        if invalid:
            return invalid
        return activation.VerifyReceipt(operation_id=operation_id)

    def rollback(self, *, operation_id, profile, capture):
        invalid = self._record('rollback')
        if self.fail_rollback:
            raise RuntimeError(f'synthetic rollback failure {SECRET}')
        if self.invalid_rollback or invalid:
            return True
        if capture is None:
            uids = {domain: f'pvc-{domain}-uid' for domain in profiles.DOMAINS}
        else:
            uids = {item.domain: item.old_pvc_uid for item in capture.domains}
        return activation.RollbackReceipt(
            operation_id=operation_id,
            domains=tuple(
                activation.RollbackDomainProof(
                    domain=domain, old_pvc_uid=uids[domain],
                )
                for domain in profiles.DOMAINS
            ),
        )


class ActivationTests(ActivationTestCase):
    def run_activation(self, harness, *, profile=_DEFAULT, operation_id=OP):
        harness.root = self.root
        with self.root_owned_fs():
            return activation.activate_cnpg(
                self.root,
                profile=self.profile if profile is _DEFAULT else profile,
                operation_id=operation_id,
                preflight=harness.preflight,
                stage_operator=harness.stage_operator,
                backup=harness.backup,
                freeze_gateway=harness.freeze_gateway,
                freeze_writers=harness.freeze_writers,
                capture_sources=harness.capture_sources,
                restore=harness.restore,
                fence_old=harness.fence_old,
                start_application=harness.start_application,
                verify_application=harness.verify_application,
                rollback=harness.rollback,
            )

    def test_happy_path_order_marker_before_start_and_pending_cleanup(self):
        harness = Harness()
        result = self.run_activation(harness)
        self.assertEqual(harness.order, [
            'preflight',
            'stage_operator',
            'backup',
            'freeze_gateway',
            'freeze_writers',
            'capture_sources',
            'restore',
            'fence_old',
            'start_application',
            'verify_application',
        ])
        self.assertEqual(harness.phases, [
            ('preflight', 'preflight'),
            ('stage_operator', 'operator'),
            ('backup', 'backup'),
            ('freeze_gateway', 'freeze-gateway'),
            ('freeze_writers', 'freeze-writers'),
            ('capture_sources', 'capture'),
            ('restore', 'restore'),
            ('fence_old', 'fence'),
            ('start_application', 'active'),
            ('verify_application', 'active'),
        ])
        self.assertTrue(harness.marker_present_at_start)
        self.assertNotIn('rollback', harness.order)
        self.assertTrue(result['marker_written'])
        self.assertTrue(result['activation_performed'])
        self.assertTrue(result['pending_removed'])
        self.assertFalse(result['rollback_performed'])
        self.assertEqual(result['operation_id'], OP)
        self.assertEqual(result['profile'], self.profile.as_dict())
        self.assertEqual(result['backup_sha256'], 'b' * 64)
        self.assertIsNone(self.read_journal(self.root))
        marker = json.loads(active.marker_path(self.root).read_text(encoding='utf-8'))
        self.assertEqual(marker, self.profile.as_dict())
        with self.root_owned_fs():
            self.assertFalse(activation.legacy_boot_allowed(self.root))
            with self.assertRaises(activation.CnpgActivationError):
                activation.require_legacy_boot_allowed(self.root)
        for raw in harness.raw_journals:
            self.assertNotIn(SECRET.encode(), raw)
            self.assertEqual(set(json.loads(raw)), activation.EXACT_JOURNAL_KEYS)
            self.assertNotIn(b'password', raw.lower())
            self.assertNotIn(b'token', raw.lower())

    def test_preflight_refused_or_bool_proof_rolls_back_and_removes_pending(self):
        for mode in ('raise', 'invalid'):
            with self.subTest(mode=mode):
                harness = Harness()
                if mode == 'raise':
                    harness.fail_stage = 'preflight'
                else:
                    harness.invalid_stage = 'preflight'
                with self.assertRaises(activation.CnpgActivationError) as raised:
                    self.run_activation(harness)
                self.assertIn('verified rollback completed', str(raised.exception))
                self.assertNotIn(SECRET, str(raised.exception))
                self.assertEqual(harness.order, ['preflight', 'rollback'])
                self.assertIsNone(self.read_journal(self.root))
                self.assertFalse(os.path.lexists(active.marker_path(self.root)))
                self.assertTrue(self.boot_allowed(self.root))

    def test_backup_freeze_capture_restore_and_fence_failures_roll_back(self):
        for stage in (
            'backup', 'freeze_gateway', 'freeze_writers',
            'capture_sources', 'restore', 'fence_old',
        ):
            with self.subTest(stage=stage):
                harness = Harness()
                harness.fail_stage = stage
                with self.assertRaises(activation.CnpgActivationError) as raised:
                    self.run_activation(harness)
                self.assertIn('verified rollback completed', str(raised.exception))
                self.assertNotIn(SECRET, str(raised.exception))
                self.assertEqual(harness.order[-1], 'rollback')
                self.assertNotIn('start_application', harness.order)
                self.assertIsNone(self.read_journal(self.root))
                self.assertFalse(os.path.lexists(active.marker_path(self.root)))

    def test_partial_restore_fingerprint_sequence_mismatch_rolls_back(self):
        harness = Harness()
        harness.partial_restore = True
        with self.assertRaises(activation.CnpgActivationError) as raised:
            self.run_activation(harness)
        self.assertIn('verified rollback completed', str(raised.exception))
        self.assertEqual(harness.order[-1], 'rollback')
        self.assertIn('restore', harness.order)
        self.assertNotIn('fence_old', harness.order)
        self.assertIsNone(self.read_journal(self.root))
        self.assertFalse(os.path.lexists(active.marker_path(self.root)))

    def test_rollback_failure_or_bool_proof_keeps_pending_and_blocks(self):
        original = self.root
        for mode in ('raise', 'invalid'):
            with self.subTest(mode=mode):
                self.root = original / mode
                self.root.mkdir(mode=0o700)
                harness = Harness()
                harness.fail_stage = 'backup'
                if mode == 'raise':
                    harness.fail_rollback = True
                else:
                    harness.invalid_rollback = True
                with self.assertRaises(activation.CnpgActivationError) as raised:
                    self.run_activation(harness)
                self.assertIn('verified rollback failed', str(raised.exception))
                self.assertNotIn(SECRET, str(raised.exception))
                with self.root_owned_fs():
                    journal = activation.read_transition_journal(self.root)
                    self.assertIsNotNone(journal)
                    self.assertEqual(journal.phase, 'backup')
                    self.assertFalse(activation.legacy_boot_allowed(self.root))
                self.assertFalse(os.path.lexists(active.marker_path(self.root)))

    def test_unexpected_active_marker_before_boundary_blocks_rollback(self):
        harness = Harness()
        def unexpected_marker(**kwargs):
            self.write_marker()
            raise RuntimeError('synthetic competing marker')
        with mock.patch.object(harness, 'restore', side_effect=unexpected_marker):
            with self.assertRaisesRegex(activation.CnpgActivationError, 'verified rollback failed'):
                self.run_activation(harness)
        self.assertNotIn('rollback', harness.order)
        self.assertTrue(active.marker_path(self.root).exists())
        self.assertTrue(activation.journal_path(self.root).exists())

    def test_ambiguous_marker_write_never_rolls_back_or_clears_pending(self):
        def reject_link(source, target):
            raise FileExistsError('synthetic competing marker')

        harness = Harness()
        harness.root = self.root
        with self.root_owned_fs(), mock.patch.object(
            activation, '_link_no_replace', side_effect=reject_link,
        ):
            with self.assertRaises(activation.CnpgActivationError) as raised:
                activation.activate_cnpg(
                    self.root, profile=self.profile, operation_id=OP,
                    preflight=harness.preflight,
                    stage_operator=harness.stage_operator,
                    backup=harness.backup,
                    freeze_gateway=harness.freeze_gateway,
                    freeze_writers=harness.freeze_writers,
                    capture_sources=harness.capture_sources,
                    restore=harness.restore,
                    fence_old=harness.fence_old,
                    start_application=harness.start_application,
                    verify_application=harness.verify_application,
                    rollback=harness.rollback,
                )
        self.assertIn('active-marker boundary', str(raised.exception))
        self.assertNotIn('rollback', harness.order)
        self.assertNotIn('start_application', harness.order)
        with self.root_owned_fs():
            journal = activation.read_transition_journal(self.root)
            self.assertIsNotNone(journal)
            self.assertEqual(journal.phase, 'postmarker-failed')
            self.assertFalse(activation.legacy_boot_allowed(self.root))
        self.assertFalse(os.path.lexists(active.marker_path(self.root)))

        def link_then_fail(source, target):
            os.link(source, target, follow_symlinks=False)
            raise OSError('synthetic ambiguous directory sync')

        root2 = self.root / 'second'
        root2.mkdir()
        harness2 = Harness()
        harness2.root = root2
        original_root = self.root
        try:
            self.root = root2
            with self.root_owned_fs(), mock.patch.object(
                activation, '_link_no_replace', side_effect=link_then_fail,
            ):
                with self.assertRaises(activation.CnpgActivationError):
                    activation.activate_cnpg(
                        root2, profile=self.profile, operation_id=OP,
                        preflight=harness2.preflight,
                        stage_operator=harness2.stage_operator,
                        backup=harness2.backup,
                        freeze_gateway=harness2.freeze_gateway,
                        freeze_writers=harness2.freeze_writers,
                        capture_sources=harness2.capture_sources,
                        restore=harness2.restore,
                        fence_old=harness2.fence_old,
                        start_application=harness2.start_application,
                        verify_application=harness2.verify_application,
                        rollback=harness2.rollback,
                    )
            self.assertNotIn('rollback', harness2.order)
            self.assertTrue(os.path.lexists(active.marker_path(root2)))
            with self.root_owned_fs():
                journal2 = activation.read_transition_journal(root2)
                self.assertEqual(journal2.phase, 'postmarker-failed')
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.read_active_profile(root2)
        finally:
            self.root = original_root

    def test_postmarker_failure_keeps_marker_and_pending_and_never_rolls_back(self):
        original = self.root
        for stage in ('start_application', 'verify_application'):
            with self.subTest(stage=stage):
                self.root = original / stage
                self.root.mkdir(mode=0o700)
                harness = Harness()
                harness.fail_stage = stage
                with self.assertRaises(activation.CnpgActivationError) as raised:
                    self.run_activation(harness)
                self.assertIn('active-marker boundary', str(raised.exception))
                self.assertNotIn('rollback', harness.order)
                marker_path = active.marker_path(self.root)
                self.assertTrue(marker_path.exists())
                self.assertEqual(
                    json.loads(marker_path.read_text(encoding='utf-8')),
                    self.profile.as_dict(),
                )
                with self.root_owned_fs():
                    journal = activation.read_transition_journal(self.root)
                    self.assertIsNotNone(journal)
                    self.assertEqual(journal.phase, 'postmarker-failed')
                    self.assertEqual(
                        active.read_active_profile(self.root).as_dict(),
                        self.profile.as_dict(),
                    )
                    self.assertFalse(activation.legacy_boot_allowed(self.root))

    def test_preexisting_or_symlink_pending_and_active_are_refused_untouched(self):
        journal = self.write_journal()
        before = journal.read_bytes()
        harness = Harness()
        with self.assertRaises(activation.CnpgActivationError):
            self.run_activation(harness)
        self.assertEqual(harness.order, [])
        self.assertEqual(journal.read_bytes(), before)
        self.assertFalse(os.path.lexists(active.marker_path(self.root)))

        journal.unlink()
        target = self.root / 'target-journal'
        target.write_text(journal_text(), encoding='utf-8')
        journal.symlink_to(target)
        harness = Harness()
        with self.assertRaises(activation.CnpgActivationError):
            self.run_activation(harness)
        self.assertEqual(harness.order, [])
        self.assertTrue(journal.is_symlink())
        self.assertTrue(target.exists())

        journal.unlink()
        target.unlink()
        marker = self.write_marker()
        before_marker = marker.read_bytes()
        harness = Harness()
        with self.assertRaises(activation.CnpgActivationError):
            self.run_activation(harness)
        self.assertEqual(harness.order, [])
        self.assertEqual(marker.read_bytes(), before_marker)
        self.assertIsNone(self.read_journal(self.root))

        marker.unlink()
        marker_target = self.root / 'target-marker'
        marker_target.write_text(json.dumps(self.profile.as_dict()), encoding='utf-8')
        marker.symlink_to(marker_target)
        harness = Harness()
        with self.assertRaises(activation.CnpgActivationError):
            self.run_activation(harness)
        self.assertEqual(harness.order, [])
        self.assertTrue(marker.is_symlink())
        self.assertIsNone(self.read_journal(self.root))

    def test_invalid_profile_or_root_refused_before_journal_or_callbacks(self):
        harness = Harness()
        with self.assertRaises(activation.CnpgActivationError):
            self.run_activation(harness, profile=active_profile())
        self.assertEqual(harness.order, [])
        self.assertIsNone(self.read_journal(self.root))

        harness = Harness()
        with self.assertRaises(activation.CnpgActivationError):
            self.run_activation(harness, profile=None)
        self.assertEqual(harness.order, [])

        harness = Harness()
        harness.root = self.root
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.activate_cnpg(
                    Path('relative/root'), profile=self.profile, operation_id=OP,
                    preflight=harness.preflight,
                    stage_operator=harness.stage_operator,
                    backup=harness.backup,
                    freeze_gateway=harness.freeze_gateway,
                    freeze_writers=harness.freeze_writers,
                    capture_sources=harness.capture_sources,
                    restore=harness.restore,
                    fence_old=harness.fence_old,
                    start_application=harness.start_application,
                    verify_application=harness.verify_application,
                    rollback=harness.rollback,
                )
        self.assertEqual(harness.order, [])

    def test_root_symlink_and_noncallable_callback_refused(self):
        real_root = self.root / 'real'
        real_root.mkdir()
        link_root = self.root / 'link'
        link_root.symlink_to(real_root)
        harness = Harness()
        harness.root = real_root
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.activate_cnpg(
                    link_root, profile=self.profile, operation_id=OP,
                    preflight=harness.preflight,
                    stage_operator=harness.stage_operator,
                    backup=harness.backup,
                    freeze_gateway=harness.freeze_gateway,
                    freeze_writers=harness.freeze_writers,
                    capture_sources=harness.capture_sources,
                    restore=harness.restore,
                    fence_old=harness.fence_old,
                    start_application=harness.start_application,
                    verify_application=harness.verify_application,
                    rollback=harness.rollback,
                )
        self.assertEqual(harness.order, [])
        self.assertIsNone(self.read_journal(real_root))

        harness = Harness()
        harness.root = real_root
        with self.root_owned_fs():
            with self.assertRaises(activation.CnpgActivationError):
                activation.activate_cnpg(
                    real_root, profile=self.profile, operation_id=OP,
                    preflight=True,
                    stage_operator=harness.stage_operator,
                    backup=harness.backup,
                    freeze_gateway=harness.freeze_gateway,
                    freeze_writers=harness.freeze_writers,
                    capture_sources=harness.capture_sources,
                    restore=harness.restore,
                    fence_old=harness.fence_old,
                    start_application=harness.start_application,
                    verify_application=harness.verify_application,
                    rollback=harness.rollback,
                )
        self.assertEqual(harness.order, [])
        self.assertIsNone(self.read_journal(real_root))

    def test_module_declares_no_live_execution_and_documents_integration(self):
        self.assertFalse(activation.ACTIVATION_PERFORMED)
        self.assertIn('exclusive', ' '.join(activation.INTEGRATION_POINTS))
        self.assertIn('require_legacy_boot_allowed', ' '.join(activation.INTEGRATION_POINTS))
        self.assertIn('cluster.py', ' '.join(activation.LIMITATIONS))
        source = Path(activation.__file__).read_text(encoding='utf-8')
        for forbidden in ('subprocess', 'socket', 'requests', 'kubectl', 'ssh'):
            self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
