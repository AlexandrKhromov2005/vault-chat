"""Pure and mocked-I/O tests for the staged CNPG active-profile marker."""
from __future__ import annotations

import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import cnpg_active_profile as active  # noqa: E402
from scripts.vps import cnpg_four_profile as profiles  # noqa: E402

POSTGRES = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
POSTGRES_ALT = 'ghcr.io/cloudnative-pg/postgresql:16.17-system-trixie@sha256:' + 'b' * 64
OPERATOR = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'c' * 64
SECRET = 'synthetic-secret-value-do-not-echo'


def marker_document(**overrides):
    document = {
        'version': 1,
        'postgres_image': POSTGRES,
        'operator_image': OPERATOR,
        'storage_profile': 'four-independent-strict-sync-3',
        'nats_profile': 'standalone',
    }
    document.update(overrides)
    return document


def marker_text(**overrides):
    return json.dumps(marker_document(**overrides))


def marker_stat(
    *,
    mode=stat.S_IFREG | 0o600,
    uid=0,
    nlink=1,
    size=len(marker_text().encode()),
    dev=1,
    ino=2,
):
    return SimpleNamespace(
        st_mode=mode, st_uid=uid, st_gid=0, st_nlink=nlink, st_size=size,
        st_dev=dev, st_ino=ino,
    )


class ParseTests(unittest.TestCase):
    def test_valid_marker_parses_all_four_domains_and_exact_schema(self):
        for raw in (marker_text(), marker_text().encode('utf-8')):
            with self.subTest(kind=type(raw).__name__):
                profile = active.parse_active_profile(raw)
                self.assertIsInstance(profile, active.CnpgActiveProfile)
                self.assertEqual(profile.version, 1)
                self.assertEqual(profile.postgres_image, POSTGRES)
                self.assertEqual(profile.operator_image, OPERATOR)
                self.assertEqual(profile.storage_profile, 'four-independent-strict-sync-3')
                self.assertEqual(profile.nats_profile, 'standalone')
                self.assertEqual(profile.domains, profiles.DOMAINS)
                self.assertEqual(profile.domains, ('auth', 'chat', 'media', 'calls'))
                self.assertTrue(profile.active_marker)
                self.assertTrue(profile.marker_present)
                self.assertFalse(profile.stage_only)
                self.assertEqual(profile.source, 'active-marker')
                self.assertEqual(profile.as_dict(), marker_document())
                self.assertEqual(set(profile.as_dict()), active.EXPECTED_KEYS)
                self.assertEqual(
                    json.loads(json.dumps(profile.as_dict())),
                    marker_document(),
                )

    def test_valid_alternate_official_pg16x_image_is_accepted(self):
        profile = active.parse_active_profile(marker_text(postgres_image=POSTGRES_ALT))
        self.assertEqual(profile.postgres_image, POSTGRES_ALT)

    def test_marker_constants_and_no_activation(self):
        self.assertEqual(active.MARKER_NAME, '.env.cnpg')
        self.assertEqual(active.MARKER_FILENAME, '.env.cnpg')
        self.assertEqual(active.MARKER_PATH, active.ROOT / '.env.cnpg')
        self.assertEqual(active.marker_path('/tmp/example'), Path('/tmp/example/.env.cnpg'))
        self.assertEqual(active.SCHEMA_VERSION, 1)
        self.assertEqual(active.STORAGE_PROFILE, 'four-independent-strict-sync-3')
        self.assertEqual(active.NATS_PROFILE, 'standalone')
        self.assertEqual(
            active.OPERATOR_IMAGE_REPOSITORY,
            'ghcr.io/cloudnative-pg/cloudnative-pg',
        )
        self.assertEqual(active.OPERATOR_IMAGE_TAG, '1.31.0')
        self.assertFalse(active.ACTIVATION_PERFORMED)
        self.assertFalse(active.MARKER_WRITTEN)

    def test_malformed_schema_and_credentials_fail_closed_without_echo(self):
        invalid_documents = [
            ('not a mapping', ['not', 'object']),
            ('string', marker_text()),
            ('none', None),
            ('empty', {}),
        ]
        for name, candidate in invalid_documents:
            if name == 'string':
                # A JSON string is a valid JSON value but not an object.
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile(json.dumps(candidate))
                continue
            if name == 'none':
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile('null')
                continue
            if name == 'empty':
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile('{}')
                continue
            with self.subTest(name=name):
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile(json.dumps(candidate))

        for field in tuple(marker_document()):
            document = marker_document()
            del document[field]
            with self.subTest(missing=field):
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile(json.dumps(document))

        for extra in ('password', 'token', 'secret', 'credentials', 'domains'):
            with self.subTest(extra=extra):
                with self.assertRaises(active.CnpgActiveProfileError) as raised:
                    active.parse_active_profile(marker_text(**{extra: SECRET}))
                self.assertNotIn(SECRET, str(raised.exception))

        for version in (0, 2, True, False, '1', 1.0, None):
            with self.subTest(version=version):
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile(marker_text(version=version))

        for storage in ('', 'four-independent-sync-2', 'strict-sync-3', None, 1):
            with self.subTest(storage=storage):
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile(marker_text(storage_profile=storage))

        for nats in ('', 'ha', 'standalone-ha', None, ['standalone']):
            with self.subTest(nats=nats):
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile(marker_text(nats_profile=nats))

    def test_image_references_require_exact_official_repo_tag_and_digest(self):
        invalid_postgres = [
            None, '', 1, [],
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie',
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 63,
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'A' * 64,
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'g' * 64,
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 65,
            'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64 + '\n',
            'ghcr.io/cloudnative-pg/postgresql:17.0-system-trixie@sha256:' + 'a' * 64,
            'ghcr.io/cloudnative-pg/postgresql:16.16-bookworm@sha256:' + 'a' * 64,
            'docker.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64,
            'ghcr.io/cloudnative-pg/postgresql:latest@sha256:' + 'a' * 64,
            'user:pass@ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64,
        ]
        for image in invalid_postgres:
            with self.subTest(image=image):
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile(marker_text(postgres_image=image))

        invalid_operator = [
            None, '', 1, [],
            'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0',
            'ghcr.io/cloudnative-pg/cloudnative-pg:1.30.0@sha256:' + 'c' * 64,
            'ghcr.io/cloudnative-pg/cloudnative-pg:latest@sha256:' + 'c' * 64,
            'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'C' * 64,
            'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'c' * 63,
            'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'c' * 65,
            'docker.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'c' * 64,
            'user:pass@ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'c' * 64,
        ]
        for image in invalid_operator:
            with self.subTest(image=image):
                with self.assertRaises(active.CnpgActiveProfileError) as raised:
                    active.parse_active_profile(marker_text(operator_image=image))
                self.assertNotIn('user:pass', str(raised.exception))

    def test_ambiguous_or_oversized_json_is_rejected(self):
        duplicate = (
            '{"version":1,"version":1,"postgres_image":"' + POSTGRES
            + '","operator_image":"' + OPERATOR
            + '","storage_profile":"four-independent-strict-sync-3","nats_profile":"standalone"}'
        )
        for name, raw in (
            ('empty', ''),
            ('whitespace', ' \n\t'),
            ('malformed', '{"version":'),
            ('trailing', marker_text() + ' trailing'),
            ('duplicate key', duplicate),
            ('nul', marker_text() + '\x00'),
            ('cr', marker_text() + '\r\n'),
            ('nonfinite', marker_text().replace('"version": 1', '"version": NaN')),
            ('too large bytes', b' ' * (active.MAX_MARKER_BYTES + 1)),
            ('too large str', ' ' * (active.MAX_MARKER_BYTES + 1)),
            ('invalid utf8', b'\xff\xfe'),
            ('nontext', 123),
        ):
            with self.subTest(name=name):
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_active_profile(raw)

    def test_fixed_four_domain_mapping_is_required(self):
        with mock.patch.object(
            profiles, 'domain_profiles', return_value=profiles.domain_profiles()[:3],
        ):
            with self.assertRaises(active.CnpgActiveProfileError):
                active.parse_active_profile(marker_text())
        with self.assertRaises(active.CnpgActiveProfileError):
            active.CnpgActiveProfile(
                version=1,
                postgres_image=POSTGRES,
                operator_image=OPERATOR,
                storage_profile='four-independent-strict-sync-3',
                nats_profile='standalone',
                domains=('auth', 'chat'),
            )

    def test_stage_only_profile_is_validated_and_distinct_from_marker(self):
        profile = active.parse_stage_only_profile(
            postgres_image=POSTGRES,
            operator_image=OPERATOR,
        )
        self.assertFalse(profile.active_marker)
        self.assertFalse(profile.marker_present)
        self.assertTrue(profile.stage_only)
        self.assertEqual(profile.source, 'stage-only')
        self.assertEqual(profile.domains, profiles.DOMAINS)
        self.assertEqual(profile.as_dict(), marker_document())
        for kwargs in (
            {'postgres_image': None, 'operator_image': OPERATOR},
            {'postgres_image': POSTGRES, 'operator_image': None},
            {'postgres_image': POSTGRES, 'operator_image': OPERATOR, 'storage_profile': 'bad'},
            {'postgres_image': POSTGRES, 'operator_image': OPERATOR, 'nats_profile': 'ha'},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(active.CnpgActiveProfileError):
                    active.parse_stage_only_profile(**kwargs)


class ReadMarkerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_absent_marker_is_optional(self):
        self.assertIsNone(active.read_active_profile(self.root))

    def test_absent_marker_returns_none_only_for_file_not_found(self):
        with mock.patch.object(active, '_lstat', side_effect=PermissionError('denied')):
            with self.assertRaises(active.CnpgActiveProfileError):
                active.read_active_profile(self.root)

    def test_symlink_and_non_regular_paths_are_rejected_without_following(self):
        target = self.root / 'target'
        target.write_text(marker_text(), encoding='utf-8')
        link = self.root / active.MARKER_NAME
        link.symlink_to(target)
        with self.assertRaises(active.CnpgActiveProfileError):
            active.read_active_profile(self.root)

        link.unlink()
        link.mkdir()
        with self.assertRaises(active.CnpgActiveProfileError):
            active.read_active_profile(self.root)

    def test_real_file_with_nonroot_owner_or_wrong_mode_is_rejected(self):
        path = self.root / active.MARKER_NAME
        path.write_text(marker_text(), encoding='utf-8')
        path.chmod(0o600)
        with self.assertRaises(active.CnpgActiveProfileError):
            active.read_active_profile(self.root)
        with mock.patch.object(active, '_lstat', return_value=marker_stat(uid=1000)):
            with self.assertRaises(active.CnpgActiveProfileError):
                active.read_active_profile(self.root)
        for mode in (0o644, 0o660, 0o400, 0o700, 0o4600, 0o2600):
            with self.subTest(mode=oct(mode)):
                with mock.patch.object(
                    active, '_lstat', return_value=marker_stat(mode=stat.S_IFREG | mode),
                ):
                    with self.assertRaises(active.CnpgActiveProfileError):
                        active.read_active_profile(self.root)

    def test_root_owned_0600_regular_file_reads_successfully(self):
        data = marker_text().encode('utf-8')
        info = marker_stat(size=len(data))
        stream = io.BytesIO(data)
        with mock.patch.object(active, '_lstat', return_value=info), \
                mock.patch.object(active, '_open_nofollow', return_value=77) as opened, \
                mock.patch.object(active, '_fstat', return_value=info), \
                mock.patch.object(active, '_fdopen', return_value=stream) as fdopen, \
                mock.patch.object(active, '_close') as closed:
            profile = active.read_active_profile(self.root)
        self.assertEqual(profile.postgres_image, POSTGRES)
        self.assertTrue(profile.active_marker)
        opened.assert_called_once()
        fdopen.assert_called_once_with(77)
        closed.assert_not_called()

    def test_bounded_stat_read_race_and_open_errors_fail_closed(self):
        info = marker_stat()
        with mock.patch.object(active, '_lstat', return_value=info), \
                mock.patch.object(active, '_open_nofollow', side_effect=FileNotFoundError()):
            with self.assertRaises(active.CnpgActiveProfileError):
                active.read_active_profile(self.root)
        with mock.patch.object(active, '_lstat', return_value=info), \
                mock.patch.object(active, '_open_nofollow', side_effect=PermissionError()):
            with self.assertRaises(active.CnpgActiveProfileError):
                active.read_active_profile(self.root)
        with mock.patch.object(active, '_lstat', return_value=info), \
                mock.patch.object(active, '_open_nofollow', return_value=77), \
                mock.patch.object(active, '_fstat', return_value=marker_stat(ino=99)), \
                mock.patch.object(active, '_close') as closed:
            with self.assertRaises(active.CnpgActiveProfileError):
                active.read_active_profile(self.root)
        closed.assert_called_once_with(77)

        for bad_info in (
            marker_stat(mode=stat.S_IFLNK | 0o600),
            marker_stat(uid=1000),
            marker_stat(nlink=2),
            marker_stat(mode=stat.S_IFREG | 0o644),
            marker_stat(size=active.MAX_MARKER_BYTES + 1),
            marker_stat(size=-1),
        ):
            with self.subTest(info=bad_info):
                with mock.patch.object(active, '_lstat', return_value=bad_info):
                    with self.assertRaises(active.CnpgActiveProfileError):
                        active.read_active_profile(self.root)

        too_large = io.BytesIO(b'x' * (active.MAX_MARKER_BYTES + 1))
        with mock.patch.object(active, '_lstat', return_value=info), \
                mock.patch.object(active, '_open_nofollow', return_value=77), \
                mock.patch.object(active, '_fstat', return_value=info), \
                mock.patch.object(active, '_fdopen', return_value=too_large):
            with self.assertRaises(active.CnpgActiveProfileError):
                active.read_active_profile(self.root)

        bad_json = io.BytesIO(b'not json')
        with mock.patch.object(active, '_lstat', return_value=info), \
                mock.patch.object(active, '_open_nofollow', return_value=77), \
                mock.patch.object(active, '_fstat', return_value=info), \
                mock.patch.object(active, '_fdopen', return_value=bad_json):
            with self.assertRaises(active.CnpgActiveProfileError):
                active.read_active_profile(self.root)

    def test_open_uses_read_only_no_follow_flags(self):
        with mock.patch.object(active.os, 'open', return_value=5) as opened:
            active._open_nofollow(Path('/tmp/example'))
        flags = opened.call_args.args[1]
        self.assertEqual(flags & active.os.O_ACCMODE, active.os.O_RDONLY)
        if hasattr(active.os, 'O_NOFOLLOW'):
            self.assertTrue(flags & active.os.O_NOFOLLOW)

    def test_resolve_profile_distinguishes_marker_and_stage_only_and_never_writes(self):
        marker_path = self.root / active.MARKER_NAME
        with self.assertRaises(active.CnpgActiveProfileError):
            active.resolve_profile(self.root)
        with self.assertRaises(active.CnpgActiveProfileError):
            active.resolve_profile(
                self.root, stage_only=False,
                stage_only_postgres_image=POSTGRES,
                stage_only_operator_image=OPERATOR,
            )
        with self.assertRaises(active.CnpgActiveProfileError):
            active.resolve_profile(self.root, stage_only=True)

        stage = active.resolve_profile(
            self.root, stage_only=True,
            stage_only_postgres_image=POSTGRES,
            stage_only_operator_image=OPERATOR,
        )
        self.assertFalse(stage.active_marker)
        self.assertTrue(stage.stage_only)
        self.assertFalse(marker_path.exists())

        marker_path.symlink_to(self.root / 'missing')
        with self.assertRaises(active.CnpgActiveProfileError):
            active.resolve_profile(
                self.root, stage_only=True,
                stage_only_postgres_image=POSTGRES,
                stage_only_operator_image=OPERATOR,
            )
        marker_path.unlink()

        parsed = active.parse_active_profile(marker_text())
        with mock.patch.object(active, 'read_active_profile', return_value=parsed):
            resolved = active.resolve_profile(self.root)
        self.assertTrue(resolved.active_marker)
        self.assertFalse(resolved.stage_only)
        self.assertFalse(marker_path.exists())

    def test_module_contains_no_marker_writer_or_activation_call(self):
        for name in (
            'write_active_profile', 'activate', 'write_marker', 'create_marker',
            'mark_active', 'delete_active_profile',
        ):
            self.assertFalse(hasattr(active, name), name)
        source = Path(active.__file__).read_text(encoding='utf-8')
        for forbidden in ('O_WRONLY', 'O_CREAT', 'write_active', 'unlink('):
            self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
