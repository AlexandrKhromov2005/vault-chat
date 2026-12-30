"""Mocked/temp-fixture tests for source-only CNPG active-marker backup wiring."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location(
    'cnpg_wiring_archive', ROOT / 'scripts/vps/archive.py',
)
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)

from scripts.vps import cnpg_active_profile as active  # noqa: E402

POSTGRES = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
OPERATOR = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'b' * 64
SECRET = 'synthetic-wiring-secret-do-not-echo'
DOMAINS = ('auth', 'chat', 'media', 'calls')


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


def add_member(stream, name, data, mode=0o600, uid=0, gid=0):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.uid = uid
    info.gid = gid
    stream.addfile(info, io.BytesIO(data))


def add_symlink(stream, name, target='/etc/shadow'):
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = target
    stream.addfile(info)


def write_plain_backup(
    root,
    *,
    marker=None,
    marker_mode=0o600,
    marker_uid=0,
    marker_gid=0,
    marker_symlink=False,
    images=None,
    extra_config=None,
):
    root.mkdir(parents=True, exist_ok=True)
    entries = {'.env.vps': b'VAULT_IMAGE_TAG=v1\n'}
    if extra_config:
        entries.update(extra_config)
    with tarfile.open(root / 'config.tar.gz', 'w:gz') as stream:
        for name, data in entries.items():
            add_member(stream, name, data)
        if marker_symlink:
            add_symlink(stream, '.env.cnpg')
        elif marker is not None:
            data = marker.encode('utf-8') if isinstance(marker, str) else marker
            add_member(
                stream, '.env.cnpg', data,
                mode=marker_mode, uid=marker_uid, gid=marker_gid,
            )
    with tarfile.open(root / 'media-objects.tar.gz', 'w:gz') as stream:
        add_member(stream, 'objects/file', b'object')
    for name in ('auth.dump', 'chat.dump', 'media.dump'):
        (root / name).write_bytes(b'dump')
    if images is None:
        images = 'vault-chat/auth:v1\n'
        if marker is not None and not marker_symlink:
            images += f'{POSTGRES}\n{OPERATOR}\n'
    (root / 'images.txt').write_text(images)
    (root / 'COMPLETE').write_text('1\n')
    (root / 'SHA256SUMS').write_text(''.join(
        hashlib.sha256((root / name).read_bytes()).hexdigest() + '  ' + name + '\n'
        for name in sorted(archive.FILES)
    ))


def encrypt_backup(root):
    names = sorted(archive.FILES - {'images.txt'})
    for name in names:
        (root / name).rename(root / (name + '.age'))
    checksum_names = sorted([name + '.age' for name in names] + ['images.txt'])
    (root / 'SHA256SUMS').write_text(''.join(
        hashlib.sha256((root / name).read_bytes()).hexdigest() + '  ' + name + '\n'
        for name in checksum_names
    ))
    (root / 'COMPLETE').write_text('2\n')


class ArchiveCnpgMarkerTests(unittest.TestCase):
    def verify_fixture(self, **options):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        write_plain_backup(root, **options)
        return root

    def test_valid_marker_requires_both_exact_image_pins(self):
        root = self.verify_fixture(marker=marker_text())
        archive.verify(root)

        for images in (
            f'vault-chat/auth:v1\n{POSTGRES}\n',
            f'vault-chat/auth:v1\n{OPERATOR}\n',
            f'vault-chat/auth:v1\n{POSTGRES}\n{OPERATOR}@extra\n',
        ):
            with self.subTest(images=images), tempfile.TemporaryDirectory() as directory:
                other = Path(directory)
                write_plain_backup(other, marker=marker_text(), images=images)
                with self.assertRaisesRegex(ValueError, 'missing from images.txt'):
                    archive.verify(other)

    def test_marker_mode_owner_regular_bounds_and_schema_fail_closed(self):
        invalid = [
            ('mode', {'marker_mode': 0o644}, 'mode 0600'),
            ('uid', {'marker_uid': 1000}, 'owned by root'),
            ('gid', {'marker_gid': 1000}, 'owned by root'),
            ('symlink', {'marker_symlink': True}, 'Unsafe archive member'),
            ('oversized', {'marker': ' ' * (archive.MAX_CNPG_MARKER_BYTES + 1)}, 'size budget'),
            ('invalid utf8', {'marker': b'\xff\xfe'}, 'Invalid CNPG'),
            ('invalid schema', {'marker': marker_text(password=SECRET)}, 'Invalid CNPG'),
        ]
        for name, options, message in invalid:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                fixture = {'marker': marker_text()}
                fixture.update(options)
                write_plain_backup(root, **fixture)
                with self.assertRaisesRegex(ValueError, message) as raised:
                    archive.verify(root)
                self.assertNotIn(SECRET, str(raised.exception))

    def test_legacy_archive_without_marker_remains_valid(self):
        root = self.verify_fixture(marker=None, images='vault-chat/auth:v1\n')
        archive.verify(root)


class ActiveProfileCliTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / 'root'
        self.root.mkdir()
        self.cwd = self.base / 'other-workdir'
        self.cwd.mkdir()

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, str(ROOT / 'scripts/vps/cnpg_active_profile.py'), *arguments],
            cwd=self.cwd, capture_output=True, text=True, timeout=20,
        )

    def test_absent_marker_direct_cli_from_arbitrary_cwd_is_optional(self):
        result = self.run_cli('config', '--root', str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, '')

    def test_invalid_symlink_marker_direct_cli_from_arbitrary_cwd_fails_closed(self):
        target = self.root / 'marker-target'
        target.write_text(marker_text())
        target.chmod(0o600)
        (self.root / active.MARKER_NAME).symlink_to(target)
        result = self.run_cli('config', '--root', str(self.root))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertIn('CNPG active profile invalid', result.stderr)
        self.assertNotIn(SECRET, result.stderr)

    def test_cli_prints_exact_validated_image_refs(self):
        profile = active.parse_active_profile(marker_text())
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(active, 'read_active_profile', return_value=profile):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = active.main(['config', '--root', str(self.root)])
        self.assertEqual(code, 0)
        self.assertEqual(stdout.getvalue(), f'{POSTGRES} {OPERATOR}\n')
        self.assertEqual(stderr.getvalue(), '')


class BackupWiringTests(unittest.TestCase):
    WRAPPER = f'''#!/usr/bin/env python3
import os, sys
sys.path.insert(0, {str(ROOT)!r})
from scripts.vps import cnpg_active_profile as active
real_lstat = active._lstat
real_fstat = active._fstat
def root_stat(info):
    return os.stat_result((
        info.st_mode, info.st_ino, info.st_dev, info.st_nlink,
        0, 0, info.st_size, info.st_atime, info.st_mtime, info.st_ctime,
    ))
active._lstat = lambda path: root_stat(real_lstat(path))
active._fstat = lambda fd: root_stat(real_fstat(fd))
sys.exit(active.main(sys.argv[1:]))
'''

    def make_root(self, *, cluster=True, marker='valid'):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        helpers = root / 'scripts/vps'
        helpers.mkdir(parents=True)
        for name in ('backup_config.py', 'encrypted_backup.py'):
            (helpers / name).write_bytes((ROOT / 'scripts/vps' / name).read_bytes())
        (helpers / 'cnpg_active_profile.py').write_text(self.WRAPPER)
        (helpers / 'cnpg_backup_executor.py').write_text(
            'import os, sys\n'
            'with open(os.environ["TRACE"], "a") as stream:\n'
            '    stream.write("cnpg-executor " + " ".join(sys.argv[1:]) + "\\n")\n'
            'sys.stdout.buffer.write(b"PGDMP-synthetic-" + sys.argv[1].encode())\n'
        )
        (helpers / 'cluster.py').write_text(
            'import os, sys\n'
            'with open(os.environ["TRACE"], "a") as stream:\n'
            '    stream.write("cluster.py " + " ".join(sys.argv[1:]) + "\\n")\n'
            'if sys.argv[1:2] == ["dump-objects"]:\n'
            '    sys.stdout.write("synthetic-objects")\n'
            '    sys.exit(0)\n'
            'sys.exit(1)\n'
        )
        (root / '.env.vps').write_text(
            'VAULT_IMAGE_TAG=v1\n'
            f'AUTH_DB_PASSWORD={SECRET}\n'
            'BACKUP_AGE_RECIPIENT=synthetic-recipient\n'
            'BACKUP_REMOTE=backup:vault\n'
            f'BACKUP_RCLONE_CONFIG={root}/rclone.conf\n'
        )
        (root / 'rclone.conf').write_text(
            '[backup]\ntype = sftp\nhost = backup.example\nknown_hosts_file = /dev/null\n'
        )
        (root / 'rclone.conf').chmod(0o600)
        (root / 'deployments').mkdir()
        (root / 'deployments/docker-compose.vps.yml').write_text('services: {}\n')
        (root / 'secrets').mkdir()
        (root / 'secrets/placeholder').write_text('synthetic\n')
        (root / 'media-data').mkdir()
        (root / 'media-data/file').write_text('object\n')
        if cluster:
            (root / '.env.cluster').write_text('VAULT_RUNTIME=k3s\n')
        marker_path = root / '.env.cnpg'
        if marker == 'valid':
            marker_path.write_text(marker_text())
            marker_path.chmod(0o600)
        elif marker == 'malformed':
            marker_path.write_text(marker_text(password=SECRET))
            marker_path.chmod(0o600)
        elif marker == 'symlink':
            target = root / 'marker-target'
            target.write_text(marker_text())
            target.chmod(0o600)
            marker_path.symlink_to(target)
        elif marker == 'wrong-mode':
            marker_path.write_text(marker_text())
            marker_path.chmod(0o644)
        elif marker != 'absent':
            raise AssertionError(marker)

        bindir = root / 'bin'
        bindir.mkdir()
        (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
        (bindir / 'age').write_text(
            '#!/bin/sh\n'
            'if [ "$#" = 4 ]; then cat > "$4"; else cat; fi\n'
        )
        (bindir / 'rclone').write_text(
            '#!/bin/sh\nprintf "rclone %s\\n" "$*" >> "$TRACE"\nexit 0\n'
        )
        (bindir / 'docker').write_text(
            '#!/bin/sh\n'
            'printf "docker %s\\n" "$*" >> "$TRACE"\n'
            'case "$*" in\n'
            '  *" ps --status running"*) printf "deadbeef\\n";;\n'
            '  *" config --images"*) cat "$COMPOSE_IMAGES_FILE";;\n'
            '  *"volume inspect"*) printf "%s\\n" "$MEDIA_PATH";;\n'
            '  *" pg_dump"*) printf "synthetic-dump";;\n'
            '  "pause deadbeef"|"unpause deadbeef") ;;\n'
            '  *) exit 1;;\n'
            'esac\n'
        )
        (bindir / 'k3s').write_text(
            '#!/bin/sh\n'
            'printf "k3s %s\\n" "$*" >> "$TRACE"\n'
            'case "$*" in\n'
            '  *"get pods -l "*|*"get pods -o jsonpath"*)\n'
            '    case "$*" in\n'
            '      *"get pods -l "*) printf "containerd://one\\ncontainerd://two\\n";;\n'
            '      *) printf "%s\\n" "${CLUSTER_IMAGES:-vault-chat/auth:v1}";;\n'
            '    esac;;\n'
            '  "ctr -n k8s.io images ls -q") printf "%s\\n" "$CLUSTER_LOCAL_IMAGES";;\n'
            '  *" pg_dump"*) printf "synthetic-dump";;\n'
            '  *" tasks pause "*|*" tasks resume "*) ;;\n'
            '  *) exit 1;;\n'
            'esac\n'
        )
        for script in bindir.iterdir():
            script.chmod(0o700)
        compose_images = root / 'compose-images'
        compose_images.write_text(
            'vault-chat/auth:v1\n'
        )
        trace = root / 'trace'
        env = dict(
            os.environ,
            VAULT_ROOT=str(root),
            VAULT_PROJECT='vault-chat',
            VAULT_BACKUP_ROOT=str(root / 'backups'),
            TRACE=str(trace),
            COMPOSE_IMAGES_FILE=str(compose_images),
            CLUSTER_IMAGES='vault-chat/auth:v1',
            CLUSTER_LOCAL_IMAGES='\n'.join(f'docker.io/vault-chat/{app}:v1' for app in ('auth','chat','media','calls','gateway','minio')),
            MEDIA_PATH=str(root / 'media-data'),
            PATH=f'{bindir}:{os.environ["PATH"]}',
        )
        env.pop('VAULT_LOCK_HELD', None)
        return root, env, trace

    def run_backup(self, env):
        return subprocess.run(
            ['sh', str(ROOT / 'scripts/vps/backup.sh')],
            env=env, capture_output=True, text=True, timeout=30,
        )

    def test_active_marker_uses_four_primary_aware_producers_and_archives_marker(self):
        root, env, trace_path = self.make_root(cluster=True, marker='valid')
        (root / '.env.cnpg.extra').write_text('synthetic-extra-not-archived\n')
        result = self.run_backup(env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(SECRET, result.stdout + result.stderr)

        backup = next((root / 'backups').iterdir())
        trace = trace_path.read_text()
        self.assertEqual(
            [line for line in trace.splitlines() if line.startswith('cnpg-executor ')],
            [f'cnpg-executor {domain} --root {root}' for domain in DOMAINS],
        )
        self.assertNotIn('pg_dump', trace)
        self.assertNotIn('-postgres-0', trace)
        for container in ('one', 'two'):
            self.assertIn('tasks pause ' + container, trace)
            self.assertIn('tasks resume ' + container, trace)
        for domain in DOMAINS:
            self.assertEqual(
                (backup / f'{domain}.dump.age').read_bytes(),
                f'PGDMP-synthetic-{domain}'.encode(),
            )

        with tarfile.open(backup / 'config.tar.gz.age', 'r:gz') as stream:
            names = set(stream.getnames())
            self.assertIn('.env.cnpg', names)
            self.assertNotIn('.env.cnpg.extra', names)
            self.assertNotIn('.env.cluster', names)
            self.assertIn('.env.vps', names)
            self.assertIn('deployments/docker-compose.vps.yml', names)
            self.assertEqual(
                stream.extractfile('.env.cnpg').read(),
                marker_text().encode('utf-8'),
            )
        images = (backup / 'images.txt').read_text().splitlines()
        self.assertIn('vault-chat/auth:v1', images)
        self.assertIn(POSTGRES, images)
        self.assertIn(OPERATOR, images)
        self.assertEqual(images.count(POSTGRES), 1)
        self.assertEqual(images.count(OPERATOR), 1)
        self.assertEqual((backup / 'COMPLETE').read_text(), '2\n')
        sums = (backup / 'SHA256SUMS').read_text()
        for name in (
            'auth.dump.age', 'chat.dump.age', 'media.dump.age', 'calls.dump.age',
            'config.tar.gz.age', 'media-objects.tar.gz.age', 'images.txt',
        ):
            self.assertIn(f'  {name}\n', sums)

    def test_drained_applications_still_have_complete_selected_image_inventory(self):
        root, env, trace_path = self.make_root(cluster=True, marker='valid')
        # Only data/broker Pods remain. Existing old images in the store must
        # not substitute for the selected release.
        env['CLUSTER_IMAGES'] = 'vault-chat/minio:v1\nnats:2.15.4-alpine'
        env['CLUSTER_LOCAL_IMAGES'] += '\ndocker.io/vault-chat/auth:old'
        result = self.run_backup(env)
        self.assertEqual(result.returncode, 0, result.stderr)
        backup = next((root / 'backups').iterdir())
        images = (backup / 'images.txt').read_text().splitlines()
        for app in ('auth', 'chat', 'media', 'calls', 'gateway', 'minio'):
            self.assertEqual(images.count(f'vault-chat/{app}:v1'), 1)
        self.assertNotIn('vault-chat/auth:old', images)
        self.assertIn('nats:2.15.4-alpine', images)
        self.assertEqual((backup / 'COMPLETE').read_text(), '2\n')

    def test_missing_selected_local_image_refuses_backup_before_pause(self):
        root, env, trace_path = self.make_root(cluster=True, marker='valid')
        env['CLUSTER_LOCAL_IMAGES'] = env['CLUSTER_LOCAL_IMAGES'].replace('docker.io/vault-chat/calls:v1', 'docker.io/vault-chat/calls:old')
        result = self.run_backup(env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('selected CNPG application image missing locally', result.stderr)
        self.assertFalse((root / 'backups').exists())
        self.assertNotIn('tasks pause', trace_path.read_text())

    def test_absent_marker_keeps_existing_cluster_singleton_path(self):
        root, env, trace_path = self.make_root(cluster=True, marker='absent')
        result = self.run_backup(env)
        self.assertEqual(result.returncode, 0, result.stderr)
        trace = trace_path.read_text()
        self.assertNotIn('cnpg-executor', trace)
        for domain in DOMAINS:
            self.assertIn(f'exec {domain}-postgres-0 -c postgres -- pg_dump', trace)
        backup = next((root / 'backups').iterdir())
        with tarfile.open(backup / 'config.tar.gz.age', 'r:gz') as stream:
            names = set(stream.getnames())
        self.assertNotIn('.env.cnpg', names)
        images = (backup / 'images.txt').read_text().splitlines()
        self.assertNotIn(POSTGRES, images)
        self.assertNotIn(OPERATOR, images)

    def test_absent_marker_keeps_legacy_compose_path(self):
        root, env, trace_path = self.make_root(cluster=False, marker='absent')
        result = self.run_backup(env)
        self.assertEqual(result.returncode, 0, result.stderr)
        trace = trace_path.read_text()
        self.assertNotIn('cnpg-executor', trace)
        self.assertNotIn('k3s ', trace)
        self.assertIn('pause deadbeef', trace)
        self.assertIn('unpause deadbeef', trace)
        self.assertIn('pg_dump', trace)
        backup = next((root / 'backups').iterdir())
        with tarfile.open(backup / 'config.tar.gz.age', 'r:gz') as stream:
            names = set(stream.getnames())
        self.assertNotIn('.env.cnpg', names)
        images = (backup / 'images.txt').read_text().splitlines()
        self.assertNotIn(POSTGRES, images)
        self.assertNotIn(OPERATOR, images)

    def test_invalid_markers_fail_closed_before_pause_and_before_backup_output(self):
        for marker in ('malformed', 'symlink', 'wrong-mode'):
            with self.subTest(marker=marker):
                root, env, trace_path = self.make_root(cluster=True, marker=marker)
                result = self.run_backup(env)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(SECRET, result.stdout + result.stderr)
                trace = trace_path.read_text() if trace_path.exists() else ''
                self.assertNotIn('pause', trace)
                self.assertNotIn('pg_dump', trace)
                self.assertNotIn('cnpg-executor', trace)
                self.assertFalse((root / 'backups').exists())

    def test_active_marker_without_k3s_cluster_is_rejected_before_output(self):
        root, env, trace_path = self.make_root(cluster=False, marker='valid')
        result = self.run_backup(env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('k3s cluster', result.stderr)
        trace = trace_path.read_text() if trace_path.exists() else ''
        self.assertNotIn('pause', trace)
        self.assertNotIn('pg_dump', trace)
        self.assertFalse((root / 'backups').exists())


class RestoreCnpgGuardTests(unittest.TestCase):
    def make_restore_fixture(
        self, *, marker=marker_text(), images=None, encrypted=False, cluster=False,
        extra_config=None,
    ):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        root = base / 'vault'
        root.mkdir()
        backup = base / 'backup'
        helpers = root / 'scripts/vps'
        helpers.mkdir(parents=True)
        (helpers / 'archive.py').write_bytes((ROOT / 'scripts/vps/archive.py').read_bytes())
        write_plain_backup(
            backup, marker=marker, images=images, extra_config=extra_config,
        )
        if encrypted:
            encrypt_backup(backup)
        bindir = base / 'bin'
        bindir.mkdir()
        (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
        (bindir / 'age').write_text(
            '#!/bin/sh\n'
            '[ "$1" = "--decrypt" ] && [ "$4" = "--output" ] || exit 1\n'
            'cat -- "$6" > "$5"\n'
        )
        (bindir / 'docker').write_text(
            '#!/bin/sh\n'
            'printf "docker %s\\n" "$*" >> "$TRACE"\n'
            'case "$*" in\n'
            '  "volume ls"*) exit 0;;\n'
            '  "volume inspect"*) exit 1;;\n'
            '  *) exit 1;;\n'
            'esac\n'
        )
        (bindir / 'k3s').write_text(
            '#!/bin/sh\nprintf "k3s %s\\n" "$*" >> "$TRACE"\nexit 1\n'
        )
        for script in bindir.iterdir():
            script.chmod(0o700)
        trace = base / 'trace'
        env = dict(
            os.environ,
            VAULT_ROOT=str(root),
            VAULT_PROJECT='vault-chat',
            VAULT_RESTORE_CLUSTER='1' if cluster else '0',
            TRACE=str(trace),
            PATH=f'{bindir}:{os.environ["PATH"]}',
        )
        if encrypted:
            env['VAULT_BACKUP_IDENTITY'] = str(base / 'age-identity')
        env.pop('VAULT_LOCK_HELD', None)
        return base, root, backup, env, trace, bindir

    def run_restore(self, backup, env):
        return subprocess.run(
            ['sh', str(ROOT / 'scripts/vps/restore.sh'), str(backup)],
            env=env, capture_output=True, text=True, timeout=30,
        )

    def test_cnpg_archive_is_rejected_after_validation_before_extraction(self):
        for encrypted in (False, True):
            for cluster in (False, True):
                with self.subTest(encrypted=encrypted, cluster=cluster):
                    base, root, backup, env, trace, _ = self.make_restore_fixture(
                        encrypted=encrypted, cluster=cluster,
                    )
                    result = self.run_restore(backup, env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('use explicit cluster restore-cnpg on a fresh target', result.stderr)
                    self.assertNotIn(SECRET, result.stderr)
                    self.assertFalse((root / '.env.vps').exists())
                    self.assertFalse((root / '.env.cnpg').exists())
                    events = trace.read_text() if trace.exists() else ''
                    self.assertNotIn('docker compose', events)
                    self.assertNotIn('image inspect', events)
                    self.assertNotIn('cluster.py', events)
                    self.assertNotIn('pg_restore', events)
                    self.assertNotIn('k3s ', events)

    def test_cnpg_archive_missing_exact_image_pin_is_rejected_before_extraction(self):
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                base, root, backup, env, trace, _ = self.make_restore_fixture(
                    marker=marker_text(),
                    images=f'vault-chat/auth:v1\n{POSTGRES}\n',
                    encrypted=encrypted,
                )
                result = self.run_restore(backup, env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('missing from images.txt', result.stderr)
                self.assertFalse((root / '.env.vps').exists())
                self.assertFalse((root / '.env.cnpg').exists())
                events = trace.read_text() if trace.exists() else ''
                self.assertNotIn('docker compose', events)
                self.assertNotIn('cluster.py', events)
                self.assertNotIn('pg_restore', events)

    def test_legacy_standalone_restore_without_marker_is_unaffected(self):
        extra_config = {
            'secrets/auth_jwt_private.pem': b'synthetic-private\n',
            'secrets/auth_jwt_public.pem': b'synthetic-public\n',
            'secrets/tls/placeholder': b'synthetic-tls\n',
        }
        base, root, backup, env, trace, bindir = self.make_restore_fixture(
            marker=None, images='vault-chat/auth:v1\n', cluster=True,
            extra_config=extra_config,
        )
        (bindir / 'chown').write_text('#!/bin/sh\nexit 0\n')
        (bindir / 'chown').chmod(0o700)
        (root / 'scripts/vps/cluster.py').write_text(
            'import os, sys\n'
            'with open(os.environ["TRACE"], "a") as stream:\n'
            '    stream.write("cluster.py " + " ".join(sys.argv[1:]) + "\\n")\n'
            'sys.exit(0)\n'
        )
        result = self.run_restore(backup, env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('CNPG active profile restore', result.stderr)
        self.assertEqual((root / '.env.vps').read_text(), 'VAULT_IMAGE_TAG=v1\n')
        self.assertFalse((root / '.env.cnpg').exists())
        events = trace.read_text()
        self.assertIn(f'cluster.py load-backup {backup}', events)


if __name__ == '__main__':
    unittest.main()
