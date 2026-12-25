"""Deterministic checks for opt-in preview backup, restore, archive and mTLS."""
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('preview_backup_archive', ROOT / 'scripts/vps/archive.py')
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)

PREVIEW_TAG = 'v0.6.1'
PREVIEW_CONFIG = f'PREVIEW_IMAGE_TAG={PREVIEW_TAG}\nPREVIEW_MEDIA_ENABLED=0\n'
PREVIEW_FILES = {
    '.env.preview': PREVIEW_CONFIG.encode(),
    'deployments/docker-compose.preview.yml': b'services: {}\n',
    'deployments/docker-compose.preview-media.yml': b'services: {}\n',
}


def add_member(stream, name, data, mode=0o600):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    stream.addfile(info, io.BytesIO(data))


def write_config_tar(path, entries, links=()):
    with tarfile.open(path, 'w:gz') as stream:
        for name, data in entries.items():
            add_member(stream, name, data)
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            stream.addfile(info)


def write_backup(root, config_entries=None, images='vault-chat/auth:v1\n',
                 links=(), calls=False, media_entries=True):
    root.mkdir(parents=True, exist_ok=True)
    if config_entries is None:
        config_entries = {'.env.vps': b'VAULT_IMAGE_TAG=v1\n'}
    write_config_tar(root / 'config.tar.gz', config_entries, links)
    with tarfile.open(root / 'media-objects.tar.gz', 'w:gz') as stream:
        if media_entries:
            add_member(stream, 'objects/file', b'object')
    for name in ('auth.dump', 'chat.dump', 'media.dump'):
        (root / name).write_bytes(b'dump')
    if calls:
        (root / 'calls.dump').write_bytes(b'dump')
    (root / 'images.txt').write_text(images)
    (root / 'COMPLETE').write_text('1\n')
    names = sorted(archive.FILES | ({'calls.dump'} if calls else set()))
    (root / 'SHA256SUMS').write_text(''.join(
        hashlib.sha256((root / name).read_bytes()).hexdigest() + '  ' + name + '\n'
        for name in names
    ))


class ArchivePreviewTests(unittest.TestCase):
    def assert_valid(self, entries, **options):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_backup(root, entries, **options)
            archive.verify(root)

    def assert_invalid(self, entries, message=None, **options):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_backup(root, entries, **options)
            with self.assertRaises(ValueError) as raised:
                archive.verify(root)
            if message:
                self.assertRegex(str(raised.exception), message)
            return str(raised.exception)

    def test_legacy_config_backup_stays_valid(self):
        self.assert_valid({'.env.vps': b'VAULT_IMAGE_TAG=v1\n',
                           'secrets/rpc/auth/tls.key': b'synthetic\n'})
        self.assert_valid({'.env.vps': b'VAULT_IMAGE_TAG=v1\n'}, calls=True)

    def test_complete_preview_trio_is_valid_for_both_media_flags(self):
        for flag in ('0', '1'):
            entries = {
                '.env.vps': b'VAULT_IMAGE_TAG=v1\n',
                **PREVIEW_FILES,
                '.env.preview': (
                    f'PREVIEW_IMAGE_TAG={PREVIEW_TAG}\nPREVIEW_MEDIA_ENABLED={flag}\n'
                ).encode(),
            }
            with self.subTest(flag=flag):
                self.assert_valid(entries)

    def test_partial_preview_members_are_rejected(self):
        base = {'.env.vps': b'VAULT_IMAGE_TAG=v1\n'}
        for name in PREVIEW_FILES:
            with self.subTest(only=name):
                self.assert_invalid({**base, name: PREVIEW_FILES[name]}, 'Incomplete preview')
        partial = {**base, '.env.preview': PREVIEW_FILES['.env.preview'],
                   'deployments/docker-compose.preview.yml':
                       PREVIEW_FILES['deployments/docker-compose.preview.yml']}
        self.assert_invalid(partial, 'Incomplete preview')
        overlays = {**base, 'deployments/docker-compose.preview.yml':
                    PREVIEW_FILES['deployments/docker-compose.preview.yml'],
                    'deployments/docker-compose.preview-media.yml':
                    PREVIEW_FILES['deployments/docker-compose.preview-media.yml']}
        self.assert_invalid(overlays, 'Incomplete preview')

    def test_preview_whitelist_is_narrow(self):
        base = {'.env.vps': b'VAULT_IMAGE_TAG=v1\n', **PREVIEW_FILES}
        for extra in ('deployments/docker-compose.preview-extra.yml',
                      'deployments/preview/workers.yaml',
                      '.env.preview.extra'):
            with self.subTest(extra=extra):
                self.assert_invalid({**base, extra: b'x\n'}, 'Unexpected configuration path')

    def test_invalid_preview_configuration_is_rejected_without_printing_values(self):
        base = {'.env.vps': b'VAULT_IMAGE_TAG=v1\n', **PREVIEW_FILES}
        invalid = {
            'extra key': PREVIEW_CONFIG + 'PREVIEW_SECRET=super-secret-value\n',
            'missing flag': f'PREVIEW_IMAGE_TAG={PREVIEW_TAG}\n',
            'bad flag': f'PREVIEW_IMAGE_TAG={PREVIEW_TAG}\nPREVIEW_MEDIA_ENABLED=yes\n',
            'bad tag': 'PREVIEW_IMAGE_TAG=../escape\nPREVIEW_MEDIA_ENABLED=0\n',
            'duplicate': PREVIEW_CONFIG + f'PREVIEW_IMAGE_TAG={PREVIEW_TAG}\n',
            'comment': '# note\n' + PREVIEW_CONFIG,
            'non utf8': None,
        }
        for name, text in invalid.items():
            with self.subTest(name=name):
                data = b'\xff\xfe' if text is None else text.encode()
                entries = {**base, '.env.preview': data}
                error = self.assert_invalid(entries, 'Invalid preview configuration')
                self.assertNotIn('super-secret-value', error)

    def test_preview_symlink_and_directory_members_are_rejected(self):
        base = {'.env.vps': b'VAULT_IMAGE_TAG=v1\n',
                'deployments/docker-compose.preview.yml':
                    PREVIEW_FILES['deployments/docker-compose.preview.yml'],
                'deployments/docker-compose.preview-media.yml':
                    PREVIEW_FILES['deployments/docker-compose.preview-media.yml']}
        self.assert_invalid(base, 'Unsafe archive member',
                            links=[('.env.preview', '/etc/shadow')])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with tarfile.open(root / 'config.tar.gz', 'w:gz') as stream:
                for name, data in base.items():
                    add_member(stream, name, data)
                info = tarfile.TarInfo('.env.preview')
                info.type = tarfile.DIRTYPE
                info.mode = 0o700
                stream.addfile(info)
            for name in ('auth.dump', 'chat.dump', 'media.dump'):
                (root / name).write_bytes(b'dump')
            with tarfile.open(root / 'media-objects.tar.gz', 'w:gz') as stream:
                add_member(stream, 'objects/file', b'object')
            (root / 'images.txt').write_text('vault-chat/auth:v1\n')
            (root / 'COMPLETE').write_text('1\n')
            (root / 'SHA256SUMS').write_text(''.join(
                hashlib.sha256((root / name).read_bytes()).hexdigest() + '  ' + name + '\n'
                for name in sorted(archive.FILES)
            ))
            with self.assertRaisesRegex(ValueError, 'regular file'):
                archive.verify(root)


class BackupPreviewTests(unittest.TestCase):
    def make_root(self, *, preview=True, preview_text=PREVIEW_CONFIG,
                  overlays=True, cluster=False):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        helpers = root / 'scripts/vps'
        helpers.mkdir(parents=True)
        for name in ('backup_config.py', 'encrypted_backup.py', 'preview.py'):
            (helpers / name).write_bytes((ROOT / 'scripts/vps' / name).read_bytes())
        (root / 'scripts/vps/cluster.py').write_text(
            "import sys\n"
            "if sys.argv[1:] == ['dump-objects']:\n"
            "    sys.stdout.write('objects')\n"
            "else:\n"
            "    sys.exit(1)\n"
        )
        (root / '.env.vps').write_text(
            'VAULT_IMAGE_TAG=v1\nAUTH_DB_PASSWORD=super-secret-db-value\n'
            'BACKUP_AGE_RECIPIENT=fake-recipient\nBACKUP_REMOTE=backup:vault\n'
            f'BACKUP_RCLONE_CONFIG={root}/rclone.conf\n'
        )
        (root / 'rclone.conf').write_text(
            '[backup]\ntype = sftp\nhost = backup.example\nknown_hosts_file = /dev/null\n'
        )
        (root / 'rclone.conf').chmod(0o600)
        (root / 'deployments').mkdir()
        (root / 'deployments/docker-compose.vps.yml').write_text('services: {}\n')
        if preview:
            (root / '.env.preview').write_text(preview_text)
        if overlays:
            (root / 'deployments/docker-compose.preview.yml').write_text('services: {}\n')
            (root / 'deployments/docker-compose.preview-media.yml').write_text('services: {}\n')
        (root / 'secrets/rpc/preview').mkdir(parents=True)
        (root / 'secrets/rpc/preview/tls.key').write_text('synthetic-key\n')
        (root / 'media-data').mkdir()
        (root / 'media-data/file').write_text('object\n')
        if cluster:
            (root / '.env.cluster').write_text('VAULT_RUNTIME=k3s\n')
        bindir = root / 'bin'
        bindir.mkdir()
        (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
        (bindir / 'age').write_text(
            '#!/bin/sh\nif [ "$#" = 4 ]; then cat > "$4"; else cat; fi\n'
        )
        (bindir / 'rclone').write_text('#!/bin/sh\nexit 0\n')
        (bindir / 'docker').write_text(
            '#!/bin/sh\n'
            'printf "docker %s\\n" "$*" >> "$TRACE"\n'
            'case "$*" in\n'
            '  *" ps --status running"*) echo deadbeef;;\n'
            '  *" config --images") cat "$COMPOSE_IMAGES_FILE";;\n'
            '  "volume inspect "*) echo "$MEDIA_PATH";;\n'
            '  *" pg_dump"*) echo synthetic-dump;;\n'
            '  "pause "*|"unpause "*) ;;\n'
            '  *) exit 1;;\n'
            'esac\n'
        )
        (bindir / 'k3s').write_text(
            '#!/bin/sh\n'
            'printf "k3s %s\\n" "$*" >> "$TRACE"\n'
            'case "$*" in\n'
            '  *" -n vault-chat-preview get pods "*)'
            ' [ "${PREVIEW_LISTING_FAIL:-0}" = 1 ] && exit 1;'
            ' printf "%s\\n" "${PREVIEW_IMAGES:-}";;\n'
            '  *" -n vault-chat get pods -l "*) printf "containerd://one\\ncontainerd://two\\n";;\n'
            '  *" -n vault-chat get pods -o jsonpath"*)'
            ' printf "vault-chat/auth:%s\\n" "${VAULT_TAG:-v1}";;\n'
            '  *" exec "*" pg_dump"*) echo synthetic-dump;;\n'
            '  *" tasks pause "*) ;;\n'
            '  *" tasks resume "*) ;;\n'
            '  *) exit 1;;\n'
            'esac\n'
        )
        for script in bindir.iterdir():
            script.chmod(0o700)
        images_file = root / 'compose-images'
        images_file.write_text(
            f'vault-chat/auth:v1\nvault-chat/preview:{PREVIEW_TAG}\n'
        )
        self.root = root
        self.bindir = bindir
        self.trace = root / 'trace'
        self.images_file = images_file
        self.env = dict(
            os.environ,
            VAULT_ROOT=str(root),
            VAULT_PROJECT='vault-chat',
            VAULT_BACKUP_ROOT=str(root / 'backups'),
            TRACE=str(self.trace),
            COMPOSE_IMAGES_FILE=str(images_file),
            MEDIA_PATH=str(root / 'media-data'),
            VAULT_TAG='v1',
            PREVIEW_IMAGES=f'vault-chat/preview:{PREVIEW_TAG}\n'
                           f'vault-chat/preview:{PREVIEW_TAG}',
            PATH=f'{bindir}:{os.environ["PATH"]}',
        )
        self.env.pop('VAULT_LOCK_HELD', None)
        return root

    def run_backup(self):
        return subprocess.run(
            ['sh', str(ROOT / 'scripts/vps/backup.sh')],
            env=self.env, capture_output=True, text=True, timeout=30,
        )

    def backup_dir(self):
        return next((self.root / 'backups').iterdir())

    def test_configured_preview_is_in_encrypted_config_and_images(self):
        root = self.make_root()
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stderr)
        backup = self.backup_dir()
        with tarfile.open(backup / 'config.tar.gz.age', 'r:gz') as stream:
            names = {member.name for member in stream}
        for name in PREVIEW_FILES:
            self.assertIn(name, names)
        self.assertIn('.env.vps', names)
        images = (backup / 'images.txt').read_text().splitlines()
        self.assertIn(f'vault-chat/preview:{PREVIEW_TAG}', images)
        self.assertIn('vault-chat/auth:v1', images)
        trace = self.trace.read_text()
        self.assertIn('pause deadbeef', trace)
        self.assertIn('unpause deadbeef', trace)
        pause = next(line for line in trace.splitlines() if 'ps --status running' in line)
        self.assertNotIn('media-preview', pause)
        self.assertNotIn('super-secret-db-value', result.stdout + result.stderr)

    def test_unconfigured_preview_files_are_not_backed_up(self):
        self.make_root(preview=False, overlays=True)
        self.images_file.write_text('vault-chat/auth:v1\n')
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.backup_dir() / 'config.tar.gz.age', 'r:gz') as stream:
            names = {member.name for member in stream}
        self.assertNotIn('.env.preview', names)
        self.assertNotIn('deployments/docker-compose.preview.yml', names)
        self.assertNotIn('deployments/docker-compose.preview-media.yml', names)

    def test_malformed_preview_fails_before_pausing_without_printing_secret(self):
        self.make_root(preview_text=PREVIEW_CONFIG + 'TOKEN=super-secret-preview-value\n')
        result = self.run_backup()
        self.assertNotEqual(result.returncode, 0)
        output = result.stdout + result.stderr
        self.assertNotIn('super-secret-preview-value', output)
        trace = self.trace.read_text() if self.trace.exists() else ''
        self.assertNotIn('pause', trace)
        self.assertNotIn('pg_dump', trace)
        self.assertFalse((self.root / 'backups').exists())

    def test_missing_preview_overlay_fails_before_pausing(self):
        self.make_root()
        (self.root / 'deployments/docker-compose.preview-media.yml').unlink()
        result = self.run_backup()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('docker-compose.preview-media.yml', result.stderr)
        trace = self.trace.read_text() if self.trace.exists() else ''
        self.assertNotIn('pause', trace)
        self.assertFalse(list((self.root / 'backups').glob('*/COMPLETE')) if
                         (self.root / 'backups').exists() else [])

    def test_missing_preview_image_in_compose_listing_fails_closed(self):
        self.make_root()
        self.images_file.write_text('vault-chat/auth:v1\n')
        result = self.run_backup()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('preview worker image is missing', result.stderr)
        self.assertFalse(list((self.root / 'backups').glob('*/COMPLETE')))

    def test_cluster_images_include_verified_preview_worker_tag(self):
        self.make_root(cluster=True)
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stderr)
        images = (self.backup_dir() / 'images.txt').read_text().splitlines()
        self.assertIn(f'vault-chat/preview:{PREVIEW_TAG}', images)
        self.assertIn('vault-chat/auth:v1', images)
        with tarfile.open(self.backup_dir() / 'config.tar.gz.age', 'r:gz') as stream:
            names = {member.name for member in stream}
        self.assertIn('.env.preview', names)
        self.assertIn('deployments/docker-compose.preview.yml', names)
        self.assertIn('deployments/docker-compose.preview-media.yml', names)
        trace = self.trace.read_text()
        self.assertIn('tasks pause', trace)
        self.assertIn('tasks resume', trace)

    def test_cluster_preview_listing_failure_fails_closed(self):
        self.make_root(cluster=True)
        self.env['PREVIEW_LISTING_FAIL'] = '1'
        result = self.run_backup()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Cannot list configured preview worker images', result.stderr)
        self.assertFalse(list((self.root / 'backups').glob('*/COMPLETE')))

    def test_cluster_unexpected_preview_image_fails_closed(self):
        self.make_root(cluster=True)
        self.env['PREVIEW_IMAGES'] = 'vault-chat/preview:other\n'
        result = self.run_backup()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('does not match PREVIEW_IMAGE_TAG', result.stderr)
        self.assertFalse(list((self.root / 'backups').glob('*/COMPLETE')))


class RestorePreviewTests(unittest.TestCase):
    def make_restore_fixture(self, *, images=None, cluster_images=None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        root = base / 'vault'
        root.mkdir()
        backup = base / 'backup'
        helpers = root / 'scripts/vps'
        helpers.mkdir(parents=True)
        for name in ('archive.py', 'preview.py'):
            (helpers / name).write_bytes((ROOT / 'scripts/vps' / name).read_bytes())
        (helpers / 'cluster.py').write_text(
            "import os, sys\n"
            "with open(os.environ['TRACE'], 'a') as stream:\n"
            "    stream.write('cluster.py ' + ' '.join(sys.argv[1:]) + '\\n')\n"
            "if sys.argv[1:2] in (['check-images'], ['check-preview-image'], ['check-restore'], ['load-backup']):\n"
            "    sys.exit(0)\n"
            "sys.exit(1)\n"
        )
        entries = {
            '.env.vps': b'VAULT_IMAGE_TAG=v1\n',
            '.env.preview': PREVIEW_CONFIG.encode(),
            'deployments/docker-compose.preview.yml': b'services: {}\n',
            'deployments/docker-compose.preview-media.yml': b'services: {}\n',
            'secrets/auth_jwt_private.pem': b'synthetic-private\n',
            'secrets/auth_jwt_public.pem': b'synthetic-public\n',
            'secrets/tls/placeholder': b'x\n',
        }
        if images is None:
            images = f'vault-chat/gateway:v1\nvault-chat/preview:{PREVIEW_TAG}\n'
        write_backup(backup, entries, images=images)
        bindir = base / 'bin'
        bindir.mkdir()
        (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
        (bindir / 'chown').write_text('#!/bin/sh\nexit 0\n')
        real_chmod = shutil.which('chmod')
        (bindir / 'chmod').write_text(
            f'#!/bin/sh\nprintf "chmod %s\\n" "$*" >> "$TRACE"\nexec {real_chmod} "$@"\n'
        )
        if cluster_images is None:
            cluster_images = (
                'docker.io/vault-chat/auth:v1\n'
                f'docker.io/vault-chat/preview:{PREVIEW_TAG}\n'
            )
        (bindir / 'k3s').write_text(
            '#!/bin/sh\n'
            'printf "k3s %s\\n" "$*" >> "$TRACE"\n'
            'case "$*" in\n'
            '  "ctr -n k8s.io images ls -q") printf "%s\\n" "$CLUSTER_IMAGES";;\n'
            '  *) exit 1;;\n'
            'esac\n'
        )
        for script in bindir.iterdir():
            script.chmod(0o700)
        trace = base / 'trace'
        env = dict(
            os.environ,
            VAULT_ROOT=str(root),
            VAULT_PROJECT='vault-chat',
            VAULT_RESTORE_CLUSTER='1',
            TRACE=str(trace),
            CLUSTER_IMAGES=cluster_images,
            PATH=f'{bindir}:{os.environ["PATH"]}',
        )
        env.pop('VAULT_LOCK_HELD', None)
        return root, backup, env, trace

    def run_restore(self, backup, env):
        return subprocess.run(
            ['sh', str(ROOT / 'scripts/vps/restore.sh'), str(backup)],
            env=env, capture_output=True, text=True, timeout=30,
        )

    def test_restore_refuses_existing_preview_symlink(self):
        root, backup, env, _ = self.make_restore_fixture()
        link = root / '.env.preview'
        link.symlink_to(root / 'missing-target')
        result = self.run_restore(backup, env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('.env.preview', result.stderr)
        self.assertTrue(link.is_symlink())
        self.assertFalse((root / '.env.vps').exists())

    def test_restore_rejects_dangling_monitoring_and_rpc_config(self):
        for name in ('.env.monitoring', '.env.rpc'):
            with self.subTest(name=name):
                root, backup, env, _ = self.make_restore_fixture()
                link = root / name
                link.symlink_to(root / 'missing-target')
                result = self.run_restore(backup, env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
                self.assertTrue(link.is_symlink())
                self.assertFalse((root / '.env.vps').exists())

    def test_restore_preflights_cluster_preview_and_chmods_it(self):
        root, backup, env, trace = self.make_restore_fixture()
        result = self.run_restore(backup, env)
        self.assertEqual(result.returncode, 0, result.stderr)
        preview = root / '.env.preview'
        self.assertEqual(preview.read_text(), PREVIEW_CONFIG)
        self.assertEqual(preview.stat().st_mode & 0o777, 0o600)
        events = trace.read_text()
        self.assertIn(f'chmod 600 {preview}', events)
        self.assertIn(f'cluster.py check-restore {backup}/config.tar.gz', events)
        self.assertLess(events.index('cluster.py check-restore'), events.index('cluster.py check-images'))
        self.assertIn('cluster.py check-images v1', events)
        self.assertIn(f'cluster.py check-preview-image {PREVIEW_TAG}', events)
        self.assertIn(f'cluster.py load-backup {backup}', events)
        self.assertIn('k3s ctr -n k8s.io images ls -q', events)
        self.assertNotIn('pull', events)

    def test_restore_rejects_missing_preview_tag_in_images_manifest(self):
        root, backup, env, trace = self.make_restore_fixture(images='vault-chat/gateway:v1\n')
        result = self.run_restore(backup, env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing from images.txt', result.stderr)
        self.assertFalse((root / '.env.vps').exists())
        self.assertFalse((root / '.env.preview').exists())
        events = trace.read_text() if trace.exists() else ''
        self.assertFalse(any('load-backup' in line for line in events.splitlines()))

    def test_restore_rejects_missing_cluster_preview_image_without_pulling(self):
        root, backup, env, trace = self.make_restore_fixture(
            cluster_images='docker.io/vault-chat/auth:v1\n'
        )
        result = self.run_restore(backup, env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing from the cluster', result.stderr)
        self.assertFalse((root / '.env.vps').exists())
        events = trace.read_text()
        self.assertIn('k3s ctr -n k8s.io images ls -q', events)
        self.assertNotIn('pull', events)


class MtlsPreviewRotationTests(unittest.TestCase):
    IDENTITIES = ['auth', 'chat', 'media', 'gateway', 'calls', 'preview']

    def run_mtls(self, action, *, preview=True):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / '.env.vps').write_text(
            'PUBLIC_IP=203.0.113.10\nVAULT_IMAGE_TAG=current\n'
        )
        (root / '.env.rpc').write_text('RPC_TLS_MODE=mtls\n')
        (root / 'deployments').mkdir()
        if preview:
            (root / '.env.preview').write_text(PREVIEW_CONFIG)
            (root / 'deployments/docker-compose.preview.yml').write_text('services: {}\n')
            (root / 'deployments/docker-compose.preview-media.yml').write_text(
                'services: {}\n'
            )
        helpers = root / 'scripts/vps'
        helpers.mkdir(parents=True)
        (helpers / 'preview.py').write_bytes((ROOT / 'scripts/vps/preview.py').read_bytes())
        (root / 'scripts/vps.sh').write_text(
            '#!/bin/sh\nprintf "vps.sh %s\\n" "$*" >> "$TRACE"\n'
        )
        (root / 'scripts/vps.sh').chmod(0o700)
        (root / 'scripts/gen-rpc-certs.py').write_text(
            "import os, sys\n"
            "with open(os.environ['TRACE'], 'a') as stream:\n"
            "    stream.write('gen-rpc-certs ' + ' '.join(sys.argv[2:]) + '\\n')\n"
        )
        identities = self.IDENTITIES if preview else self.IDENTITIES[:-1]
        for identity in identities:
            leaf = root / 'secrets/rpc' / identity
            leaf.mkdir(parents=True)
            (leaf / 'tls.crt').write_text(f'notAfter={identity}\n')
        bindir = root / 'bin'
        bindir.mkdir()
        (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
        (bindir / 'docker').write_text(
            '#!/bin/sh\nprintf "docker %s\\n" "$*" >> "$TRACE"\nexit 0\n'
        )
        (bindir / 'openssl').write_text(
            '#!/bin/sh\n'
            '[ "$1 $2 $4 $5" = "x509 -in -noout -enddate" ] && [ -r "$3" ] || exit 1\n'
            'cat "$3"\n'
        )
        for script in bindir.iterdir():
            script.chmod(0o700)
        trace = root / 'trace'
        env = dict(
            os.environ,
            VAULT_ROOT=str(root),
            VAULT_PROJECT='vault-chat',
            TRACE=str(trace),
            PATH=f'{bindir}:{os.environ["PATH"]}',
        )
        env.pop('VAULT_LOCK_HELD', None)
        result = subprocess.run(
            ['sh', str(ROOT / 'scripts/vps/mtls.sh'), action],
            env=env, capture_output=True, text=True, timeout=30,
        )
        return result, trace.read_text() if trace.exists() else ''

    def test_status_reports_preview_leaf_only_when_opted_in(self):
        result, _ = self.run_mtls('status', preview=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('preview: notAfter=preview', result.stdout.splitlines())
        result, _ = self.run_mtls('status', preview=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('preview:', result.stdout)

    def test_rotation_stops_and_recreates_opted_in_preview_workers(self):
        result, trace = self.run_mtls('rotate', preview=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = trace.splitlines()
        stop = next(i for i, line in enumerate(lines)
                    if line.startswith('docker compose ') and ' stop ' in line)
        rotate = next(i for i, line in enumerate(lines)
                      if line.startswith('gen-rpc-certs --rotate'))
        up = next(i for i, line in enumerate(lines)
                  if line.startswith('docker compose ')
                  and ' up -d --no-build --force-recreate --wait ' in line)
        self.assertLess(stop, rotate)
        self.assertLess(rotate, up)
        for worker in ('media-preview-1', 'media-preview-2'):
            self.assertIn(worker, lines[stop].split())
            self.assertIn(worker, lines[up].split())

    def test_rotation_does_not_touch_preview_without_opt_in(self):
        result, trace = self.run_mtls('rotate', preview=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('media-preview', trace)


if __name__ == '__main__':
    unittest.main()
