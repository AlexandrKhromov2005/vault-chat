"""Regression checks for data preservation and untrusted backup archives."""
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('archive', ROOT / 'scripts/vps/archive.py')
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)


class BackupValidation(unittest.TestCase):
    def make_backup(self, root, path='.env.vps', link=False):
        for name in archive.FILES:
            (root / name).write_bytes(b'dump')
        for name in ['config.tar.gz', 'media-objects.tar.gz']:
            with tarfile.open(root / name, 'w:gz') as stream:
                member = tarfile.TarInfo(path if name.startswith('config') else 'object')
                if link:
                    member.type = tarfile.SYMTYPE
                    member.linkname = '/etc/shadow'
                    stream.addfile(member)
                else:
                    member.size = 1
                    stream.addfile(member, io.BytesIO(b'x'))
        (root / 'SHA256SUMS').write_text(''.join(
            hashlib.sha256((root / n).read_bytes()).hexdigest() + '  ' + n + '\n' for n in sorted(archive.FILES)))
        (root / 'COMPLETE').write_text('1\n')

    def test_valid_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_backup(root)
            archive.verify(root)

    def test_corruption_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_backup(root)
            (root / 'auth.dump').write_bytes(b'corrupted')
            with self.assertRaisesRegex(ValueError, 'Checksum mismatch'):
                archive.verify(root)

    def test_traversal_links_and_unexpected_config_rejected(self):
        for path, link in [('../etc/shadow', False), ('/etc/shadow', False), ('.env.vps', True), ('scripts/vps.sh', False)]:
            with self.subTest(path=path, link=link), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.make_backup(root, path, link)
                with self.assertRaises(ValueError):
                    archive.verify(root)

    def test_decryption_keeps_every_dump_of_the_backup(self):
        """The Calls dump used to be verified and then left out of the restore."""
        for dumps in ({'calls.dump'}, set()):
            with self.subTest(dumps=dumps), tempfile.TemporaryDirectory() as directory:
                root, target = Path(directory) / 'backup', Path(directory) / 'plain'
                root.mkdir()
                target.mkdir()
                self.make_backup(root)
                names = archive.FILES - {'images.txt'} | dumps
                for name in names:
                    if name in dumps:
                        (root / name).write_bytes(b'calls')
                    (root / name).rename(root / (name + '.age'))
                files = [name + '.age' for name in names] + ['images.txt']
                (root / 'SHA256SUMS').write_text(''.join(
                    hashlib.sha256((root / n).read_bytes()).hexdigest() + '  ' + n + '\n' for n in sorted(files)))
                (root / 'COMPLETE').write_text('2\n')

                def copy(command, check):
                    Path(command[command.index('--output') + 1]).write_bytes(Path(command[-1]).read_bytes())
                with mock.patch.object(archive.subprocess, 'run', side_effect=copy):
                    archive.decrypt(root, target, 'identity')
                self.assertEqual({path.name for path in target.glob('*.dump')},
                                 {'auth.dump', 'chat.dump', 'media.dump'} | dumps)


class BackupFailure(unittest.TestCase):
    def test_failed_dump_unpauses_services_and_never_marks_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bindir = root / 'bin'
            bindir.mkdir()
            trace = root / 'trace'
            helpers = root / 'scripts/vps'
            helpers.mkdir(parents=True)
            for name in ('encrypted_backup.py', 'backup_config.py'):
                (helpers / name).write_bytes((ROOT / 'scripts/vps' / name).read_bytes())
            config = root / 'rclone.conf'
            config.write_text('[backup]\ntype = s3\nendpoint = https://backup.example.com\n')
            config.chmod(0o600)
            (root / '.env.vps').write_text(f'BACKUP_AGE_RECIPIENT=fake\nBACKUP_REMOTE=backup:vault\nBACKUP_RCLONE_CONFIG={config}\n')
            (bindir / 'rclone').write_text('#!/bin/sh\nexit 0\n')
            (bindir / 'age').write_text('#!/bin/sh\nif [ "$#" = 4 ]; then cat > "$4"; else cat; fi\n')
            (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
            (bindir / 'docker').write_text("""#!/bin/sh
case "$*" in
    *'ps --status running'*) echo "$*" > "$TRACE.paused"; echo deadbeef;;
    'pause deadbeef'|'unpause deadbeef') echo "$*" >> "$TRACE";;
    *pg_dump*) exit 42;;
    *) exit 1;;
esac
""")
            for script in bindir.iterdir():
                script.chmod(0o700)
            env = dict(os.environ, VAULT_ROOT=directory, VAULT_BACKUP_ROOT=str(root / 'backups'),
                       TRACE=str(trace), PATH=str(bindir) + ':' + os.environ['PATH'])
            env.pop('VAULT_LOCK_HELD', None)
            result = subprocess.run(['sh', str(ROOT / 'scripts/vps/backup.sh')], env=env, capture_output=True)
            self.assertEqual(result.returncode, 42, result.stderr)
            self.assertEqual(trace.read_text().splitlines(), ['pause deadbeef', 'unpause deadbeef'])
            self.assertEqual(list((root / 'backups').glob('*/COMPLETE')), [])
            # Every writer is paused for a consistent dump, both replicas too.
            paused = (root / 'trace.paused').read_text().split()
            for service in ('auth', 'chat', 'media', 'gateway', 'gateway-2', 'calls', 'minio'):
                self.assertIn(service, paused)


class RestoreProtection(unittest.TestCase):
    def test_existing_volume_without_labels_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bindir = root / 'bin'
            bindir.mkdir()
            (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
            (bindir / 'docker').write_text("""#!/bin/sh
case "$*" in
    'volume ls'*) exit 0;;
    'volume inspect vault-chat_pgdata') exit 0;;
    *) exit 42;;
esac
""")
            for script in bindir.iterdir():
                script.chmod(0o700)
            env = dict(os.environ, VAULT_ROOT=directory, VAULT_PROJECT='vault-chat',
                       PATH=str(bindir) + ':' + os.environ['PATH'])
            env.pop('VAULT_LOCK_HELD', None)
            result = subprocess.run(['sh', str(ROOT / 'scripts/vps/restore.sh'), directory],
                                    env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('already exists', result.stderr)
            self.assertFalse((root / '.env.vps').exists())


def fake_tools(root, docker, extra=()):
    """A private bin directory with a fake docker and no-op helpers."""
    bindir = root / 'bin'
    bindir.mkdir()
    (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
    (bindir / 'docker').write_text('#!/bin/sh\n' + docker)
    for name in extra:
        (bindir / name).write_text('#!/bin/sh\nexit 0\n')
    for script in bindir.iterdir():
        script.chmod(0o700)
    return bindir


class GatewayReplicas(unittest.TestCase):
    """Two Gateway replicas behind HAProxy (docs/gateway/load-balancer.md)."""

    TLS_DOCKER = """case "$*" in
    'ps -q --filter label=com.docker.compose.project='*) echo id-1;;
    *' ps -q gateway') echo id-1;;
    *' ps -q gateway-2') echo id-2;;
    *' restart gateway') echo 'restart gateway' >> "$TRACE";;
    *' restart gateway-2') echo 'restart gateway-2' >> "$TRACE";;
    'inspect --format {{.State.Health.Status}} id-1') echo 'inspect id-1' >> "$TRACE"; echo "${HEALTH_1:-healthy}";;
    'inspect --format {{.State.Health.Status}} id-2') echo 'inspect id-2' >> "$TRACE"; echo healthy;;
    *) echo "unexpected: $*" >> "$TRACE"; exit 1;;
esac
"""

    def renew(self, health_1):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bindir = fake_tools(root, self.TLS_DOCKER, extra=('install', 'sleep'))
            trace = root / 'trace'
            trace.touch()
            (root / '.env.vps').write_text('PUBLIC_IP=203.0.113.10\n')
            env = dict(os.environ, VAULT_ROOT=directory, TRACE=str(trace), HEALTH_1=health_1,
                       PATH=str(bindir) + ':' + os.environ['PATH'])
            env.pop('VAULT_LOCK_HELD', None)
            env.pop('RENEWED_LINEAGE', None)
            result = subprocess.run(['sh', str(ROOT / 'scripts/vps/tls.sh')], env=env, capture_output=True, text=True)
            return result, trace.read_text().splitlines()

    def test_certificate_renewal_restarts_one_replica_at_a_time(self):
        result, trace = self.renew('healthy')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(trace, ['restart gateway', 'inspect id-1', 'restart gateway-2', 'inspect id-2'])

    def test_renewal_stops_while_the_first_replica_is_unhealthy(self):
        result, trace = self.renew('unhealthy')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('gateway did not become healthy', result.stderr)
        self.assertNotIn('restart gateway-2', trace, 'the second replica must keep serving')

    def test_fresh_preparation_installs_certificate_without_compose_probe_or_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bindir = root / 'bin'
            bindir.mkdir()
            trace = root / 'trace'
            trace.touch()
            (root / '.env.vps').write_text('PUBLIC_IP=203.0.113.10\n')
            (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
            (bindir / 'docker').write_text("""#!/bin/sh
case "$*" in
    'ps -q --filter label=com.docker.compose.project=vault-chat') exit 0;;
    *) echo "unexpected: $*" >> "$TRACE"; exit 1;;
esac
""")
            (bindir / 'install').write_text('#!/bin/sh\necho "install $*" >> "$TRACE"\n')
            for script in bindir.iterdir():
                script.chmod(0o700)
            env = dict(os.environ, VAULT_ROOT=directory, TRACE=str(trace),
                       PATH=str(bindir) + ':' + os.environ['PATH'])
            env.pop('VAULT_LOCK_HELD', None)
            env.pop('RENEWED_LINEAGE', None)
            result = subprocess.run(['sh', str(ROOT / 'scripts/vps/tls.sh')], env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = trace.read_text().splitlines()
            self.assertTrue(any('fullchain.pem' in line and line.startswith('install ') for line in lines), lines)
            self.assertTrue(any('privkey.pem' in line and line.startswith('install ') for line in lines), lines)
            self.assertFalse([line for line in lines
                              if 'compose' in line or 'restart' in line or ' ps ' in line], lines)

    def update(self, healthcheck_exit):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bindir = fake_tools(root, """case "$*" in
    'image inspect '*) exit 0;;
    'run '*'/usr/local/bin/healthcheck vault-chat/gateway:next '*'-proxy-v2-local'*) exit "$HEALTHCHECK_EXIT";;
    *) exit 1;;
esac
""")
            (root / '.env.vps').write_text('PUBLIC_IP=203.0.113.10\nVAULT_IMAGE_TAG=current\n')
            env = dict(os.environ, VAULT_ROOT=directory, HEALTHCHECK_EXIT=str(healthcheck_exit),
                       PATH=str(bindir) + ':' + os.environ['PATH'])
            env.pop('VAULT_LOCK_HELD', None)
            result = subprocess.run(['sh', str(ROOT / 'scripts/vps/update.sh'), 'next'],
                                    env=env, capture_output=True, text=True)
            return result, (root / '.env.vps').read_text()

    def test_update_refuses_a_gateway_image_that_cannot_run_behind_the_balancer(self):
        # 2: an old healthcheck rejects the flags; 0: a probe that reports a
        # closed port as healthy cannot be trusted either.
        for status in (2, 0):
            result, env = self.update(status)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('cannot run behind the load balancer', result.stderr)
            self.assertIn('VAULT_IMAGE_TAG=current', env, 'the image selector is unchanged')

    def test_update_accepts_a_gateway_image_with_the_replica_probe(self):
        result, _ = self.update(1)
        # It goes on to the backup, which this fixture does not provide.
        self.assertNotIn('cannot run behind the load balancer', result.stderr)
        self.assertIn('vps.sh', result.stderr)


class SharedGatewayIdentity(unittest.TestCase):
    """Both Gateway replicas mount the one leaf certificate secrets/rpc/gateway."""

    IDENTITIES = ['auth', 'chat', 'media', 'gateway', 'calls']
    CONTAINERS = 'auth chat media gateway gateway-2 calls'
    OPENSSL = """[ "$1 $2 $4 $5" = 'x509 -in -noout -enddate' ] && [ -r "$3" ] || { echo "Cannot open $3" >&2; exit 1; }
cat "$3"
"""

    def mtls(self, root, action, push=False):
        """Run scripts/vps.sh mtls ACTION on an mTLS deployment in root."""
        identities = self.IDENTITIES + (['nats'] if push else [])
        for identity in identities:
            leaf = root / 'secrets/rpc' / identity
            leaf.mkdir(parents=True)
            (leaf / 'tls.crt').write_text(f'notAfter={identity}\n')
        (root / '.env.vps').write_text('PUBLIC_IP=203.0.113.10\nVAULT_IMAGE_TAG=current\n')
        (root / '.env.rpc').write_text('RPC_TLS_MODE=mtls\n')
        if push:
            (root / '.env.push').write_text('')
        # The backup and the certificate generator are covered elsewhere; here
        # they only record that they ran.
        (root / 'scripts').mkdir()
        (root / 'scripts/vps.sh').write_text('#!/bin/sh\necho "vps.sh $*" >> "$TRACE"\n')
        (root / 'scripts/vps.sh').chmod(0o700)
        (root / 'scripts/gen-rpc-certs.py').write_text(
            "import os, sys\nwith open(os.environ['TRACE'], 'a') as trace:\n"
            "    trace.write('gen-rpc-certs ' + ' '.join(sys.argv[2:]) + '\\n')\n")
        bindir = fake_tools(root, 'echo "docker $*" >> "$TRACE"\n')
        (bindir / 'openssl').write_text('#!/bin/sh\n' + self.OPENSSL)
        (bindir / 'openssl').chmod(0o700)
        trace = root / 'trace'
        trace.touch()
        env = dict(os.environ, VAULT_ROOT=str(root), TRACE=str(trace), PATH=str(bindir) + ':' + os.environ['PATH'])
        env.pop('VAULT_LOCK_HELD', None)
        result = subprocess.run(['sh', str(ROOT / 'scripts/vps/mtls.sh'), action],
                                env=env, capture_output=True, text=True)
        return result, identities, trace.read_text().splitlines()

    def test_status_reads_each_certificate_identity_once(self):
        for push in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                result, identities, _ = self.mtls(Path(directory), 'status', push=push)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), ['mTLS overlay enabled']
                                 + [f'{name}: notAfter={name}' for name in identities])

    def test_rotation_restarts_both_replicas(self):
        with tempfile.TemporaryDirectory() as directory:
            result, _, trace = self.mtls(Path(directory), 'rotate')
            self.assertEqual(result.returncode, 0, result.stderr)
            stop = next(i for i, line in enumerate(trace) if line.endswith(' stop ' + self.CONTAINERS))
            rotate = trace.index('gen-rpc-certs --rotate')
            up = next(i for i, line in enumerate(trace)
                      if line.endswith(' up -d --no-build --force-recreate --wait ' + self.CONTAINERS))
            self.assertLess(stop, rotate)
            self.assertLess(rotate, up)
            for replica in ('gateway', 'gateway-2'):
                self.assertTrue(any(f' exec -T {replica} /usr/local/bin/healthcheck ' in line for line in trace[up:]),
                                f'{replica} is probed after the restart')


if __name__ == '__main__':
    unittest.main()
