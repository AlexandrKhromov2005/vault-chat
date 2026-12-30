"""The dedicated NATS route certificate helper fails closed and isolates keys."""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    'nats_route_certs', ROOT / 'scripts/vps/nats_route_certs.py')
certs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(certs)


def snapshot(root):
    return {
        path.relative_to(root).as_posix(): (path.read_bytes(), path.lstat().st_mode & 0o777)
        for path in sorted(root.rglob('*')) if path.is_file()
    }


class RouteCertificates(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.parent = Path(self.temporary.name)
        self.root = self.parent / 'nats-routes'

    def fresh(self):
        if os.path.lexists(self.root):
            if self.root.is_symlink():
                self.root.unlink()
            else:
                shutil.rmtree(self.root)
        certs.ensure(self.root)
        return self.root

    def reissue_leaf(self, broker, *, san=None, eku='serverAuth,clientAuth', key=None):
        fqdn = certs.ROUTE_SANS[broker] if san is None else san
        leaf = self.root / 'peers' / broker
        with tempfile.TemporaryDirectory(dir=self.parent) as scratch_name:
            scratch = Path(scratch_name)
            extensions = scratch / 'extensions.cnf'
            extensions.write_text(
                'basicConstraints=critical,CA:FALSE\n'
                'keyUsage=critical,digitalSignature\n'
                + (f'extendedKeyUsage={eku}\n' if eku else '')
                + f'subjectAltName=DNS:{fqdn}\n'
            )
            request = scratch / 'request.csr'
            if key is None:
                key = scratch / 'new.key'
                certs._openssl(
                    'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-sha256', '-subj', '/CN=' + fqdn,
                    '-keyout', key, '-out', request,
                )
            else:
                certs._openssl(
                    'req', '-new', '-key', key, '-sha256', '-subj', '/CN=' + fqdn,
                    '-out', request,
                )
            certificate = scratch / 'tls.crt'
            certs._openssl(
                'x509', '-req', '-in', request,
                '-CA', self.root / 'ca' / 'ca.pem',
                '-CAkey', self.root / 'ca' / 'ca.key',
                '-set_serial', '4242', '-days', '30', '-sha256',
                '-extfile', extensions, '-out', certificate,
            )
            (leaf / 'tls.crt').write_bytes(certificate.read_bytes())
            (leaf / 'tls.crt').chmod(0o600)
            if key == scratch / 'new.key':
                (leaf / 'tls.key').write_bytes(key.read_bytes())
            (leaf / 'tls.key').chmod(0o600)

    def new_private_key(self):
        with tempfile.TemporaryDirectory(dir=self.parent) as scratch_name:
            scratch = Path(scratch_name)
            key = scratch / 'key.pem'
            certs._openssl(
                'genpkey', '-algorithm', 'EC',
                '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', key,
            )
            return key.read_bytes()

    def test_generation_is_private_complete_idempotent_and_exposes_only_route_secret_entries(self):
        root = self.fresh()
        files = snapshot(root)
        self.assertEqual(set(files), {
            'ca/ca.key', 'ca/ca.pem',
            'peers/nats-ha-a/ca.pem', 'peers/nats-ha-a/tls.crt', 'peers/nats-ha-a/tls.key',
            'peers/nats-ha-b/ca.pem', 'peers/nats-ha-b/tls.crt', 'peers/nats-ha-b/tls.key',
            'peers/nats-ha-c/ca.pem', 'peers/nats-ha-c/tls.crt', 'peers/nats-ha-c/tls.key',
        })
        for path in (root, root / 'ca', root / 'peers',
                     *(root / 'peers' / broker for broker in certs.BROKERS)):
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
        for name, (_, mode) in files.items():
            self.assertEqual(mode, 0o600, name)

        entries = certs.secret_entries(root)
        self.assertEqual(set(entries), {'route-nats-ha-a', 'route-nats-ha-b', 'route-nats-ha-c'})
        ca_key = (root / 'ca' / 'ca.key').read_text()
        for broker in certs.BROKERS:
            leaf = root / 'peers' / broker
            self.assertEqual(entries['route-' + broker], {
                'ca.pem': (leaf / 'ca.pem').read_text(),
                'tls.crt': (leaf / 'tls.crt').read_text(),
                'tls.key': (leaf / 'tls.key').read_text(),
            })
            self.assertNotIn('ca.key', entries['route-' + broker])
            self.assertNotIn(ca_key, entries['route-' + broker].values())
            san = certs._openssl(
                'x509', '-in', leaf / 'tls.crt', '-noout', '-ext', 'subjectAltName').decode()
            self.assertIn('DNS:' + certs.ROUTE_SANS[broker], san)
            purpose = certs._openssl(
                'x509', '-in', leaf / 'tls.crt', '-noout', '-purpose').decode()
            self.assertRegex(purpose, r'SSL server\s*:\s*Yes')
            self.assertRegex(purpose, r'SSL client\s*:\s*Yes')

        public_keys = {
            broker: certs._public_key_pem(root / 'peers' / broker / 'tls.key')
            for broker in certs.BROKERS
        }
        self.assertEqual(len(set(public_keys.values())), 3)
        self.assertNotIn(certs._public_key_pem(root / 'ca' / 'ca.key'), public_keys.values())

        certs.ensure(root)
        self.assertEqual(files, snapshot(root))

    def test_missing_file_and_partial_set_are_refused_without_changes(self):
        root = self.fresh()
        leaf = root / 'peers' / 'nats-ha-c'
        (leaf / 'tls.key').unlink()
        before = snapshot(root)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'missing|unexpected'):
            certs.verify(root)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'missing|unexpected'):
            certs.ensure(root)
        self.assertFalse((leaf / 'tls.key').exists())
        self.assertEqual(before, snapshot(root))
        self.assertEqual(list(self.parent.glob('.nats-routes-*')), [])

    def test_hostname_is_enforced(self):
        self.fresh()
        self.reissue_leaf('nats-ha-b', san='nats-ha-x-0.nats-ha-peer.vault-chat.svc.cluster.local',
                          key=self.root / 'peers' / 'nats-ha-b' / 'tls.key')
        with self.assertRaisesRegex(certs.RouteCertificateError, 'hostname|SAN'):
            certs.verify(self.root)
        before = snapshot(self.root)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'hostname|SAN'):
            certs.ensure(self.root)
        self.assertEqual(before, snapshot(self.root))

    def test_purpose_requires_both_server_and_client_authentication(self):
        for eku in ('serverAuth', 'clientAuth', None, 'serverAuth,clientAuth,codeSigning'):
            with self.subTest(eku=eku):
                self.fresh()
                self.reissue_leaf('nats-ha-b', eku=eku,
                                  key=self.root / 'peers' / 'nats-ha-b' / 'tls.key')
                with self.assertRaisesRegex(certs.RouteCertificateError, 'extended key usage'):
                    certs.verify(self.root)
                with self.assertRaisesRegex(certs.RouteCertificateError, 'extended key usage'):
                    certs.ensure(self.root)

    def test_key_match_and_distinct_peer_keys_are_enforced(self):
        self.fresh()
        (self.root / 'peers' / 'nats-ha-b' / 'tls.key').write_bytes(self.new_private_key())
        (self.root / 'peers' / 'nats-ha-b' / 'tls.key').chmod(0o600)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'private key does not match'):
            certs.verify(self.root)

        self.fresh()
        shared_key = self.root / 'peers' / 'nats-ha-a' / 'tls.key'
        self.reissue_leaf('nats-ha-b', key=shared_key)
        (self.root / 'peers' / 'nats-ha-b' / 'tls.key').write_bytes(shared_key.read_bytes())
        (self.root / 'peers' / 'nats-ha-b' / 'tls.key').chmod(0o600)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'not distinct'):
            certs.verify(self.root)

    def test_mismatched_ca_and_foreign_certificate_are_refused(self):
        self.fresh()
        other = self.parent / 'other-routes'
        certs.ensure(other)
        leaf = self.root / 'peers' / 'nats-ha-b'
        (leaf / 'ca.pem').write_bytes((other / 'peers' / 'nats-ha-b' / 'ca.pem').read_bytes())
        (leaf / 'ca.pem').chmod(0o600)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'CA bundle differs'):
            certs.verify(self.root)

        self.fresh()
        leaf = self.root / 'peers' / 'nats-ha-b'
        for name in ('tls.crt', 'tls.key'):
            (leaf / name).write_bytes((other / 'peers' / 'nats-ha-b' / name).read_bytes())
            (leaf / name).chmod(0o600)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'not trusted|CA bundle differs'):
            certs.verify(self.root)

    def test_symlinks_and_unsafe_permissions_are_refused(self):
        self.fresh()
        leaf = self.root / 'peers' / 'nats-ha-b'
        target = self.root / 'peers' / 'nats-ha-a' / 'tls.crt'
        (leaf / 'tls.crt').unlink()
        (leaf / 'tls.crt').symlink_to(target)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'symlink'):
            certs.verify(self.root)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'symlink'):
            certs.ensure(self.root)
        self.assertTrue((leaf / 'tls.crt').is_symlink())

        self.fresh()
        link = self.parent / 'routes-link'
        link.symlink_to(self.root)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'symlink'):
            certs.verify(link)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'symlink'):
            certs.ensure(link)
        self.assertTrue(link.is_symlink())

        self.fresh()
        (self.root / 'ca' / 'ca.key').chmod(0o644)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'private'):
            certs.verify(self.root)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'private'):
            certs.ensure(self.root)

        self.fresh()
        self.root.chmod(0o755)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'private'):
            certs.verify(self.root)

    def test_shared_parent_ancestor_symlink_and_hardlink_rejected(self):
        self.fresh()
        self.parent.chmod(0o777)
        try:
            with self.assertRaisesRegex(certs.RouteCertificateError, 'private'):
                certs.ensure(self.root)
        finally:
            self.parent.chmod(0o700)
        private = self.parent / 'private'
        private.mkdir(mode=0o700)
        alias = self.parent / 'alias'
        alias.symlink_to(private, target_is_directory=True)
        with self.assertRaisesRegex(certs.RouteCertificateError, 'symlink'):
            certs.ensure(alias / 'nested' / 'routes')
        key = self.root / 'peers' / 'nats-ha-a' / 'tls.key'
        os.link(key, self.parent / 'hardlink')
        with self.assertRaisesRegex(certs.RouteCertificateError, 'hardlinked'):
            certs.verify(self.root)

    def test_cli_output_has_no_secrets_and_root_stays_private(self):
        script = ROOT / 'scripts/vps/nats_route_certs.py'
        command = [sys.executable, str(script), str(self.root)]
        first = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(first.returncode, 0, first.stderr)
        combined = first.stdout + first.stderr
        self.assertNotIn('PRIVATE KEY', combined)
        self.assertNotIn((self.root / 'ca' / 'ca.key').read_text(), combined)
        for broker in certs.BROKERS:
            self.assertNotIn((self.root / 'peers' / broker / 'tls.key').read_text(), combined)
        self.assertIn('route-nats-ha-a', first.stdout)
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.root / 'ca' / 'ca.key').stat().st_mode & 0o777, 0o600)

        second = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn('preserved', second.stdout)
        self.assertNotIn('PRIVATE KEY', second.stdout + second.stderr)
        check = subprocess.run(command + ['--check'], capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertNotIn('PRIVATE KEY', check.stdout + check.stderr)

    def test_helper_is_not_invoked_by_automatic_vps_scripts(self):
        for path in [ROOT / 'scripts/vps.sh', *(ROOT / 'scripts/vps').glob('*')]:
            if not path.is_file() or path.name == 'nats_route_certs.py':
                continue
            text = path.read_text()
            if path.name == 'nats_profile.py':
                # The profile may read only a previously generated and
                # verified leaf Secret mapping. Never issue or rotate.
                import ast
                tree = ast.parse(text)
                attrs = {node.attr for node in ast.walk(tree)
                         if isinstance(node, ast.Attribute)
                         and isinstance(node.value, ast.Name)
                         and node.value.id == 'nats_route_certs'}
                self.assertEqual(attrs, {'secret_entries'})
                self.assertNotIn('nats_route_certs.py', text)
            else:
                self.assertNotIn('nats_route_certs', text, path.name)


if __name__ == '__main__':
    unittest.main()
