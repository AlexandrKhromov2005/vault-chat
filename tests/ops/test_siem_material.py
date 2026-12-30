"""Unit tests for the manual single-VPS SIEM operator material helper.

All fixtures are synthetic temporary directories. No Kubernetes, network or
real deployment is used.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('siem_material', ROOT / 'scripts/vps/siem_material.py')
siem_material = importlib.util.module_from_spec(spec)
spec.loader.exec_module(siem_material)


@unittest.skipUnless(shutil.which('htpasswd'), 'real htpasswd required for bcrypt acceptance')
class MaterialTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='siem-material-test-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.base.chmod(0o700)
        self.root = self.base / 'operator'

    def prepare(self, root=None):
        return siem_material.prepare_material(self.root if root is None else root)

    def assert_no_staging_leftovers(self):
        leftovers = [path for path in self.base.iterdir() if path.name.startswith('.siem-material-')]
        self.assertEqual(leftovers, [])

    def test_private_complete_set_is_preserved_idempotently(self):
        first = self.prepare()
        self.assertEqual(set(os.listdir(self.root)), set(siem_material.FILES))
        root_stat = self.root.stat()
        self.assertEqual(stat.S_IMODE(root_stat.st_mode), 0o700)
        self.assertEqual(root_stat.st_uid, os.geteuid())

        snapshot = {}
        for name in siem_material.FILES:
            path = self.root / name
            stat_result = os.lstat(path)
            self.assertTrue(stat.S_ISREG(stat_result.st_mode), name)
            self.assertFalse(path.is_symlink(), name)
            self.assertEqual(stat_result.st_nlink, 1, name)
            self.assertEqual(stat.S_IMODE(stat_result.st_mode), 0o600, name)
            self.assertEqual(stat_result.st_uid, os.geteuid(), name)
            snapshot[name] = (path.read_bytes(), stat_result.st_mtime_ns)

        second = self.prepare()
        self.assertEqual(first, second)
        for name, (content, mtime) in snapshot.items():
            path = self.root / name
            self.assertEqual(path.read_bytes(), content, name)
            self.assertEqual(path.stat().st_mtime_ns, mtime, name)
        self.assert_no_staging_leftovers()

    def test_tls_material_matches_reviewed_names_sans_ekus_and_trust(self):
        self.prepare()
        for name in ('ca.key', 'node.key', 'admin.key'):
            text = (self.root / name).read_text()
            self.assertTrue(text.startswith('-----BEGIN PRIVATE KEY-----\n'), name)
            self.assertNotIn('BEGIN RSA PRIVATE KEY', text, name)

        ca = self.root / 'ca.crt'
        node = self.root / 'node.crt'
        admin = self.root / 'admin.crt'
        for leaf, purpose in ((node, 'sslserver'), (admin, 'sslclient')):
            subprocess.run(
                ['openssl', 'verify', '-CAfile', str(ca), '-purpose', purpose, str(leaf)],
                check=True, capture_output=True, text=True,
            )

        node_subject = subprocess.check_output(
            ['openssl', 'x509', '-in', str(node), '-noout', '-subject', '-nameopt', 'RFC2253'],
            text=True,
        ).strip().replace(' ', '')
        self.assertEqual(node_subject, 'subject=CN=vault-siem-node')
        admin_subject = subprocess.check_output(
            ['openssl', 'x509', '-in', str(admin), '-noout', '-subject', '-nameopt', 'RFC2253'],
            text=True,
        ).strip().replace(' ', '')
        self.assertEqual(admin_subject, 'subject=CN=vault-siem-admin')

        node_san = subprocess.check_output(
            ['openssl', 'x509', '-in', str(node), '-noout', '-ext', 'subjectAltName'],
            text=True,
        )
        self.assertIn('DNS:localhost', node_san)
        self.assertIn('DNS:opensearch.vault-siem.svc.cluster.local', node_san)
        self.assertIn('IP Address:127.0.0.1', node_san)
        admin_san = subprocess.run(
            ['openssl', 'x509', '-in', str(admin), '-noout', '-ext', 'subjectAltName'],
            capture_output=True, text=True,
        )
        self.assertNotIn('DNS:', admin_san.stdout)
        self.assertNotIn('IP Address:', admin_san.stdout)

        node_eku = subprocess.check_output(
            ['openssl', 'x509', '-in', str(node), '-noout', '-ext', 'extendedKeyUsage'],
            text=True,
        )
        self.assertTrue('serverAuth' in node_eku or 'TLS Web Server Authentication' in node_eku)
        self.assertTrue('clientAuth' in node_eku or 'TLS Web Client Authentication' in node_eku)
        admin_eku = subprocess.check_output(
            ['openssl', 'x509', '-in', str(admin), '-noout', '-ext', 'extendedKeyUsage'],
            text=True,
        )
        self.assertTrue('clientAuth' in admin_eku or 'TLS Web Client Authentication' in admin_eku)
        self.assertNotIn('serverAuth', admin_eku)
        self.assertNotIn('TLS Web Server Authentication', admin_eku)
        admin_server_verify = subprocess.run(
            ['openssl', 'verify', '-CAfile', str(ca), '-purpose', 'sslserver', str(admin)],
            capture_output=True, text=True,
        )
        self.assertNotEqual(admin_server_verify.returncode, 0)

        public_keys = []
        for key_name, cert_path in (
            ('ca.key', ca),
            ('node.key', node),
            ('admin.key', admin),
        ):
            key_public = subprocess.check_output(
                ['openssl', 'pkey', '-in', str(self.root / key_name), '-pubout'],
                text=True,
            ).strip()
            cert_public = subprocess.check_output(
                ['openssl', 'x509', '-in', str(cert_path), '-noout', '-pubkey'],
                text=True,
            ).strip()
            self.assertEqual(key_public, cert_public)
            public_keys.append(key_public)
        self.assertEqual(len(set(public_keys)), 3)

    def test_secret_mappings_are_separate_and_writer_is_explicit(self):
        mappings = self.prepare()
        self.assertEqual(
            set(mappings),
            {siem_material.SECRET_NODE_TLS, siem_material.SECRET_COLLECTOR_CA},
        )
        node_mapping = mappings[siem_material.SECRET_NODE_TLS]
        ca_mapping = mappings[siem_material.SECRET_COLLECTOR_CA]
        self.assertEqual(set(node_mapping), {'ca.crt', 'node.crt', 'node.key'})
        self.assertEqual(set(ca_mapping), {'ca.crt'})
        self.assertEqual(node_mapping['ca.crt'], ca_mapping['ca.crt'])
        self.assertNotIn('PRIVATE KEY', ca_mapping['ca.crt'])
        self.assertEqual(node_mapping['ca.crt'], (self.root / 'ca.crt').read_text())
        self.assertEqual(node_mapping['node.crt'], (self.root / 'node.crt').read_text())
        self.assertEqual(node_mapping['node.key'], (self.root / 'node.key').read_text())

        ca_private = (self.root / 'ca.key').read_text()
        admin_private = (self.root / 'admin.key').read_text()
        admin_cert = (self.root / 'admin.crt').read_text()
        for values in mappings.values():
            for value in values.values():
                self.assertNotIn(ca_private, value)
                self.assertNotIn(admin_private, value)
                self.assertNotEqual(value, admin_cert)

        credentials = json.loads((self.root / 'credentials.json').read_text())
        writer = siem_material.writer_credential_mapping(self.root)
        self.assertEqual(set(writer), {siem_material.SECRET_WRITER})
        self.assertEqual(set(writer[siem_material.SECRET_WRITER]), {'username', 'password'})
        self.assertEqual(writer[siem_material.SECRET_WRITER], credentials['writer'])
        writer_text = json.dumps(writer)
        self.assertNotIn(credentials['analyst']['username'], writer_text)
        self.assertNotIn(credentials['analyst']['password'], writer_text)
        self.assertNotIn(siem_material.SECRET_WRITER, siem_material.secret_mappings(self.root))
        with_writer = siem_material.secret_mappings(self.root, include_writer=True)
        self.assertIn(siem_material.SECRET_WRITER, with_writer)
        self.assertEqual(with_writer[siem_material.SECRET_WRITER], credentials['writer'])

    def test_random_nondefault_identities_and_reviewed_role_mapping(self):
        self.prepare()
        credentials = json.loads((self.root / 'credentials.json').read_text())
        writer = credentials['writer']
        analyst = credentials['analyst']
        self.assertNotEqual(writer['username'], analyst['username'])
        self.assertNotEqual(writer['password'], analyst['password'])
        for label, entry in (('writer', writer), ('analyst', analyst)):
            with self.subTest(identity=label):
                self.assertNotIn(entry['username'].casefold(), {'writer', 'analyst', 'admin'})
                self.assertRegex(entry['username'], r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
                self.assertGreaterEqual(len(entry['password']), 32)
                self.assertRegex(entry['password'], r'^[A-Za-z0-9_-]+$')

        internal_users = (self.root / 'internal_users.yml').read_text()
        roles_mapping = (self.root / 'roles_mapping.yml').read_text()
        for entry in (writer, analyst):
            self.assertNotIn(entry['password'], internal_users)
            self.assertNotIn(entry['password'], roles_mapping)
        self.assertIn(writer['username'], internal_users)
        self.assertIn(analyst['username'], internal_users)
        self.assertNotRegex(internal_users, r'(?m)^(?:writer|analyst|admin):')
        hashes = re.findall(
            r'^  hash: "(\$2[aby]\$12\$[./A-Za-z0-9]{53})"$',
            internal_users,
            re.M,
        )
        self.assertEqual(len(hashes), 2)
        self.assertNotEqual(hashes[0], hashes[1])

        reviewed_roles = []
        for line in (ROOT / 'deployments/siem/roles.yml').read_text().splitlines():
            match = re.fullmatch(r'([a-z0-9_]+):', line)
            if match and match.group(1) != '_meta':
                reviewed_roles.append(match.group(1))
        self.assertEqual(set(reviewed_roles), {'vault_siem_writer', 'vault_siem_analyst'})
        for role in reviewed_roles:
            self.assertIn(role + ':', roles_mapping)
        self.assertIn(writer['username'], roles_mapping)
        self.assertIn(analyst['username'], roles_mapping)
        self.assertNotRegex(roles_mapping, r'(?m)^(?:writer|analyst|admin):')

    def test_new_installations_get_unique_identities_and_keys(self):
        second_root = self.base / 'operator-two'
        self.prepare(self.root)
        self.prepare(second_root)
        first = json.loads((self.root / 'credentials.json').read_text())
        second = json.loads((second_root / 'credentials.json').read_text())
        for label in ('writer', 'analyst'):
            self.assertNotEqual(first[label]['username'], second[label]['username'])
            self.assertNotEqual(first[label]['password'], second[label]['password'])
        for name in ('ca.key', 'node.key', 'admin.key', 'node.crt', 'admin.crt'):
            self.assertNotEqual((self.root / name).read_bytes(), (second_root / name).read_bytes())

    def test_partial_or_mismatched_material_is_rejected_without_rotation(self):
        self.prepare()
        before = {name: (self.root / name).read_bytes() for name in siem_material.FILES}
        (self.root / 'admin.crt').unlink()
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse((self.root / 'admin.crt').exists())
        for name in siem_material.FILES:
            if name != 'admin.crt':
                self.assertEqual((self.root / name).read_bytes(), before[name])

        mismatch_root = self.base / 'operator-mismatch'
        self.prepare(mismatch_root)
        node_key_path = mismatch_root / 'node.key'
        admin_key = (mismatch_root / 'admin.key').read_text()
        node_key_path.write_text(admin_key)
        node_key_path.chmod(0o600)
        with self.assertRaises(ValueError):
            self.prepare(mismatch_root)
        self.assertEqual(node_key_path.read_text(), admin_key)

        cert_root = self.base / 'operator-cert-mismatch'
        self.prepare(cert_root)
        (cert_root / 'node.crt').write_text((cert_root / 'admin.crt').read_text())
        (cert_root / 'node.crt').chmod(0o600)
        with self.assertRaises(ValueError):
            self.prepare(cert_root)

        extra_root = self.base / 'operator-extra'
        self.prepare(extra_root)
        (extra_root / 'unexpected').write_text('x')
        with self.assertRaises(ValueError):
            self.prepare(extra_root)

    def test_credential_hash_mismatch_fails_closed(self):
        self.prepare()
        path = self.root / 'credentials.json'
        credentials = json.loads(path.read_text())
        credentials['writer']['password'] = secrets.token_urlsafe(32)
        path.write_text(json.dumps(credentials))
        with self.assertRaisesRegex(ValueError, 'bcrypt hashes'):
            siem_material.validate_material(self.root)
        self.assertEqual(json.loads(path.read_text()), credentials)

    def test_symlink_ancestor_rejected(self):
        real = self.base / 'real'
        real.mkdir(mode=0o700)
        nested = real / 'nested'
        nested.mkdir(mode=0o700)
        link = self.base / 'alias'
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.prepare(link / 'nested' / 'operator')

    def test_symlink_hardlink_and_group_writable_parent_are_rejected(self):
        real_root = self.base / 'real-root'
        real_root.mkdir(mode=0o700)
        link_root = self.base / 'link-root'
        link_root.symlink_to(real_root)
        with self.assertRaises(ValueError):
            self.prepare(link_root)
        self.assertEqual(os.listdir(real_root), [])

        self.prepare()
        outside = self.base / 'outside-ca'
        outside.write_text((self.root / 'ca.crt').read_text())
        outside.chmod(0o600)
        (self.root / 'ca.crt').unlink()
        (self.root / 'ca.crt').symlink_to(outside)
        with self.assertRaises(ValueError):
            self.prepare()

        hardlink_root = self.base / 'hardlink-root'
        self.prepare(hardlink_root)
        hardlink = self.base / 'ca-hardlink'
        os.link(hardlink_root / 'ca.crt', hardlink)
        with self.assertRaises(ValueError):
            siem_material.validate_material(hardlink_root)
        hardlink.unlink()

        shared = self.base / 'shared'
        shared.mkdir()
        shared.chmod(0o770)
        with self.assertRaises(ValueError):
            self.prepare(shared / 'siem')
        self.assertFalse((shared / 'siem').exists())

        bad_root = self.base / 'bad-mode'
        bad_root.mkdir()
        bad_root.chmod(0o755)
        with self.assertRaises(ValueError):
            self.prepare(bad_root)

    def test_failed_initial_publish_leaves_no_partial_root(self):
        with mock.patch.object(
            siem_material,
            'bcrypt_hash',
            side_effect=ValueError('simulated failure'),
        ):
            with self.assertRaises(ValueError):
                self.prepare()
        self.assertFalse(self.root.exists())
        self.assert_no_staging_leftovers()

    def test_bcrypt_helper_uses_htpasswd_stdin_cost12_without_password_in_argv(self):
        password = secrets.token_urlsafe(32)
        completed = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout='siem_user:$2y$12$' + ('a' * 53) + '\n',
            stderr='',
        )
        with mock.patch.object(siem_material.shutil, 'which', return_value='/usr/bin/htpasswd'), \
                mock.patch.object(siem_material.subprocess, 'run', return_value=completed) as run:
            result = siem_material.bcrypt_hash('siem_user', password)
        self.assertEqual(result, '$2y$12$' + ('a' * 53))
        command = run.call_args.args[0]
        self.assertEqual(command[1:], ['-nBi', '-C', '12', 'siem_user'])
        self.assertEqual(run.call_args.kwargs['input'], password + '\n')
        self.assertNotIn(password, ' '.join(command))


if __name__ == '__main__':
    unittest.main()
