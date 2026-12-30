import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from scripts.vps import cnpg_fresh_restore as restore

class FreshRestoreTests(unittest.TestCase):
    def test_hashes_files_by_relative_path(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'objects.tar.gz'
            with tarfile.open(p,'w:gz') as f:
                member=tarfile.TarInfo('./room/object');data=b'synthetic object';member.size=len(data)
                f.addfile(member,io.BytesIO(data))
            expected={'room/object':hashlib.sha256(data).hexdigest()}
            self.assertEqual(restore.tar_hashes(p),expected)
            self.assertEqual(restore.parse_restored_hashes([expected['room/object']+'  ./room/object']),expected)

    def test_duplicate_or_parent_paths_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'objects.tar.gz'
            with tarfile.open(p,'w:gz') as f:
                member=tarfile.TarInfo('../foreign');member.size=1;f.addfile(member,io.BytesIO(b'x'))
            with self.assertRaises(restore.FreshRestoreError):restore.tar_hashes(p)
        with self.assertRaises(restore.FreshRestoreError):
            restore.parse_restored_hashes(['a'*64+'  ./x','b'*64+'  x'])


class RelocationTests(unittest.TestCase):
    def test_only_public_ip_line_changes(self):
        source=b'# comment\nPUBLIC_IP=192.0.2.3\nKEY=192.0.2.3\nVAULT_IMAGE_TAG=unchanged\n'
        self.assertEqual(restore.relocated_environment(source,'1.1.1.1'),
                         source.replace(b'PUBLIC_IP=192.0.2.3',b'PUBLIC_IP=1.1.1.1'))
        self.assertEqual(restore.relocated_environment(b'PUBLIC_IP=192.0.2.3','1.1.1.1'),
                         b'PUBLIC_IP=1.1.1.1')

    def test_ambiguous_or_invalid_relocation_refused(self):
        for raw,target in ((b'PUBLIC_IP=192.0.2.3\nPUBLIC_IP=192.0.2.4\n','1.1.1.1'),
                           (b'OTHER=value\n','1.1.1.1'),
                           (b'PUBLIC_IP=1.1.1.1\n','1.1.1.1'),
                           (b'PUBLIC_IP=192.0.2.3\n','127.0.0.1'),
                           (b'PUBLIC_IP=192.0.2.3\r\n','1.1.1.1'),
                           (b'PUBLIC_IP=192.0.2.3\n','01.1.1.1'),
                           (b'PUBLIC_IP=abc\n','1.1.1.1')):
            with self.subTest(raw=raw,target=target),self.assertRaises(restore.FreshRestoreError):
                restore.relocated_environment(raw,target)

    def test_extract_replaces_only_three_files_archive_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);root=base/'target';root.mkdir()
            archived={'.env.vps':b'PUBLIC_IP=192.0.2.3\nKEY=unchanged\n',
                      restore.RELOCATION_CERT:b'old certificate',restore.RELOCATION_KEY:b'old key',
                      'secrets/auth_jwt_private.pem':b'unchanged private key',
                      'secrets/rpc/ca.pem':b'unchanged internal CA',
                      'secrets/tls/other.pem':b'unchanged other certificate',
                      '.env.cnpg':b'not published yet'}
            with tarfile.open(base/'config.tar.gz','w:gz') as f:
                for name,raw in archived.items():
                    member=tarfile.TarInfo(name);member.size=len(raw);f.addfile(member,io.BytesIO(raw))
            before=hashlib.sha256((base/'config.tar.gz').read_bytes()).digest()
            replacements={'.env.vps':restore.relocated_environment(archived['.env.vps'],'1.1.1.1'),
                          restore.RELOCATION_CERT:b'new certificate',restore.RELOCATION_KEY:b'new key'}
            restore.extract_configuration(base,root,relocation=replacements)
            for name,raw in archived.items():
                if name=='.env.cnpg':self.assertFalse((root/name).exists())
                else:
                    self.assertEqual((root/name).read_bytes(),replacements.get(name,raw))
                    self.assertEqual((root/name).stat().st_mode & 0o777,0o600)
            self.assertEqual(hashlib.sha256((base/'config.tar.gz').read_bytes()).digest(),before)
