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
