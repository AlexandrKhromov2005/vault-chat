import gzip
import io
import tarfile
import unittest
from scripts.vps import siem_repository_archive as a

UUID = 'AbCdEfGhIjKlMnOpQrStUv'
INDEX = 'AbCdEfGhIjKlMnOpQrStUw'
X = f'repository/indices/{INDEX}'


def fixture(extra=(), *, remove=(), end=b'', format=tarfile.USTAR_FORMAT):
    items = [('repository', True), ('repository/index.latest', False),
             ('repository/index-0', False), (f'repository/meta-{UUID}.dat', False),
             (f'repository/snap-{UUID}.dat', False), ('repository/indices', True),
             (X, True), (f'{X}/meta-{UUID[:20]}.dat', False), (f'{X}/0', True),
             (f'{X}/0/index-{UUID}', False), (f'{X}/0/snap-{UUID}.dat', False),
             (f'{X}/0/__data', False)]
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=format) as tar:
        for name, directory in items:
            if name in remove:
                continue
            info = tarfile.TarInfo(name); info.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
            info.size = 0 if directory else 5
            tar.addfile(info, None if directory else io.BytesIO(b'hello'))
        for info in extra:
            tar.addfile(info, io.BytesIO(b'x' * info.size) if info.isfile() else None)
    return gzip.compress(out.getvalue() + end)


class ArchiveTests(unittest.TestCase):
    def verify(self, value, **kw):
        return a.validate_repository(io.BytesIO(value), snapshot_uuid=UUID, index_count=1, **kw)

    def test_roundtrip(self):
        out = io.BytesIO(); r = self.verify(fixture(), canonical=out)
        self.assertEqual((r.members, r.regular_files, r.index_count), (12, 8, 1))
        self.assertEqual(self.verify(gzip.compress(out.getvalue())), r)
        with tarfile.open(fileobj=io.BytesIO(out.getvalue())) as tar:
            self.assertTrue(all(i.uid == 1000 and i.mode == (0o700 if i.isdir() else 0o600) for i in tar))

    def test_other_paths_links_duplicate_and_special(self):
        for name, kind in [('repository/../evil', tarfile.REGTYPE), ('/repository/evil', tarfile.REGTYPE),
                           ('repository/index.latest', tarfile.REGTYPE), ('repository/evil', tarfile.SYMTYPE),
                           ('repository/evil', tarfile.LNKTYPE), ('repository/evil', tarfile.FIFOTYPE),
                           ('repository/unknown', tarfile.REGTYPE), ('repository/indices/other', tarfile.DIRTYPE)]:
            with self.subTest(name=name, kind=kind):
                info = tarfile.TarInfo(name); info.type = kind; info.linkname = 'target' if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ''
                with self.assertRaises(a.RepositoryArchiveError): self.verify(fixture([info]))

    def test_missing_metadata_wrong_uuid_generation_count(self):
        for name in ['repository/index.latest', f'repository/snap-{UUID}.dat', f'{X}/0/snap-{UUID}.dat', f'{X}/meta-{UUID[:20]}.dat']:
            with self.subTest(name=name), self.assertRaises(a.RepositoryArchiveError): self.verify(fixture(remove=[name]))
        info = tarfile.TarInfo('repository/index-1')
        with self.assertRaises(a.RepositoryArchiveError): self.verify(fixture([info]))
        with self.assertRaises(a.RepositoryArchiveError): a.validate_repository(io.BytesIO(fixture()), snapshot_uuid=INDEX, index_count=1)
        with self.assertRaises(a.RepositoryArchiveError): a.validate_repository(io.BytesIO(fixture()), snapshot_uuid=UUID, index_count=2)

    def test_truncation_crc_suffix_and_bounds(self):
        valid = fixture()
        for bad in [valid[:-8], valid[:len(valid)//2], valid[:-5] + b'abcde', fixture(end=b'nonzero'), fixture(end=b'\0' * (a.MAX_PADDING + 10240))]:
            with self.assertRaises(a.RepositoryArchiveError): self.verify(bad)
        with self.assertRaises(a.RepositoryArchiveError): self.verify(valid, max_bytes=1)

    def test_pax_rejected(self):
        info = tarfile.TarInfo('repository/index-1'); info.pax_headers = {'path': 'repository/index.latest'}
        with self.assertRaises(a.RepositoryArchiveError): self.verify(fixture([info], format=tarfile.PAX_FORMAT))

if __name__ == '__main__': unittest.main()
