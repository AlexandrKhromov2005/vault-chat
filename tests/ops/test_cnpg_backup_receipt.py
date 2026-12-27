import json
import io
import tarfile
from pathlib import Path
import tempfile
import unittest
from scripts.vps import cnpg_backup_receipt as receipt

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'20261225T190000Z';self.root.mkdir(mode=0o700)
        for f in receipt.MANIFEST_FILES:(self.root/f).write_bytes((f+'\n').encode())
        (self.root/'COMPLETE').write_text('2\n')
        (self.root/'SHA256SUMS').write_text(''.join(f'{receipt.digest(self.root/f)}  {f}\n' for f in sorted(receipt.MANIFEST_FILES)))
        self.now=receipt.timestamp(self.root.name)+30
        manifest,sizes=receipt.ciphertext_manifest(self.root)
        self.obj={'version':1,'backup_id':self.root.name,'verified_at':self.now,'manifest_sha256':manifest,
                  'archive_bytes':sizes,'authenticated_files':list(receipt.FILES),'cnpg_active':False,'plaintext_sha256':{f:'a'*64 for f in receipt.PLAINTEXT_FILES}}
    def verify(self):
        return receipt.verify_receipt(self.root,json.dumps(self.obj),'a'*32,now=self.now)
    def test_exact_fresh_complete_receipt(self):
        self.assertEqual(self.verify().archive_sha256,self.obj['manifest_sha256'])
    def test_changed_ciphertext_and_missing_calls_refused(self):
        (self.root/'calls.dump.age').write_bytes(b'changed')
        with self.assertRaises(receipt.BackupReceiptError):self.verify()
        (self.root/'calls.dump.age').unlink()
        with self.assertRaises((receipt.BackupReceiptError,OSError)):self.verify()
    def test_stale_incomplete_or_active_receipt_refused(self):
        for key,value in [('verified_at',self.now-4000),('authenticated_files',receipt.FILES[:-1]),('cnpg_active',True)]:
            old=self.obj[key];self.obj[key]=value
            with self.assertRaises(receipt.BackupReceiptError):self.verify()
            self.obj[key]=old

    def test_exact_plaintext_recovery_bound_to_receipt(self):
        for name in receipt.PLAINTEXT_FILES:(self.root/name).write_bytes((name+'-plain').encode())
        self.obj['cnpg_active']=True
        self.obj['plaintext_sha256']={name:receipt.digest(self.root/name) for name in receipt.PLAINTEXT_FILES}
        self.assertTrue(receipt.verify_plaintext_receipt(self.root,json.dumps(self.obj),now=self.now+100000)['cnpg_active'])
        (self.root/'calls.dump').write_bytes(b'different')
        with self.assertRaises(receipt.BackupReceiptError):
            receipt.verify_plaintext_receipt(self.root,json.dumps(self.obj),now=self.now+100000)


class ActiveImageInventoryTests(unittest.TestCase):
    def config(self, selector):
        postgres = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
        operator = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'b' * 64
        marker = {'version': 1, 'postgres_image': postgres, 'operator_image': operator,
                  'storage_profile': 'four-independent-strict-sync-3', 'nats_profile': 'standalone'}
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w:gz') as bundle:
            for name, data in (('.env.vps', selector), ('.env.cnpg', json.dumps(marker).encode()),
                               ('secrets/placeholder', b'synthetic'), ('deployments/docker-compose.vps.yml', b'services: {}')):
                item = tarfile.TarInfo(name); item.size = len(data); item.mode = 0o600
                bundle.addfile(item, io.BytesIO(data))
            directory = tarfile.TarInfo('secrets'); directory.type = tarfile.DIRTYPE
            bundle.addfile(directory)
        stream.seek(0)
        return stream, (postgres, operator)

    def test_exact_application_images_required_in_authenticated_active_backup(self):
        raw, pins = self.config(b'VAULT_IMAGE_TAG=release-1\nPRIVATE_VALUE=synthetic-secret\n')
        marker, tag = receipt._safe_members(raw, config=True)
        self.assertEqual(marker, pins)
        self.assertEqual(tag, 'release-1')
        apps = [f'docker.io/vault-chat/{app}:release-1' for app in receipt.APPLICATION_IMAGES]
        receipt.require_cnpg_images(marker, tag, '\n'.join([*pins, *apps]))
        for missing in apps:
            with self.subTest(missing=missing), self.assertRaisesRegex(receipt.BackupReceiptError, 'application image references'):
                receipt.require_cnpg_images(marker, tag, '\n'.join([*pins, *[ref for ref in apps if ref != missing], missing.replace('release-1', 'old')]))

    def test_duplicate_invalid_or_missing_selector_refused_without_secret_echo(self):
        for selector in (b'VAULT_IMAGE_TAG=good\nVAULT_IMAGE_TAG=old\n', b'VAULT_IMAGE_TAG=bad/tag\n', b'PRIVATE_VALUE=synthetic-secret\n'):
            with self.subTest(selector=selector):
                raw, _ = self.config(selector)
                with self.assertRaisesRegex(receipt.BackupReceiptError, 'unique valid application image selector') as error:
                    receipt._safe_members(raw, config=True)
                self.assertNotIn('synthetic-secret', str(error.exception))
