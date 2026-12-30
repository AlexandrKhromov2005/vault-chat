import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.vps import nats_combined_backup_envelope as m,nats_combined_backup_receipt as receipt
from tests.ops.test_nats_combined_backup_receipt import CombinedBackupBinding


class CheckpointEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.directory=self.root/'companion';self.directory.mkdir(mode=0o700)
        self.identity=self.root/'identity';self.identity.touch(mode=0o600);self.identity.write_text('fixture only')
        self.binding,self.watermark=CombinedBackupBinding().fixture()
        self.journal=self.binding['journal'];self.base_dir=self.binding['base_directory'];self.base_text=self.binding['base_receipt_text']
        self.base={'cnpg_active':True,'backup_id':self.base_dir.name,'manifest_sha256':'e'*64,'archive_bytes':123,'verified_at':1}
        with patch.object(receipt.cp,'verify_bracket',return_value=self.watermark),patch.object(receipt.base,'_parse_receipt',return_value=self.base),patch.object(receipt.base,'verify_receipt',return_value=SimpleNamespace(archive_sha256='e'*64,archive_bytes=123)):
            self.raw=receipt.bind(**self.binding)
        self.sha=m.j.digest(self.raw)

    def seal(self):
        return m.seal(root=self.root,lock_fd=9,directory=self.directory,recipient='age1test',**self.binding)

    def authenticate(self,sha=None):
        return m.authenticate(directory=self.directory,identity=self.identity,journal=self.journal,
            expected_sha256=sha or self.sha,base_directory=self.base_dir,base_receipt_text=self.base_text)

    def test_seal_uses_private_exclusive_output_and_never_overwrites(self):
        def writer(argv,*,input,stdout,**kw):
            self.assertEqual(self.raw,input);self.assertEqual(argv,['age','--recipient','age1test'])
            stdout.write(b'ciphertext fixture');return SimpleNamespace(returncode=0)
        with patch.object(m.locked,'_guard') as guard,patch.object(receipt,'bind',return_value=self.raw),patch.object(m.subprocess,'run',side_effect=writer) as age:
            self.assertEqual(self.sha,self.seal());self.assertEqual(0o600,(self.directory/m.NAME).stat().st_mode&0o777)
            self.assertEqual(2,guard.call_count)
            with self.assertRaises(FileExistsError):self.seal()
            age.assert_called_once()
            self.assertEqual(b'ciphertext fixture',(self.directory/m.NAME).read_bytes())

    def test_offhost_reauthenticates_base_and_returns_no_activation(self):
        p=self.directory/m.NAME;p.touch(mode=0o600);p.write_bytes(b'ciphertext fixture')
        with patch.object(m.private,'_age',return_value=(SimpleNamespace(stdout=io.BytesIO(self.raw)),None)),patch.object(m.private,'_finish') as finish,patch.object(receipt.base,'_parse_receipt',return_value=self.base),patch.object(receipt.base,'authenticate',return_value={**self.base,'verified_at':2}) as base:
            result=self.authenticate();base.assert_called_once();finish.assert_called_once()
            self.assertEqual(result.checkpoint_sha256,self.sha);self.assertFalse(result.activation);self.assertFalse(result.restore_verified)
        with patch.object(m.private,'_age',return_value=(SimpleNamespace(stdout=io.BytesIO(self.raw)),None)),patch.object(m.private,'_finish'),patch.object(receipt.base,'_parse_receipt',return_value=self.base),patch.object(receipt.base,'authenticate',return_value={**self.base,'archive_bytes':124}):
            with self.assertRaisesRegex(Exception,'base authentication differs'):self.authenticate()

    def test_untrusted_or_truncated_checkpoint_never_authenticates_base(self):
        p=self.directory/m.NAME;p.touch(mode=0o600);p.write_bytes(b'ciphertext fixture')
        with patch.object(m.private,'_age',return_value=(SimpleNamespace(stdout=io.BytesIO(self.raw)),None)),patch.object(m.private,'_finish'),patch.object(receipt.base,'authenticate') as base:
            with self.assertRaisesRegex(Exception,'trusted digest'):self.authenticate('d'*64)
            base.assert_not_called()
        with patch.object(m.private,'_age',return_value=(SimpleNamespace(stdout=io.BytesIO(self.raw)),None)),patch.object(m.private,'_finish',side_effect=ValueError('age authentication failed')),patch.object(receipt.base,'authenticate') as base:
            with self.assertRaisesRegex(ValueError,'age authentication failed'):self.authenticate()
            base.assert_not_called()

    def test_symlink_sidecar_rejected_before_decrypt(self):
        (self.directory/m.NAME).symlink_to(self.identity)
        with patch.object(m.private,'_age') as decrypt:
            with self.assertRaises(OSError):self.authenticate()
            decrypt.assert_not_called()


class RealAgeCheckpointTest(unittest.TestCase):
    """Real age and actual base authentication; synthetic dump formats only."""
    def test_roundtrip_and_authenticated_tampering(self):
        import shutil,subprocess,tarfile
        from datetime import datetime,timedelta,timezone
        from tests.ops.test_cnpg_backup_receipt import ActiveImageInventoryTests
        age=shutil.which('age');keygen=shutil.which('age-keygen')
        if not age or not keygen:self.skipTest('age toolchain unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);companion=root/'companion';companion.mkdir(mode=0o700)
            identity=root/'key';subprocess.run([keygen,'-o',str(identity)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            recipient=subprocess.check_output([keygen,'-y',str(identity)],stderr=subprocess.DEVNULL,text=True).strip()
            start=datetime.now(timezone.utc)-timedelta(seconds=30);finish=start+timedelta(seconds=15)
            base=root/start.strftime('%Y%m%dT%H%M%SZ');base.mkdir(mode=0o700)
            config,pins=ActiveImageInventoryTests().config(b'VAULT_IMAGE_TAG=fixture\n')
            objects=io.BytesIO()
            with tarfile.open(fileobj=objects,mode='w:gz') as archive:
                sample=tarfile.TarInfo('synthetic-object');sample.size=3;archive.addfile(sample,io.BytesIO(b'abc'))
            for name in receipt.base.FILES:
                plain=config.getvalue() if name=='config.tar.gz.age' else objects.getvalue() if name=='media-objects.tar.gz.age' else b'PGDMPsynthetic-format-only'
                result=subprocess.run([age,'--recipient',recipient],input=plain,stdout=subprocess.PIPE,check=True)
                (base/name).touch(mode=0o600);(base/name).write_bytes(result.stdout)
            (base/'images.txt').write_text('\n'.join([*pins,*[f'docker.io/vault-chat/{app}:fixture' for app in receipt.base.APPLICATION_IMAGES]])+'\n')
            (base/'COMPLETE').write_text('2\n')
            (base/'SHA256SUMS').write_text(''.join(f'{receipt.base.digest(base/f)}  {f}\n' for f in sorted(receipt.base.MANIFEST_FILES)))
            for name in ('images.txt','COMPLETE','SHA256SUMS'):(base/name).chmod(0o600)
            base_text=json.dumps(receipt.base.authenticate(base,identity,age=age),sort_keys=True)
            args,w=CombinedBackupBinding().fixture();args.update(base_directory=base,base_receipt_text=base_text,start=start,finish=finish)
            # The live cluster bracket and root lock are synthetic here; the
            # actual encryption and every base receipt check are not mocked.
            with patch.object(receipt.cp,'verify_bracket',return_value=w),patch.object(m.locked,'_guard'):
                digest=m.seal(root=root,lock_fd=9,directory=companion,recipient=recipient,age_binary=age,**args)
            kw=dict(directory=companion,identity=identity,journal=args['journal'],expected_sha256=digest,base_directory=base,base_receipt_text=base_text,age_binary=age)
            verified=m.authenticate(**kw);self.assertEqual(digest,verified.checkpoint_sha256);self.assertFalse(verified.restore_verified)
            # Historical recovery is isolated from activation and the private
            # handoff is never eligible for the ordinary format-1 restore.
            from scripts.vps import nats_combined_restore_handoff as handoff
            future=int(finish.timestamp())+7200
            old,raw=m.authenticate_recovery(**kw,now=future)
            self.assertEqual(digest,old.checkpoint_sha256)
            self.assertFalse(old.activation);self.assertEqual(digest,m.j.digest(raw))
            with patch.object(receipt.base,'time') as clock:
                clock.time.return_value=future
                with self.assertRaisesRegex(receipt.base.BackupReceiptError,'not fresh'):m.authenticate(**kw)
            parent=root/'recovery';parent.mkdir(mode=0o700);dest=parent/base.name
            result=handoff.prepare(**kw,destination=dest,now=future)
            self.assertEqual(7,result['artifacts']);self.assertFalse(result['activation']);self.assertFalse(result['restore_verified'])
            self.assertFalse((dest/'COMPLETE').exists())
            self.assertEqual(result,handoff.verify_prepared(dest,digest,now=future))
            with self.assertRaises(FileExistsError):handoff.prepare(**kw,destination=dest,now=future)
            with self.assertRaisesRegex((ValueError,RuntimeError),'trusted digest'):handoff.verify_prepared(dest,'d'*64,now=future)
            dump=dest/'auth.dump';original=dump.read_bytes();dump.write_bytes(original+b'X')
            with self.assertRaisesRegex(ValueError,'plaintext differs'):handoff.verify_prepared(dest,digest,now=future)
            dump.write_bytes(original);(dest/handoff.READY).unlink()
            with self.assertRaisesRegex(ValueError,'incomplete'):handoff.verify_prepared(dest,digest,now=future)
            path=companion/m.NAME;data=path.read_bytes();path.write_bytes(data[:-1]+bytes([data[-1]^1]))
            with self.assertRaises((ValueError,RuntimeError)):m.authenticate(**kw)
            path.write_bytes(data);path=base/'calls.dump.age';data=path.read_bytes();path.write_bytes(data[:-1]+bytes([data[-1]^1]))
            with self.assertRaises(receipt.base.BackupReceiptError):m.authenticate(**kw)
