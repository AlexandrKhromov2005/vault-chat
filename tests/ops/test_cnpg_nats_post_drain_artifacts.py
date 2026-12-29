"""Bounded real-stage encrypted transport; local subprocess exercises framing."""
from dataclasses import replace
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock,patch

from scripts.vps import cnpg_nats_post_drain_artifacts as a

r=a.receipt
CHILD='''
import pathlib,sys
from scripts.vps import cnpg_nats_post_drain_artifacts as a
p=a.Pin.decode(sys.argv[2].encode('ascii'))
a._emit(pathlib.Path(sys.argv[1]),p,sys.stdout.buffer,guard=lambda:None,source_side=False)
'''


class Artifacts(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.root=Path(d.name)
        self.base=self.root/'20261229T031000Z';self.base.mkdir(mode=0o700)
        for name in r.MANIFEST_FILES:self.put(self.base/name,('fixture '+name).encode())
        self.put(self.base/'SHA256SUMS', ''.join(f'{r.digest(self.base/n)}  {n}\n' for n in sorted(r.MANIFEST_FILES)).encode())
        self.put(self.base/'COMPLETE',b'2\n')
        manifest,n=r.ciphertext_manifest(self.base)
        self.p=a.Pin('1'*32,'2'*64,self.base.name,manifest,n,'3'*64)
        self.dest=self.root/'dest';self.dest.mkdir(mode=0o700)
        self.companion=self.root/('companion-'+self.base.name);self.companion.mkdir(mode=0o700)
        self.cipher=self.companion/a.envelope.NAME;self.put(self.cipher,b'fixture encrypted companion')
        self.c=replace(self.p,checkpoint_ciphertext_sha256=r.digest(self.cipher),checkpoint_ciphertext_bytes=self.cipher.stat().st_size)

    def put(self,path,raw):
        path.write_bytes(raw);path.chmod(0o600)

    def emit(self,p=None,d=None,g=None):
        out=io.BytesIO();a._emit(d or self.base,p or self.p,out,guard=g or (lambda:None),source_side=False);return out.getvalue()

    def receive(self,args,p=None):
        proc=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        try:return a._receive(self.dest,p or self.p,proc,deadline=time.monotonic()+3)
        finally:a.t._stop(proc)

    def actual(self,p=None,d=None):
        return self.receive([sys.executable,'-B','-c',CHILD,str(d or self.base),(p or self.p).encode().decode()],p)

    def data(self,raw,*,rc=0,p=None):
        return self.receive([sys.executable,'-c','import sys;sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]));sys.exit(int(sys.argv[2]))',raw.hex(),str(rc)],p)

    def test_roundtrip_base_and_companion_actual_process(self):
        self.assertEqual(self.p,a.Pin.decode(self.p.encode()));self.assertEqual(self.c,a.Pin.decode(self.c.encode()))
        for p,src in ((self.p,self.base),(self.c,self.companion)):
            got=self.actual(p,src);self.assertEqual(set(x.name for x in got.iterdir()),set(p.names))
            for n in p.names:
                self.assertEqual((got/n).read_bytes(),(src/n).read_bytes());self.assertEqual((got/n).stat().st_mode&0o777,0o600)
        self.assertEqual((self.dest/self.base.name).stat().st_mode&0o777,0o700)

    def test_receiver_reopens_directory_description_after_creating_files(self):
        # Btrfs can retain a stale readdir view on the original directory
        # description that was opened before the output files were created.
        original_open=os.open;original_list=os.listdir;initial=set()
        def opened(path,*args,**kw):
            fd=original_open(path,*args,**kw)
            if path==self.p.dirname and kw.get('dir_fd') is not None:initial.add(fd)
            return fd
        def listed(path):
            if type(path) is int and path in initial:return []
            return original_list(path)
        with patch.object(a.os,'open',side_effect=opened),patch.object(a.os,'listdir',side_effect=listed):
            got=self.actual()
        self.assertEqual(set(x.name for x in got.iterdir()),set(self.p.names))

    def test_exact_fresh_destination_no_retry(self):
        self.actual();before=(self.dest/self.base.name/'COMPLETE').read_bytes()
        with self.assertRaises(FileExistsError):self.actual()
        self.assertEqual((self.dest/self.base.name/'COMPLETE').read_bytes(),before)

    def test_bad_pins(self):
        for change in ({'operation_id':'../secret'},{'backup_id':'../../root'},{'archive_bytes':True},
                       {'archive_bytes':a.MAX_ARCHIVE+1},{'checkpoint_ciphertext_bytes':1},
                       {'checkpoint_ciphertext_sha256':'5'*64,'checkpoint_ciphertext_bytes':a.envelope.MAX_CIPHER_BYTES+1},
                       {'manifest_sha256':'bad'}):
            with self.subTest(change=change),self.assertRaises(Exception):replace(self.p,**change)
        with self.assertRaises(Exception):a.Pin.decode(self.p.encode()+b' ')
        self.assertEqual(a.stage_path(self.p.operation_id).name,'nats-real-post-drain-'+self.p.operation_id)

    def test_extras_and_symlink(self):
        extra=self.base/'secret';self.put(extra,b'never export')
        with self.assertRaises(Exception):self.emit()
        extra.unlink();p=self.base/'COMPLETE';p.unlink();p.symlink_to(self.cipher)
        with self.assertRaises(Exception):self.emit()

    def test_hardlink_rejected(self):
        os.link(self.base/'COMPLETE',self.root/'linked')
        with self.assertRaises(Exception):self.emit()

    def test_fifo_rejected_without_blocking(self):
        p=self.base/'COMPLETE';p.unlink();os.mkfifo(p,0o600)
        with self.assertRaises(Exception):self.emit()

    def test_changed_bytes_and_wrong_manifest(self):
        self.put(self.base/'COMPLETE',b'3\n')
        with self.assertRaises(Exception):self.emit()
        self.put(self.base/'COMPLETE',b'2\n')
        with self.assertRaises(Exception):self.emit(replace(self.p,manifest_sha256='e'*64))

    def test_recheck_guard_and_mutation(self):
        guard=Mock();self.emit(g=guard);self.assertEqual(guard.call_count,2)
        def change():self.put(self.base/'COMPLETE',b'3\n')
        with self.assertRaises(Exception):self.emit(g=change)

    def test_oversized_frame_fails_before_writing(self):
        with self.assertRaises(Exception):self.data(struct.pack('!Q',a.MAX_ARCHIVE+1))
        self.assertEqual(list((self.dest/self.base.name).iterdir()),[])

    def test_truncated_frame_retained(self):
        raw=self.emit()
        with self.assertRaises(Exception):self.data(raw[:-1])
        self.assertTrue((self.dest/self.base.name).is_dir())
        with self.assertRaises(FileExistsError):self.data(raw)

    def test_trailing_or_nonzero_or_corrupt_companion(self):
        raw=self.emit(self.c,self.companion)
        with self.assertRaises(Exception):self.data(raw+b'x',p=self.c)
        partial=self.dest/self.c.dirname
        self.assertTrue(partial.is_dir())
        # Distinct private destinations for distinct failed attempts.
        self.dest=self.root/'dest2';self.dest.mkdir(mode=0o700)
        with self.assertRaises(Exception):self.data(raw,rc=1,p=self.c)
        self.dest=self.root/'dest3';self.dest.mkdir(mode=0o700)
        with self.assertRaises(Exception):self.data(raw[:-1]+b'x',p=self.c)

    def test_local_directory_symlink_not_accepted(self):
        alias=self.root/'alias';alias.symlink_to(self.dest,target_is_directory=True);self.dest=alias
        with self.assertRaises(Exception):self.actual()

    def test_remote_command_fixed_and_no_key_in_args(self):
        from tests.ops.test_cnpg_nats_observer_transport import TransportTests
        f=TransportTests();f.setUp();self.addCleanup(f.doCleanups)
        # No shell command, arbitrary path, or identity secret passed into helper.
        with patch.object(a.t.PinnedSsh,'command',return_value=['ssh']) as c:
            self.assertEqual(a._command(f.ssh,self.p),['ssh'])
        args=c.call_args.args[0];self.assertEqual(args[-2:],[ '--pin',self.p.encode().decode()])
        self.assertIn('scripts.vps.cnpg_nats_post_drain_artifacts',args);self.assertNotIn(str(f.ssh.identity),str(args))

    def test_unprivileged_or_wrong_root_rejected(self):
        with patch.object(a.os,'geteuid',return_value=1000), self.assertRaises(Exception):a._guard(self.p)


class RealAgeCallbacks(unittest.TestCase):
    """Real age and subprocess stream with synthetic backup/bracket, not real provider."""
    def test_exact_callbacks_and_retained_receipts(self):
        import shutil,tarfile
        from datetime import datetime,timedelta,timezone
        from tests.ops.test_cnpg_backup_receipt import ActiveImageInventoryTests
        from tests.ops.test_nats_combined_backup_receipt import CombinedBackupBinding
        from tests.ops.test_cnpg_nats_observer_transport import TransportTests
        from scripts.vps import nats_combined_backup_receipt as binding
        age=shutil.which('age');keygen=shutil.which('age-keygen')
        if not age or not keygen:self.skipTest('age toolchain unavailable')
        f=TransportTests();f.setUp();self.addCleanup(f.doCleanups)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);identity=root/'identity';subprocess.run([keygen,'-o',str(identity)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            recipient=subprocess.check_output([keygen,'-y',str(identity)],stderr=subprocess.DEVNULL,text=True).strip()
            start=datetime.now(timezone.utc)-timedelta(seconds=30);finish=start+timedelta(seconds=15)
            base=root/start.strftime('%Y%m%dT%H%M%SZ');base.mkdir(mode=0o700)
            companion=root/('companion-'+base.name);companion.mkdir(mode=0o700)
            config,pins=ActiveImageInventoryTests().config(b'VAULT_IMAGE_TAG=fixture\n');objects=io.BytesIO()
            with tarfile.open(fileobj=objects,mode='w:gz') as archive:
                sample=tarfile.TarInfo('synthetic-object');sample.size=3;archive.addfile(sample,io.BytesIO(b'abc'))
            def put(path,data):path.write_bytes(data);path.chmod(0o600)
            for name in r.FILES:
                plain=config.getvalue() if name=='config.tar.gz.age' else objects.getvalue() if name=='media-objects.tar.gz.age' else b'PGDMPsynthetic-format-only'
                put(base/name,subprocess.run([age,'--recipient',recipient],input=plain,stdout=subprocess.PIPE,check=True).stdout)
            put(base/'images.txt',('\n'.join([*pins,*[f'docker.io/vault-chat/{app}:fixture' for app in r.APPLICATION_IMAGES]])+'\n').encode())
            put(base/'COMPLETE',b'2\n');put(base/'SHA256SUMS',''.join(f'{r.digest(base/n)}  {n}\n' for n in sorted(r.MANIFEST_FILES)).encode())
            manifest,n=r.ciphertext_manifest(base);pin={'backup_id':base.name,'manifest_sha256':manifest,'archive_bytes':n,'drain_attempt_sha256':'5'*64}
            args,w=CombinedBackupBinding().fixture();args.update(base_directory=base,start=start,finish=finish)
            dest=root/'destination';dest.mkdir(mode=0o700)
            auth=a.Authenticator(ssh=f.ssh,operation_id='1'*32,drain_attempt_sha256='5'*64,code_sha256='6'*64,journal=args['journal'],parent=dest,identity=identity,age_binary=age)
            def transfer(*,ssh,pin,parent):
                self.assertIs(ssh,f.ssh);self.assertEqual(parent,dest)
                proc=subprocess.Popen([sys.executable,'-B','-c',CHILD,str(root/pin.dirname),pin.encode().decode()],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
                try:return a._receive(parent,pin,proc,deadline=time.monotonic()+10)
                finally:a.t._stop(proc)
            with patch.object(a,'transfer',side_effect=transfer) as copy:
                with self.assertRaises(Exception):auth.checkpoint({},'bad')
                text=auth.base(pin);self.assertEqual((dest/'base-authentication.json').read_text(),text)
                self.assertTrue(r._parse_receipt(dest/base.name,text)['cnpg_active'])
                with self.assertRaises(Exception):auth.base(pin)
                args.update(base_receipt_text=text,scope='approved-real-provider')
                # This scope field exercises the production schema only; the bracket
                # is a synthetic fixture and never claims live approved provider evidence.
                with patch.object(binding.cp,'verify_bracket',return_value=w),patch.object(a.envelope.locked,'_guard'):
                    sha=a.envelope.seal(root=root,lock_fd=9,directory=companion,recipient=recipient,age_binary=age,**args)
                cipher=companion/a.envelope.NAME
                cp={**pin,'base_receipt_sha256':a.j.digest(text.encode()),'checkpoint_sha256':sha,
                    'ciphertext_sha256':r.digest(cipher),'ciphertext_bytes':cipher.stat().st_size,'journal_sha256':a.j.digest(args['journal'].encode())}
                with self.assertRaises(Exception):auth.checkpoint({**cp,'journal_sha256':'b'*64},text)
                result=auth.checkpoint(cp,text);self.assertEqual(result.checkpoint_sha256,sha)
                self.assertFalse(result.activation);self.assertFalse(result.restore_verified)
                self.assertEqual((dest/'checkpoint-authentication.json').read_bytes(),a.private._canonical(a.asdict(result)))
                with self.assertRaises(Exception):auth.checkpoint(cp,text)
                self.assertEqual(copy.call_count,2)
                self.assertEqual((dest/'base-authentication.json').stat().st_mode&0o777,0o600)
                self.assertFalse((dest/'identity').exists())


if __name__=='__main__':unittest.main()
