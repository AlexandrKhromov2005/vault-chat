import hashlib,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from scripts.vps import combined_restore_handoff as h,combined_backup_verify as v,combined_backup_manifest as m
from tests.ops.test_combined_backup_verify import payloads,build_manifest,B,FakeProcess,FakeTimer

class Handoff(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.base=Path(temp.name);self.src=self.base/'20261226T130000Z';self.src.mkdir(mode=0o700);self.identity=self.base/'key';self.identity.write_bytes(b'fake private identity');self.identity.chmod(0o600);parent=self.base/'target';parent.mkdir(mode=0o700);self.dest=parent/self.src.name
        self.data=payloads();cipher={name:(b'fake ciphertext '+name.encode()) if name!='images.txt' else value for name,value in self.data.items()};self.raw,receipt=build_manifest(self.data,cipher);self.expected=hashlib.sha256(self.raw.encode()).hexdigest()
        for name,value in {**cipher,v.MANIFEST:b'fake manifest ciphertext',v.SIEM_RECEIPT:receipt.encode(),v.COMPLETE:b'3\n'}.items():p=self.src/name;p.write_bytes(value);p.chmod(0o600)
    def processes(self):
        values=[self.raw.encode()]+[self.data[name] for name in m.FILES if name!='images.txt']
        return [(FakeProcess(value,0),FakeTimer()) for value in values*2]
    def prepare(self):return h.prepare(str(self.src),str(self.identity),self.expected,str(self.dest),now=B+130)
    def test_exact_target_and_tamper(self):
        with patch.object(v.private,'_age',side_effect=self.processes()):r=self.prepare()
        self.assertEqual(r['artifacts'],9);self.assertEqual(h.verify_prepared(str(self.dest),self.expected,now=B+130),r)
        for name,data in self.data.items():self.assertEqual((self.dest/name.removesuffix('.age')).read_bytes(),data)
        (self.dest/'auth.dump').write_bytes(b'altered')
        with self.assertRaises(h.HandoffError):h.verify_prepared(str(self.dest),self.expected,now=B+130)
    def test_incomplete_and_existing_output(self):
        (self.src/v.COMPLETE).unlink()
        with self.assertRaises(v.VerificationError):self.prepare()
        self.assertFalse(self.dest.exists());(self.src/v.COMPLETE).write_bytes(b'3\n');(self.src/v.COMPLETE).chmod(0o600);self.dest.mkdir(mode=0o700);keep=self.dest/'keep';keep.write_bytes(b'keep')
        with patch.object(v.private,'_age',side_effect=self.processes()), self.assertRaises(FileExistsError):self.prepare()
        self.assertEqual(keep.read_bytes(),b'keep')
    def test_source_replaced_after_first_verification(self):
        original=v.verify
        def mutate(*args,**kwargs):
            result=original(*args,**kwargs);(self.src/'auth.dump.age').write_bytes(b'changed after verify');return result
        with patch.object(v,'verify',side_effect=mutate),patch.object(v.private,'_age',side_effect=self.processes()),self.assertRaises(h.HandoffError):self.prepare()
        self.assertFalse((self.dest/h.READY).exists())
    def test_untrusted_manifest_and_symlink(self):
        with patch.object(v.private,'_age',side_effect=self.processes()):self.prepare()
        with self.assertRaises(h.HandoffError):h.verify_prepared(str(self.dest),'0'*64,now=B+130)
        original=self.dest/'auth.dump';original.unlink();original.symlink_to(self.src/'auth.dump.age')
        with self.assertRaises(OSError):h.verify_prepared(str(self.dest),self.expected,now=B+130)
