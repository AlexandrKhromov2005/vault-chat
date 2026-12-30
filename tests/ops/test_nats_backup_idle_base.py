from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import hashlib,shutil,subprocess,unittest
from scripts.vps import nats_backup_idle_base as b
from tests.ops.test_nats_backup_idle_media import Tests as MediaTests

class Tests(unittest.TestCase):
    def setUp(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.clock=f.f.clock;self.intent=f.intent;self.handle=f.h
        self.cluster=SimpleNamespace(ROOT=b.ledger.ROOT,kubectl=lambda *a,**kw:None);self.marker=b'fixture';self.profile=object();self.value=object();self.fence='a'*64
        self.config=('fixture',);self.events=[];self.drift=False;self.fail_domain=None;self.cipher='age1fixture'
        from dataclasses import asdict
        attempt=b.private._canonical({'kind':'real-idle-applications-stop-attempt','intent_sha256':b.j.digest(self.intent.encode()),'media_identity':asdict(f.identity)})
        stopped=b.private._canonical({'intent_sha256':b.j.digest(self.intent.encode()),'attempt_sha256':b.j.digest(attempt)})
        (f.stage/'applications-stop-attempt.json').write_bytes(attempt);(f.stage/'applications-stopped.json').write_bytes(stopped);(f.stage/b.ledger._phase_name(1)).write_bytes(b.private._canonical({'proof_sha256':b.j.digest(stopped)}))
        self.key=f.root/'fixture-age-key';self.real_age=shutil.which('age') and shutil.which('age-keygen')
        if self.real_age:
            subprocess.run(['age-keygen','-o',str(self.key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.cipher=subprocess.check_output(['age-keygen','-y',str(self.key)],text=True).strip()
        def guard(**kw):
            value=b.cp.capture(self.handle,timeout=30)
            return b.data.Observation(value,'3'*64,self.f.identity,'4'*64,'5'*64 if not self.drift else '6'*64,kw['expected_previous_sha256'])
        def encrypt(command,recipient,destination,timeout):
            self.events.append(destination.name)
            if self.fail_domain==destination.name:raise OSError('fixture dump failure')
            destination.write_bytes(b'ciphertext-fixture:'+destination.name.encode())
        def seal(stage,recipient,raw,timeout):
            (stage/b.SIDE).write_bytes(b'ciphertext-sidecar');return b.j.digest(b'ciphertext-sidecar')
        def read(root,name,*args):return self.marker if name==b.ledger.cnpg.MARKER_NAME else (root/name).read_bytes()
        def patcher(obj,n,**kw):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
        patcher(b.ledger,'_guard',return_value=self.value);patcher(b.ledger,'_path',return_value=f.stage);patcher(b.private,'_read',side_effect=read)
        patcher(b.ledger.cnpg,'parse_active_profile',return_value=self.profile)
        patcher(b.base,'_env',return_value=('fixture','tag',self.cipher));patcher(b,'_paths',return_value=self.config)
        patcher(b.base,'_config_snapshot',return_value=('stable',));patcher(b.base,'_images',return_value=('image:tag',))
        patcher(b.edge,'observe_fenced',side_effect=lambda **kw:b.edge.Observation(self.intent.edge_uid,'20',self.fence,object()))
        patcher(b.data,'capture',side_effect=guard);patcher(b.private,'_now',side_effect=self.clock.now)
        patcher(b.time,'sleep',side_effect=self.clock.sleep);patcher(b.media.media,'encrypt_command',side_effect=encrypt)
        if not self.real_age:patcher(b,'_seal',side_effect=seal)
    def capture(self):return b.capture(cluster=self.cluster,intent=self.intent,handle=self.handle,baseline=object(),outside_observer=lambda:None,fence_sha256=self.fence,source=[],ha=[],retain=b.j.digest,expected_previous_sha256=self.f.digest,timeout=1000)
    def test_exact_four_dumps_media_config_sidecar_and_pending_candidate(self):
        r=self.capture();d=self.f.stage/r.backup_id;self.assertEqual(self.events,[f'{n}.dump.age' for n in b.base.DOMAINS]+['config.tar.gz.age'])
        self.assertEqual(self.f.phase,5);self.assertFalse(r.backup_verified);self.assertEqual(b.receipt.ciphertext_manifest(d)[0],r.manifest_sha256)
        self.assertEqual((d/'COMPLETE').read_bytes(),b'2\n');self.assertFalse((self.f.stage/'media-objects.tar.gz.age').exists());self.assertTrue((d/'media-objects.tar.gz.age').exists())
        if self.real_age:
            raw=subprocess.check_output(['age','--decrypt','--identity',str(self.key),str(self.f.stage/b.SIDE)])
            self.assertEqual(hashlib.sha256(raw).hexdigest(),r.checkpoint_sha256);self.assertIn(b'"backup_verified":false',raw)
    def test_incomplete_ack_floor_refuses_before_complete(self):
        from dataclasses import replace
        original=b.cp.verify_bracket
        def partial(*a,**kw):
            good=original(*a,**kw);return replace(good,ack_stream=good.last-1)
        with patch.object(b.cp,'verify_bracket',side_effect=partial),self.assertRaises(b.ledger.q.QuiesceError):self.capture()
        self.assertFalse(any(self.f.stage.rglob('COMPLETE')));self.assertEqual(self.f.phase,4)
    def test_dump_failure_keeps_private_partial_no_complete_or_retry(self):
        self.fail_domain='chat.dump.age'
        with self.assertRaises(OSError):self.capture()
        self.assertEqual(self.f.phase,2);self.assertFalse(any(self.f.stage.rglob('COMPLETE')));self.assertFalse((self.f.stage/b.SIDE).exists())
        with self.assertRaises(b.ledger.q.QuiesceError):self.capture()
    def test_lost_edge_or_config_changes_refuse_before_dump(self):
        with patch.object(b.edge,'observe_fenced',side_effect=b.ledger.q.QuiesceError('fence lost',code='fixture')),self.assertRaises(b.ledger.q.QuiesceError):self.capture()
        self.assertEqual(self.events,[])
        with patch.object(b.base,'_config_snapshot',side_effect=[('stable',),('changed',)]),self.assertRaises(b.ledger.q.QuiesceError):self.capture()
        self.assertEqual(self.events,[])

    def test_storage_drift_during_first_dump_blocks_next_and_no_complete(self):
        def enc(command,recipient,destination,timeout):
            destination.write_bytes(b'ciphertext-fixture');self.events.append(destination.name);self.drift=True
        with patch.object(b.media.media,'encrypt_command',side_effect=enc),self.assertRaises(b.ledger.q.QuiesceError):self.capture()
        self.assertEqual(self.events,['auth.dump.age']);self.assertFalse(any(self.f.stage.rglob('COMPLETE')));self.assertEqual(self.f.phase,2)

class ConfigTests(unittest.TestCase):
    def test_fixed_base_members_exclude_active_ha_pending_and_cluster_markers(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as d:
            root=Path(d)
            for name in ('.env.nats_ha','.env.cnpg-nats-active','.env.cluster','.env.nats-idle-backup-intent','.env.push'):(root/name).touch()
            files=b.base._config_base_files(root)
            self.assertIn('.env.cnpg',files);self.assertIn('.env.push',files);self.assertNotIn('.env.nats_ha',files)
            self.assertNotIn('.env.cnpg-nats-active',files);self.assertNotIn('.env.cluster',files);self.assertNotIn('.env.nats-idle-backup-intent',files)
            with self.assertRaises(b.ledger.q.QuiesceError):b.base._config_files(root)

if __name__=='__main__':unittest.main()
