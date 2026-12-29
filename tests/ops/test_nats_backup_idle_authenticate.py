from dataclasses import asdict,replace
from datetime import datetime,timezone,timedelta
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import os,shutil,subprocess,tarfile,unittest
from scripts.vps import nats_backup_idle_authenticate as a
from tests.ops.test_nats_backup_idle_journal import Tests as JournalTests
from tests.ops.test_cnpg_backup_receipt import ActiveImageInventoryTests
from tests.ops.test_nats_ha_media_capture import fixture as media_fixture,check,uid

@unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'),'actual age required')
class Tests(unittest.TestCase):
    def setUp(self):
        td=TemporaryDirectory();self.addCleanup(td.cleanup);self.stage=Path(td.name);self.key=self.stage/'identity';self.now=datetime.now(timezone.utc).replace(microsecond=0)
        subprocess.run(['age-keygen','-o',str(self.key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);self.recipient=subprocess.check_output(['age-keygen','-y',str(self.key)],text=True).strip()
        fixture=JournalTests();fixture.setUp();self.start=self.now-timedelta(seconds=10);self.finish=self.now-timedelta(seconds=8)
        config,pins=ActiveImageInventoryTests().config(b'VAULT_IMAGE_TAG=release-1\n');configraw=config.getvalue()
        with tarfile.open(fileobj=BytesIO(configraw),mode='r:gz') as archive:marker=archive.extractfile('.env.cnpg').read()
        self.intent=replace(fixture.i,created_at=self.start-timedelta(seconds=200),cnpg_sha256=a.j.digest(marker));self.fence='a'*64;self.media_phase='b'*64
        self.folder=self.stage/self.start.strftime('%Y%m%dT%H%M%SZ');self.folder.mkdir(mode=0o700)
        for name in ('auth','chat','media','calls'):self.encrypt(self.folder/f'{name}.dump.age',b'PGDMP synthetic '+name.encode())
        self.encrypt(self.folder/'config.tar.gz.age',configraw);stream=BytesIO()
        with tarfile.open(fileobj=stream,mode='w:gz') as archive:
            item=tarfile.TarInfo('synthetic-object');item.size=7;archive.addfile(item,BytesIO(b'fixture'))
        self.encrypt(self.folder/'media-objects.tar.gz.age',stream.getvalue())
        self.write(self.folder/'images.txt',('\n'.join([*pins,*[f'vault-chat/{app}:release-1' for app in a.receipt.APPLICATION_IMAGES]])+'\n').encode())
        self.write(self.folder/'SHA256SUMS',(''.join(f'{a.receipt.digest(self.folder/name)}  {name}\n' for name in sorted(a.receipt.MANIFEST_FILES))).encode());self.write(self.folder/'COMPLETE',b'2\n')
        manifest,arc=a.receipt.ciphertext_manifest(self.folder)
        top=a.ledger.q.expected_topology('ha');inventory=a.broker.BrokerInventory(top,tuple((n,uid(100+i)) for i,n in enumerate((top.client_service,top.metrics_service,top.peer_service))),tuple(a.broker.Broker(n,uid(200+i),pod,uid(300+i),'containerd://'+str(i+1)*64,0,pvc,uid(400+i),'pv-'+pvc) for i,(n,pod,pvc) in enumerate(zip(top.statefulsets,top.broker_pods,top.pvcs))))
        med=check(media_fixture());ids=(tuple((pod,'server-'+str(i)) for i,pod in enumerate(top.broker_pods)),(top.broker_pods[0],'cluster','stream'),(top.broker_pods[0],'cluster','consumer'))
        wm=a.wm.Watermark('2025-01-01T00:00:00Z','2025-01-01T00:00:01Z',9,8,8,8,8,8)
        before=a.wm.RoundEvidence(ids,wm,self.start-timedelta(seconds=130),self.start-timedelta(seconds=125));after=a.wm.RoundEvidence(ids,wm,self.finish+timedelta(seconds=1),self.finish+timedelta(seconds=2))
        self.doc={'version':1,'kind':'real-idle-ha-base-candidate','scope':'approved-real-provider','intent_sha256':a.j.digest(self.intent.encode()),'cluster_uid':self.intent.cluster_uid,'source_commit':self.intent.deployed_commit,
            'combined_sha256':self.intent.combined_sha256,'cnpg_sha256':self.intent.cnpg_sha256,'ha_sha256':self.intent.ha_sha256,'fence_sha256':self.fence,'media_phase_sha256':self.media_phase,
            'base_backup_id':self.folder.name,'base_manifest_sha256':manifest,'base_archive_bytes':arc,'watermark':asdict(wm),'before_phase':asdict(before),'after_phase':asdict(after),
            'broker_inventory':asdict(inventory),'media_identity':asdict(med),'backup_started':self.start,'backup_finished':self.finish,'activation':False,'backup_verified':False}
        self.seal()
    def write(self,path,raw):
        path.write_bytes(raw);path.chmod(0o600)
    def encrypt(self,path,raw):
        self.write(path,subprocess.check_output(['age','--recipient',self.recipient],input=raw))
    def seal(self):
        raw=a.private._canonical(self.doc);self.encrypt(self.stage/a.base.SIDE,raw)
        candidate={'version':1,'kind':'real-idle-backup-candidate','intent_sha256':a.j.digest(self.intent.encode()),'base_backup_id':self.folder.name,'base_manifest_sha256':self.doc['base_manifest_sha256'],
            'checkpoint_sha256':a.j.digest(raw),'checkpoint_ciphertext_sha256':a.receipt.digest(self.stage/a.base.SIDE),'activation':False,'backup_verified':False}
        raw=a.private._canonical(candidate);self.write(self.stage/'backup-candidate.json',raw);self.pin=a.j.digest(raw)
    def authenticate(self,**changes):
        return a.authenticate(**{**dict(directory=self.stage,identity=self.key,intent=self.intent,expected_candidate_sha256=self.pin,fence_sha256=self.fence,media_phase_sha256=self.media_phase,now=int(self.now.timestamp())),**changes})
    def test_actual_age_all_six_and_exact_marker_and_checkpoint(self):
        r=self.authenticate();self.assertFalse(r.restore_verified);self.assertEqual(r.candidate_sha256,self.pin);self.assertEqual(set(r.base_receipt['plaintext_sha256']),a.receipt.PLAINTEXT_FILES)
    def test_wrong_trusted_pin_and_tamper(self):
        with self.assertRaises(a.ledger.q.QuiesceError):self.authenticate(expected_candidate_sha256='0'*64)
        self.write(self.stage/a.base.SIDE,b'not age');with_error=(a.ledger.q.QuiesceError,a.safe.BundleVerificationError) if hasattr(a.safe,'BundleVerificationError') else (a.ledger.q.QuiesceError,RuntimeError)
        with self.assertRaises(with_error):self.authenticate()
    def test_valid_cipher_wrong_horizon_or_marker(self):
        self.doc['before_phase']['last_at']=self.start-timedelta(seconds=1);self.seal()
        with self.assertRaises(a.ledger.q.QuiesceError):self.authenticate()
        self.doc['before_phase']['last_at']=self.start-timedelta(seconds=125)
        self.intent=replace(self.intent,cnpg_sha256='f'*64);self.doc.update(cnpg_sha256=self.intent.cnpg_sha256,intent_sha256=a.j.digest(self.intent.encode()));self.seal()
        with self.assertRaises(a.ledger.q.QuiesceError):self.authenticate()
    def test_authenticated_duplicate_container_or_unacknowledged_stream_refused(self):
        rows=self.doc['broker_inventory']['brokers'];original=rows[1]['container_id'];rows[1]['container_id']=rows[0]['container_id'];self.seal()
        with self.assertRaises(a.ledger.q.QuiesceError):self.authenticate()
        rows[1]['container_id']=original;self.doc['before_phase']['watermark']['ack_stream']=7;self.seal()
        with self.assertRaises(a.ledger.q.QuiesceError):self.authenticate()
    def test_extra_symlink_and_corrupt_base_refused(self):
        (self.folder/'extra').symlink_to(self.key)
        with self.assertRaises(a.ledger.q.QuiesceError):self.authenticate()
        (self.folder/'extra').unlink();self.write(self.folder/'auth.dump.age',b'corrupt')
        with self.assertRaises(a.receipt.BackupReceiptError):self.authenticate()
if __name__=='__main__':unittest.main()
