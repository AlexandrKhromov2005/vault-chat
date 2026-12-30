import hashlib,io,json,os,tarfile,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from scripts.vps import archive,combined_backup_manifest as m,combined_backup_verify as v,siem_backup_receipt as siem,combined_image_inventory as img
from tests.ops.test_combined_backup_manifest import obj,B
from tests.ops import test_siem_backup_receipt as siem_fixtures
from tests.ops.test_siem_repository_archive import fixture,UUID
from tests.ops.test_siem_bundle_verify import FakeProcess,FakeTimer

POSTGRES='ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:'+'a'*64
OPERATOR='ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:'+'b'*64

def tar_bytes(config=True,tamper=None):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode='w:gz') as t:
        def add(name,data=None,mode=None):
            info=tarfile.TarInfo(name);info.uid=0;info.gid=0;info.mode=mode if mode is not None else (0o700 if data is None else 0o600)
            if data is None:info.type=tarfile.DIRTYPE;t.addfile(info)
            else:info.size=len(data);t.addfile(info,io.BytesIO(data))
        if config:
            add('.env.vps',b'VAULT_IMAGE_TAG=synthetic\n');add('.env.push',b'synthetic fixture\n');add('.env.cnpg',json.dumps({'version':1,'postgres_image':POSTGRES,'operator_image':OPERATOR,'storage_profile':'four-independent-strict-sync-3','nats_profile':'standalone'}).encode());add('.env.nats_ha',archive.NATS_HA_MARKER_CONTENT)
            add('secrets');
            for name in sorted(archive.NATS_HA_ROUTE_DIRS):
                if tamper=='missing-dir' and name=='secrets/nats-routes/ca':continue
                add(name)
            for name in sorted(archive.NATS_HA_ROUTE_FILES):
                if tamper=='missing-route' and name.endswith('ca.key'):continue
                add(name,b'fixture only',0o644 if tamper=='public-route' and name.endswith('ca.key') else 0o600)
        else:add('objects');add('objects/fixture',b'fixture')
        if tamper=='traversal':add('../invalid',b'fixture')
    return out.getvalue()

def payloads(tamper=None):
    f=siem_fixtures.SiemBackupReceiptTests();f.setUp();f.manifest_obj['snapshot'].update(uuid=UUID,indices=['vault-siem-2026.12.24'],shards={'total':1,'successful':1,'failed':0})
    f.manifest_obj['snapshot']['name']='vault-siem-20261226t130000z';f.manifest_obj['backup_id']='20261226T130000Z';f.manifest_obj['repository'].update(name='vault-siem-repo-20261226t130000z',location=siem.REPOSITORY_ROOT+'/20261226T130000Z/repository');f.manifest_obj['snapshot'].update(started_at=B+10,completed_at=B+40)
    if tamper=='late-siem':f.manifest_obj['snapshot']['completed_at']=B+100
    data={name:b'PGDMP synthetic fixture' for name in m.FILES if name.endswith('.dump.age')};data.update({'config.tar.gz.age':tar_bytes(tamper=tamper),'media-objects.tar.gz.age':tar_bytes(False),'images.txt':('\n'.join((POSTGRES,OPERATOR,m.PIN,img.siem_staging.OPENSEARCH_IMAGE,img.siem_staging.COLLECTOR_IMAGE,*('vault-chat/'+name+':synthetic' for name in img.APP_NAMES if tamper!='missing-gateway' or name!='gateway')))+'\n').encode(),'siem-manifest.json.age':siem.canonical_json(f.manifest_obj).encode(),'siem-repository.tar.gz.age':fixture()})
    if tamper=='not-pgdump':data['auth.dump.age']=b'not a dump'
    return data

def build_manifest(data,cipher):
    d=obj();d['checkpoint'].update(backup_finished=B+60,checkpoint_after=B+65);d['artifacts']={name:{'bytes':len(cipher[name]),'sha256':hashlib.sha256(cipher[name]).hexdigest(),'plaintext_sha256':hashlib.sha256(value).hexdigest()} for name,value in data.items()}
    receipt=siem.build_receipt(data['siem-manifest.json.age'].decode(),{name:siem.hash_artifact(cipher[name]) for name in siem.BUNDLE_FILES},B+110);d['siem_receipt_sha256']=siem.sha256_text(receipt)
    return m.canonical(d),receipt

class Verify(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.base=Path(self.tmp.name);self.root=self.base/'20261226T130000Z';self.root.mkdir(mode=0o700);self.identity=self.base/'key';self.identity.write_bytes(b'fake private identity');self.identity.chmod(0o600)
    def populate(self,tamper=None,complete=True):
        self.data=payloads(tamper);cipher={name:(b'fake ciphertext '+name.encode()) if name!='images.txt' else value for name,value in self.data.items()};raw,receipt=build_manifest(self.data,cipher);self.raw=raw
        for name,value in {**cipher,v.MANIFEST:b'fake manifest ciphertext',v.SIEM_RECEIPT:receipt.encode(),**({v.COMPLETE:b'3\n'} if complete else {})}.items():p=self.root/name;p.write_bytes(value);p.chmod(0o600)
    def verify(self,*,expected=None,code=0,complete=True):
        values=[self.raw.encode()]+[self.data[name] for name in m.FILES if name!='images.txt'];processes=[(FakeProcess(value,code if i==len(values)-1 else 0),FakeTimer()) for i,value in enumerate(values)]
        with patch.object(v.private,'_age',side_effect=processes):return v.verify(str(self.root),str(self.identity),expected or hashlib.sha256(self.raw.encode()).hexdigest(),now=B+130,require_complete=complete)
    def test_exact_authenticated_complete(self):
        self.populate();r=self.verify();self.assertTrue(r.complete);self.assertEqual(r.siem_snapshot_uuid,UUID)
        with self.assertRaises(v.VerificationError):self.verify(code=1)
    def test_incomplete_prepublication_is_distinct(self):
        self.populate(complete=False);self.assertFalse(self.verify(complete=False).complete)
        with self.assertRaises(v.VerificationError):self.verify()
    def test_tampering_and_untrusted_digest(self):
        self.populate()
        with self.assertRaises(v.VerificationError):self.verify(expected='0'*64)
        (self.root/'auth.dump.age').write_bytes(b'changed')
        with self.assertRaises(v.VerificationError):self.verify()
    def test_private_paths_no_symlink(self):
        self.populate();p=self.root/'calls.dump.age';p.chmod(0o644)
        with self.assertRaises(v.VerificationError):self.verify()
    def test_format_and_time_fail_closed(self):
        for tamper in ('missing-route','missing-dir','public-route','traversal','not-pgdump','late-siem','missing-gateway'):
            with self.subTest(tamper=tamper):
                self.populate(tamper)
                with self.assertRaises(v.VerificationError):self.verify()
