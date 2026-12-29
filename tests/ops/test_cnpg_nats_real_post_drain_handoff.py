"""Independent terminal evidence and actual age handoff using synthetic formats."""
from dataclasses import asdict
from datetime import datetime,timedelta,timezone
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import unittest
from unittest.mock import patch

from scripts.vps import cnpg_nats_real_post_drain_handoff as h
from tests.ops.test_cnpg_nats_post_drain_launcher import DrainLauncherTests
from tests.ops.test_cnpg_backup_receipt import ActiveImageInventoryTests
from tests.ops.test_nats_combined_backup_receipt import CombinedBackupBinding
from scripts.vps import nats_combined_backup_receipt as binding

rpc,a,j,private=h.rpc,h.a,h.j,h.private


class HandoffTests(unittest.TestCase):
    def setUp(self):
        x=DrainLauncherTests();x.setUp();self.addCleanup(x.doCleanups);self.x=x
        self.root=x.f.fixture.root;self.previous=rpc.prior.prior_store(x.f.fixture.dir,x.pin.fence_pin)
        self.fenced=rpc.prior.Store.reopen(x.f.newdir,pin=x.pin.fence_pin,prior=self.previous,
               attempt_sha256=x.pin.fence_attempt_sha256,proof_sha256=x.pin.fence_proof_sha256)
        self.store=rpc.Store(x.directory,pin=x.pin,fenced=self.fenced,journal=x.journal)
        self.store.retain(rpc.KINDS[0],x.attempt)
        self.dest=self.root/'destination';self.dest.mkdir(mode=0o700)

    def terminal(self,candidate=None):
        x=self.x;candidate=candidate or x.candidate;digest=self.store.retain(rpc.KINDS[1],candidate)
        doc=json.loads(candidate);result={'status':'real-source-post-authenticated-backup-candidate','candidate_sha256':digest,
             'backup_id':doc['backup_id'],'checkpoint_sha256':doc['checkpoint_sha256'],'applications_resumed':True,
             'activation':False,'restore_verified':False,'data_rollback':False}
        return self.store._seal_completion(result)

    def reopen(self,sha):
        return rpc.Store.reopen(self.x.directory,pin=self.x.pin,fenced=self.fenced,journal=self.x.journal,completion_sha256=sha)

    def test_completion_not_inferred_from_candidate(self):
        self.store.retain(rpc.KINDS[1],self.x.candidate)
        with self.assertRaises(Exception):self.reopen(j.digest(self.x.candidate))
        self.assertFalse((self.x.directory/rpc.COMPLETION_NAME).exists())

    def test_reopen_exact_terminal_and_immutable(self):
        sha=self.terminal();store=self.reopen(sha);self.assertEqual(store.verify_complete(),self.store.verify_complete())
        self.assertTrue(store.sealed)
        with self.assertRaises(Exception):store.retain(rpc.KINDS[0],self.x.attempt)
        with self.assertRaises(Exception):self.reopen('0'*64)
        terminal=self.x.directory/rpc.COMPLETION_NAME;raw=terminal.read_bytes();doc=json.loads(raw);doc['source_exit_verified']=1
        modified=private._canonical(doc);terminal.write_bytes(modified)
        with self.assertRaises(Exception):self.reopen(j.digest(modified))
        terminal.write_bytes(raw);(self.x.directory/(rpc.KINDS[0]+'.json')).write_bytes(b'tampered')
        with self.assertRaises(Exception):self.reopen(sha)

    def fixture_age(self,scope):
        """Real age and format validation; fabricated fixture bracket, never provider evidence."""
        age=shutil.which('age');keygen=shutil.which('age-keygen')
        if not age or not keygen:self.skipTest('age toolchain unavailable')
        self.x.age.unlink();subprocess.run([keygen,'-o',str(self.x.age)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        recipient=subprocess.check_output([keygen,'-y',str(self.x.age)],stderr=subprocess.DEVNULL,text=True).strip()
        start=datetime.now(timezone.utc)-timedelta(seconds=30);finish=start+timedelta(seconds=15)
        base=self.x.artifact/start.strftime('%Y%m%dT%H%M%SZ');base.mkdir(mode=0o700)
        companion=self.x.artifact/('companion-'+base.name);companion.mkdir(mode=0o700)
        def put(path,data):path.write_bytes(data);path.chmod(0o600)
        config,pins=ActiveImageInventoryTests().config(b'VAULT_IMAGE_TAG=fixture\n');objects=io.BytesIO()
        with tarfile.open(fileobj=objects,mode='w:gz') as archive:
            item=tarfile.TarInfo('synthetic-object');item.size=3;archive.addfile(item,io.BytesIO(b'abc'))
        for name in a.receipt.FILES:
            data=config.getvalue() if name=='config.tar.gz.age' else objects.getvalue() if name=='media-objects.tar.gz.age' else b'PGDMPsynthetic-format-only'
            put(base/name,subprocess.run([age,'--recipient',recipient],input=data,stdout=subprocess.PIPE,check=True).stdout)
        put(base/'images.txt',('\n'.join([*pins,*[f'docker.io/vault-chat/{app}:fixture' for app in a.receipt.APPLICATION_IMAGES]])+'\n').encode())
        put(base/'COMPLETE',b'2\n');put(base/'SHA256SUMS',''.join(f'{a.receipt.digest(base/n)}  {n}\n' for n in sorted(a.receipt.MANIFEST_FILES)).encode())
        manifest,n=a.receipt.ciphertext_manifest(base);text=json.dumps(a.receipt.authenticate(base,self.x.age,age=age),sort_keys=True,separators=(',',':'))
        args,w=CombinedBackupBinding().fixture();args.update(journal=self.x.journal,base_directory=base,base_receipt_text=text,start=start,finish=finish,scope=scope)
        with patch.object(binding.cp,'verify_bracket',return_value=w),patch.object(a.envelope.locked,'_guard'):
            sha=a.envelope.seal(root=self.root,lock_fd=9,directory=companion,recipient=recipient,age_binary=age,**args)
        cipher=companion/a.envelope.NAME;cp={'backup_id':base.name,'manifest_sha256':manifest,'archive_bytes':n,'drain_attempt_sha256':j.digest(self.x.attempt),
               'base_receipt_sha256':j.digest(text.encode()),'checkpoint_sha256':sha,'ciphertext_sha256':a.receipt.digest(cipher),
               'ciphertext_bytes':cipher.stat().st_size,'journal_sha256':j.digest(self.x.journal.encode())}
        # Terminal scope is a fabricated test-only schema; actual decrypted scope
        # is still authenticated and independently checked by the handoff guard.
        obj={**self.x.candidate_doc,**cp};terminal=self.terminal(private._canonical(obj))
        put(self.x.artifact/'base-authentication.json',text.encode())
        result=a.envelope.AuthenticatedCheckpoint(sha,cp['ciphertext_sha256'],cp['ciphertext_bytes'],manifest,cp['journal_sha256'])
        put(self.x.artifact/'checkpoint-authentication.json',private._canonical(asdict(result)))
        self.destination=self.dest/base.name
        return terminal,age

    def prepare(self,sha,age):
        x=self.x;return h.prepare(pin=x.pin,journal=x.journal,completion_sha256=sha,prior_directory=x.f.fixture.dir,
               fence_directory=x.f.newdir,evidence_directory=x.directory,artifact_directory=x.artifact,
               age_identity=x.age,destination=self.destination,age_binary=age)

    def test_actual_age_handoff_and_no_activation(self):
        sha,age=self.fixture_age('approved-real-provider');result=self.prepare(sha,age)
        self.assertEqual(result['scope'],'approved-real-provider');self.assertEqual(result['completion_sha256'],sha)
        self.assertFalse(result['activation']);self.assertFalse(result['restore_verified'])
        self.assertTrue((self.destination/h.handoff.READY).is_file());self.assertFalse((self.destination/'COMPLETE').exists())
        with self.assertRaises(FileExistsError):self.prepare(sha,age)

    def test_authenticated_synthetic_scope_is_not_real_handoff(self):
        sha,age=self.fixture_age('synthetic-fixture')
        with self.assertRaisesRegex(Exception,'scope differs'):self.prepare(sha,age)
        self.assertFalse(self.destination.exists())

    def test_tampered_checkpoint_receipt_fails_before_decrypt(self):
        sha,age=self.fixture_age('approved-real-provider');(self.x.artifact/'checkpoint-authentication.json').write_bytes(b'tampered')
        with patch.object(h.handoff,'prepare') as prepare, self.assertRaises(Exception):self.prepare(sha,age)
        prepare.assert_not_called();self.assertFalse(self.destination.exists())


if __name__=='__main__':unittest.main()
