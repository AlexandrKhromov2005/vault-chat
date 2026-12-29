"""Actual framed source child and independent receipt chain; cluster/provider mocked."""
from dataclasses import asdict,replace
from datetime import datetime,timezone
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock,patch

from scripts.vps import (cnpg_nats_post_drain_channel as rpc,cnpg_nats_post_drain_launcher as launch,
                         cnpg_nats_post_drain_entry as entry)
from tests.ops.test_cnpg_nats_post_fence_launcher import PostFenceLauncherTests
from tests.ops.test_nats_cutover_edge_fence import uid

j,d,m,private,t=rpc.j,rpc.drain,rpc.m,rpc.private,rpc.t
CHILD='''
import json,pathlib,sys
from scripts.vps import cnpg_nats_post_drain_channel as r
root=pathlib.Path(sys.argv[1]);p=r.Pin.decode(sys.argv[2].encode());c=r.Client(r.rpc.Channel(0,1),session=p.session,probe_id=p.fence_pin.source_pin.probe_id)
assert r.j.digest(c.prior_external(p.fence_pin.external_sha256))==p.fence_pin.external_sha256
assert not c.outside_observer().reachable;assert not c.outside_observer().reachable
attempt=c.retain(r.KINDS[0],(root/'drain-attempt').read_bytes())
base=json.loads((root/'base-pin').read_bytes());assert base['drain_attempt_sha256']==attempt
text=c.base(base);cp=json.loads((root/'cp-pin').read_bytes());assert r.j.digest(text.encode())==cp['base_receipt_sha256']
assert c.checkpoint(cp,text).checkpoint_sha256==cp['checkpoint_sha256']
assert not c.outside_observer().reachable
candidate=c.retain(r.KINDS[1],(root/'drain-candidate').read_bytes())
assert not c.outside_observer().reachable
c.finish({'status':'real-source-post-authenticated-backup-candidate','candidate_sha256':candidate,'backup_id':base['backup_id'],
          'checkpoint_sha256':cp['checkpoint_sha256'],'applications_resumed':True,'activation':False,'restore_verified':False,'data_rollback':False})
'''


class DrainLauncherTests(unittest.TestCase):
    def setUp(self):
        f=PostFenceLauncherTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;x=f.fixture
        initial=rpc.prior.prior_store(x.dir,f.pin);st=rpc.prior.Store(f.newdir,pin=f.pin,prior=initial)
        attempt=st.retain(rpc.prior.KINDS[0],f.attempt);proof=st.retain(rpc.prior.KINDS[1],f.proof)
        self.pin=rpc.Pin(f.pin,'9'*64,'7'*32,attempt,proof);self.journal=x.args['journal']
        self.directory=x.root/'drain-evidence';self.directory.mkdir(mode=0o700)
        self.artifact=x.root/'drain-artifacts';self.artifact.mkdir(mode=0o700)
        self.age=x.root/'age';self.age.write_bytes(b'fake fixture key');self.age.chmod(0o600)
        self.states=tuple(sorted((d.q.DeploymentState(d.q.NAMESPACE,old.name,old.uid,old.replicas,
            tuple(d.q.PodIdentity(old.name+'-new-'+str(i),uid(1000+n*16+i)) for i in range(old.replicas)),True)
            for n,old in enumerate(self.journal.identity.deployments)),key=lambda s:s.name))
        self.attempt_doc={'version':1,'kind':'real-source-post-drain-attempt','scope':m.SCOPE,'cluster_uid':x.record.cluster_uid,
            'runtime_identity_sha256':f.pin.source_pin.runtime_sha256,'candidate_sha256':f.pin.candidate_sha256,
            'fence_attempt_sha256':attempt,'fence_proof_sha256':proof,'operation_id':self.pin.operation_id,
            'applications':[asdict(s) for s in self.states],'activation':False,'data_rollback':False}
        self.attempt=private._canonical(self.attempt_doc)
        self.base={'backup_id':'20261229T031000Z','manifest_sha256':'5'*64,'archive_bytes':1234,'drain_attempt_sha256':j.digest(self.attempt)}
        self.text='fixture retained base receipt';self.cp={**self.base,'base_receipt_sha256':j.digest(self.text.encode()),
            'checkpoint_sha256':'4'*64,'ciphertext_sha256':'3'*64,'ciphertext_bytes':512,'journal_sha256':j.digest(self.journal.encode())}
        self.candidate_doc={k:v for k,v in self.attempt_doc.items() if k not in ('applications','fence_attempt_sha256')}
        self.candidate_doc.update(kind='real-source-post-authenticated-backup-candidate',restore_verified=False,**self.cp)
        self.candidate=private._canonical(self.candidate_doc)
        for name,value in [('drain-attempt',self.attempt),('drain-candidate',self.candidate),('base-pin',private._canonical(self.base)),('cp-pin',private._canonical(self.cp))]:
            (f.inputs/name).write_bytes(value)
        f.observer.observe_fence=Mock(side_effect=lambda:m.OutsideFence(x.probe_id,datetime.now(timezone.utc),False))
        self.auth=Mock();self.auth.key_fingerprint=rpc.artifacts.meta._fingerprint(self.age.stat());self.auth.base.return_value=self.text
        self.auth.checkpoint.return_value=rpc.artifacts.envelope.AuthenticatedCheckpoint(self.cp['checkpoint_sha256'],self.cp['ciphertext_sha256'],512,self.base['manifest_sha256'],self.cp['journal_sha256'])

    def remote_read(self,args):
        known={str(launch.ROOT/d.ATTEMPT):j.digest(self.attempt),str(launch.ROOT/d.NAME):j.digest(self.candidate)}
        if args[0]=='sha256sum' and len(args)==3 and args[2] in known:return known[args[2]]+'  '+args[2]+'\n'
        return self.f.remote_read(args)

    def remote_command(self,args):
        self.assertIn('scripts.vps.cnpg_nats_post_drain_entry',args);self.assertEqual(rpc.Pin.decode(args[-1].encode()),self.pin)
        self.assertNotIn(self.f.creds.password,str(args));self.assertNotIn(str(self.age),str(args))
        return [sys.executable,'-B','-c',CHILD,str(self.f.inputs),self.pin.encode().decode()]

    def run_launcher(self,**changes):
        f=self.f;vals=dict(ssh=f.fixture.ssh,pin=self.pin,observer=f.observer,credentials=f.creds,journal=self.journal,
                    prior_directory=f.fixture.dir,fence_directory=f.newdir,evidence_directory=self.directory,
                    artifact_directory=self.artifact,age_identity=self.age);vals.update(changes)
        with patch.object(t.PinnedSsh,'read',side_effect=self.remote_read),patch.object(t.PinnedSsh,'command',side_effect=self.remote_command), \
             patch.object(rpc.artifacts,'Authenticator',return_value=self.auth) as authenticator:
            result=launch.launch(**vals)
        authenticator.assert_called_once();return result

    def test_actual_child_roundtrip_terminal_and_hashes(self):
        result=self.run_launcher();self.assertEqual(result['candidate_sha256'],j.digest(self.candidate));self.assertTrue(result['applications_resumed'])
        self.assertFalse(result['activation']);self.assertFalse(result['restore_verified'])
        self.auth.base.assert_called_once_with(self.base);self.auth.checkpoint.assert_called_once_with(self.cp,self.text)
        self.assertEqual(self.auth.verify_complete.call_count,3)
        self.assertEqual(len(list(self.directory.iterdir())),3)
        self.assertEqual(result['completion_sha256'],j.digest((self.directory/rpc.COMPLETION_NAME).read_bytes()))

    def test_reopen_prior_requires_both_exact_pins_and_is_read_only(self):
        f=self.f;prev=rpc.prior.prior_store(f.fixture.dir,f.pin)
        vals=dict(pin=f.pin,prior=prev,attempt_sha256=self.pin.fence_attempt_sha256,proof_sha256=self.pin.fence_proof_sha256)
        store=rpc.prior.Store.reopen(f.newdir,**vals);self.assertTrue(store.sealed)
        with self.assertRaises(Exception):store.retain(rpc.prior.KINDS[0],f.attempt)
        with self.assertRaises(Exception):rpc.prior.Store.reopen(f.newdir,**{**vals,'proof_sha256':'0'*64})
        (f.newdir/(rpc.prior.KINDS[0]+'.json')).write_bytes(b'tampered')
        with self.assertRaises(Exception):rpc.prior.Store.reopen(f.newdir,**vals)

    def test_fake_candidate_not_authenticated(self):
        (self.f.inputs/'drain-candidate').write_bytes(private._canonical({**self.candidate_doc,'ciphertext_sha256':'0'*64}))
        with self.assertRaises(Exception):self.run_launcher()
        self.assertTrue((self.directory/(rpc.KINDS[0]+'.json')).exists());self.assertFalse((self.directory/(rpc.KINDS[1]+'.json')).exists())

    def test_untrusted_application_snapshot_stops_before_auth(self):
        doc=json.loads(self.attempt);doc['applications'][0]['uid']='invalid'
        (self.f.inputs/'drain-attempt').write_bytes(private._canonical(doc))
        with self.assertRaises(Exception):self.run_launcher()
        self.auth.base.assert_not_called();self.assertEqual(list(self.directory.iterdir()),[])

    def test_authentication_failure_never_retains_candidate(self):
        self.auth.checkpoint.side_effect=RuntimeError('test rejection')
        with self.assertRaises(Exception):self.run_launcher()
        self.assertTrue((self.directory/(rpc.KINDS[0]+'.json')).is_file());self.assertFalse((self.directory/(rpc.KINDS[1]+'.json')).exists())

    def test_missing_remote_candidate_cannot_claim_completion(self):
        remote=self.remote_read
        self.remote_read=lambda args: '0'*64+'  '+args[2]+'\n' if args==['sha256sum','--',str(launch.ROOT/d.NAME)] else remote(args)
        with self.assertRaises(Exception):self.run_launcher()
        self.assertTrue((self.directory/(rpc.KINDS[1]+'.json')).is_file())
        self.assertFalse((self.directory/rpc.COMPLETION_NAME).exists())

    def test_bad_prior_and_key_fail_before_ssh(self):
        with patch.object(t.PinnedSsh,'read') as read,patch.object(t.PinnedSsh,'command') as cmd:
            with self.assertRaises(Exception):self.run_launcher(pin=replace(self.pin,fence_proof_sha256='0'*64))
            with self.assertRaises(Exception):self.run_launcher(age_identity=self.artifact/'missing')
            read.assert_not_called();cmd.assert_not_called()

    def test_entry_unavailable_provider_does_not_create_stage_or_run_drain(self):
        p=self.pin;client=Mock();args={k:v for k,v in self.f.fixture.args.items() if k!='outside_observer'}
        stage=self.f.fixture.root/'would-be-stage'
        with patch.object(entry.source,'source_inputs',return_value=args),patch.object(d.fence,'require_fenced'), \
             patch.object(d.target,'TargetTransport'),patch.object(d,'_ready',return_value=(object(),self.states)), \
             patch.object(d.backend,'Backend'),patch.object(d.q,'_read_consumer_health',side_effect=RuntimeError('no provider')), \
             patch.object(rpc.artifacts,'stage_path',return_value=stage),patch.object(d,'execute') as execute:
            with self.assertRaises(RuntimeError):entry.operate(p,client,args['cluster'])
        execute.assert_not_called();self.assertFalse(stage.exists())


if __name__=='__main__':unittest.main()
