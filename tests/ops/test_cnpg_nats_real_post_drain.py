"""Real-scope drain/capture ordering and fail-closed callback contracts."""
from dataclasses import replace
from datetime import datetime,timezone
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch,Mock

from scripts.vps import cnpg_nats_real_post_drain as d
from tests.ops.test_cnpg_nats_real_migration import RealMigrationTests
from tests.ops.test_nats_cutover_edge_fence import uid


class RealPostDrainTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.parent=Path(temp.name);self.root=self.parent/'root';self.root.mkdir()
        self.args,_,_=RealMigrationTests().fixture(self.root);self.record=self.args['record'];self.args['cluster'].kubectl=Mock()
        self.stage=self.parent/'stage';self.stage.mkdir();self.directory=self.stage/'20261229T000000Z';self.directory.mkdir()
        self.states=tuple(d.q.DeploymentState(d.q.NAMESPACE,x.name,x.uid,x.replicas,
            tuple(d.q.PodIdentity(x.name+'-new-'+str(i),uid(1000+n*16+i)) for i in range(x.replicas)),True)
            for n,x in enumerate(self.args['journal'].identity.deployments))
        items=[SimpleNamespace(name=s.name,uid=s.uid,replicas=s.replicas,original_pods=s.pods) for s in self.states]
        self.producer=Mock();self.producer.evidence=SimpleNamespace(stopped=tuple(x for x in items if x.name!='auth'),
           preserved_auth=next(x for x in items if x.name=='auth'),provider_preflight=object())
        self.handle=Mock();self.backend=Mock();self.retained=[];self.manifest='9'*64;self.size=1024;self.checkpoint='8'*64;self.text='exact independent base receipt'
        self.mock(d.locked,'_guard');self.mock(d.base,'_private_dir');self.mock(d.base,'_config_paths');self.mock(d.base,'_env',return_value=(b'exact-env','image','age1fixture'))
        self.mock(d.runtime,'verify_paired_runtime',return_value={'activation':False,'identity_sha256':d.j.digest(self.record.encode())})
        self.mock(d.fence,'require_fenced',return_value='fence');self.mock(d.target,'TargetTransport',return_value=Mock())
        self.mock(d,'PinnedAppTransport',return_value=Mock());self.mock(d.backend,'Backend',return_value=self.backend)
        self.mock(d,'_stores',return_value=self.record);self.mock(d,'_ready',return_value=('snapshot',self.states))
        self.mock(d.private,'_read',side_effect=lambda root,name:(root/name).read_bytes());self.mock(d.private,'_write',side_effect=self.write)
        self.mock(d.q,'quiesce',return_value=self.producer);self.mock(d.final,'stop_final_auth',return_value=self.handle)
        now=datetime.now(timezone.utc);self.bracket=d.base.Bracket(self.directory,object(),object(),now,now,object());self.mock(d.base,'capture',return_value=self.bracket)
        self.mock(d.cp,'capture',return_value=object());self.mock(d.cp,'verify_bracket')
        self.mock(d.receipt,'ciphertext_manifest',return_value=(self.manifest,self.size));self.mock(d.receipt,'_parse_receipt',return_value={'cnpg_active':True,'manifest_sha256':self.manifest,'archive_bytes':self.size})
        self.mock(d.envelope,'seal',side_effect=self.seal)
    def mock(self,obj,name,**kwargs):
        p=patch.object(obj,name,**kwargs);v=p.start();self.addCleanup(p.stop);return v
    def write(self,root,name,raw):
        with (root/name).open('xb') as out:out.write(raw)
    def retain(self,kind,raw):
        self.retained.append((kind,raw));return d.j.digest(raw)
    def seal(self,**kwargs):
        self.handle.resume.assert_not_called();self.assertEqual(kwargs['base_receipt_text'],self.text)
        (kwargs['directory']/d.envelope.NAME).write_bytes(b'cipher fixture');return self.checkpoint
    def base_auth(self,pin):
        self.handle.resume.assert_not_called();self.assertEqual(pin['manifest_sha256'],self.manifest);return self.text
    def checkpoint_auth(self,pin,text):
        self.handle.resume.assert_not_called();self.assertEqual(text,self.text)
        return d.envelope.AuthenticatedCheckpoint(pin['checkpoint_sha256'],pin['ciphertext_sha256'],pin['ciphertext_bytes'],pin['manifest_sha256'],pin['journal_sha256'])
    def run_drain(self,**changes):
        args=dict(lock_fd=8,stage_root=self.stage,operation_id='1'*32,intent_sha256='1'*64,start_sha256='2'*64,candidate_sha256='3'*64,
                  external_raw=b'prior-external',external_sha256='4'*64,challenge=d.fence.e.Challenge('a'*64,'b'*64,'c'*64),
                  attempt_sha256='5'*64,proof_sha256='6'*64,retain=self.retain,base_authenticator=self.base_auth,
                  checkpoint_authenticator=self.checkpoint_auth,**self.args);args.update(changes);return d.execute(**args)
    def test_exact_capture_and_auth_before_auth_first_resume(self):
        result=self.run_drain();self.assertEqual(result['status'],'real-source-post-authenticated-backup-candidate');self.assertTrue(result['applications_resumed']);self.assertFalse(result['activation']);self.assertFalse(result['restore_verified'])
        self.assertEqual([x[0] for x in self.retained],['real-post-drain-attempt','real-post-authenticated-backup-candidate']);self.handle.resume.assert_called_once_with(self.backend)
        self.assertEqual(d.j.digest((self.root/d.NAME).read_bytes()),result['candidate_sha256']);d.q.quiesce.assert_called_once();d.base.capture.assert_called_once()
        with self.assertRaises(d.q.QuiesceError):self.run_drain()
        d.q.quiesce.assert_called_once()
    def test_real_scope_and_planned_fence_before_drain(self):
        with self.assertRaises(d.q.QuiesceError):self.run_drain(record=replace(self.record,scope='synthetic-fixture'))
        d.fence.require_fenced.side_effect=TimeoutError()
        with self.assertRaises(TimeoutError):self.run_drain()
        d.q.quiesce.assert_not_called();self.assertFalse((self.root/d.ATTEMPT).exists())
    def test_independent_intent_retention_failure_never_quiesces(self):
        with self.assertRaises(d.q.QuiesceError):self.run_drain(retain=lambda kind,raw:'0'*64)
        self.assertTrue((self.root/d.ATTEMPT).exists());d.q.quiesce.assert_not_called()
    def test_missing_real_provider_preflight_recovers_before_final_auth(self):
        self.producer.evidence.provider_preflight=None
        with self.assertRaises(d.q.QuiesceError):self.run_drain()
        self.producer.resume.assert_called_once_with(self.backend,timeout=300);d.final.stop_final_auth.assert_not_called()
    def test_base_authentication_failure_resumes_no_candidate(self):
        with self.assertRaises(RuntimeError):self.run_drain(base_authenticator=Mock(side_effect=RuntimeError))
        self.handle.resume.assert_called_once_with(self.backend);d.envelope.seal.assert_not_called();self.assertFalse((self.root/d.NAME).exists())
    def test_companion_identity_mismatch_resumes_no_candidate(self):
        with self.assertRaises(d.q.QuiesceError):self.run_drain(checkpoint_authenticator=lambda pin,text:'untrusted')
        self.handle.resume.assert_called_once_with(self.backend);self.assertFalse((self.root/d.NAME).exists())
    def test_guard_marker_pending_including_dangling_symlink(self):
        for name in (d.ATTEMPT,d.NAME):
            with tempfile.TemporaryDirectory() as root:
                root=Path(root);(root/name).symlink_to('absent')
                with self.assertRaises(d.j.JournalError):d.j.require_no_pending(root)


if __name__=='__main__':unittest.main()
