"""Final independent source child framing with synthetic fixtures, no VPS IO."""
from dataclasses import asdict,replace
from datetime import datetime,timezone
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch,Mock

from scripts.vps import (cnpg_nats_real_final_exposure_channel as r,cnpg_nats_real_final_exposure_launcher as launch,
                         cnpg_nats_real_final_exposure_entry as entry)
from tests.ops.test_cnpg_nats_real_post_restore_verify import VerifyRealRestore
from tests.ops.test_nats_cutover_edge_fence import uid

j,p,t,m,x=r.j,r.private,r.t,r.m,r.final
CHILD='''
import json,pathlib,sys
from scripts.vps import cnpg_nats_real_final_exposure_channel as r
root=pathlib.Path(sys.argv[1]);pin=r.Pin.decode(sys.argv[2].encode());sp=pin.drain_pin.fence_pin.source_pin
client=r.Client(r.rpc.Channel(0,1),session=pin.session,probe_id=sp.probe_id)
for kind in r.DOCS:assert r.j.digest(client.document(kind,pin.doc_hash(kind)))==pin.doc_hash(kind)
assert not client.outside_observer().reachable
proof=(root/'proof').read_bytes();assert client.retain(r.KINDS[0],proof)==pin.restore_proof_sha256
core={'version':1,'scope':r.m.SCOPE,'cluster_uid':sp.cluster_uid,'activation':False}
intent=r.private._canonical({**core,'kind':'real-source-final-exposure-intent','runtime_identity_sha256':sp.runtime_sha256,'operation_id':pin.drain_pin.operation_id,
 'restore_proof_sha256':pin.restore_proof_sha256,'backup_candidate_sha256':pin.backup_candidate_sha256,'completion_sha256':pin.completion_sha256,
 'probe_id':sp.probe_id,'challenge_sha256':r.final.e._challenge(r.final.e.Challenge(**sp.challenge)),'data_rollback':False})
(root/'intent').write_bytes(intent);ih=client.retain(r.KINDS[1],intent)
assert not client.outside_observer().reachable
start=r.private._canonical({**core,'kind':'real-source-final-exposure-start','intent_sha256':ih,'restore_proof_sha256':pin.restore_proof_sha256,
 'created_at':r.private._now(),'request':json.loads((root/'request').read_bytes()),'data_rollback':False})
(root/'start').write_bytes(start);sh=client.retain(r.KINDS[2],start)
assert not client.outside_observer().reachable
ob=client.confirm();ext=r.private._canonical({**core,'kind':'real-source-final-exposure-external-read','intent_sha256':ih,'start_sha256':sh,'proof':r.asdict(ob)})
eh=client.retain(r.KINDS[3],ext)
reads=[r.asdict(client.gateway_reader(r.m.q.PodIdentity(**pod))) for pod in json.loads((root/'pods').read_bytes())]
if (root/'tamper').exists():reads[0]['new_message_sha256']='0'*64
candidate=r.private._canonical({**core,'kind':'real-source-final-exposure-candidate','runtime_identity_sha256':sp.runtime_sha256,'intent_sha256':ih,'start_sha256':sh,
 'restore_proof_sha256':pin.restore_proof_sha256,'external_sha256':eh,'gateway_reads':reads,'independent_restore_pair_verified':True,'data_rollback':False})
(root/'candidate').write_bytes(candidate);ch=client.retain(r.KINDS[4],candidate)
client.finish({'status':'real-source-final-exposure-candidate','candidate_sha256':ch,'restore_proof_sha256':pin.restore_proof_sha256,'activation':False,'data_rollback':False})
'''


class FinalLauncherTests(unittest.TestCase):
    def setUp(self):
        v=VerifyRealRestore();v.setUp();self.addCleanup(v.doCleanups);self.v=v;self.f=v.x.f;z=v.x;args=v.args
        previous=r.drain_rpc.prior.prior_store(self.f.fixture.dir,z.pin.fence_pin)
        fenced=r.drain_rpc.prior.Store.reopen(self.f.newdir,pin=z.pin.fence_pin,prior=previous,attempt_sha256=z.pin.fence_attempt_sha256,proof_sha256=z.pin.fence_proof_sha256)
        ds=r.drain_rpc.Store(z.directory,pin=z.pin,fenced=fenced,journal=z.journal);ds.retain(r.drain_rpc.KINDS[0],z.attempt);ds.retain(r.drain_rpc.KINDS[1],z.candidate)
        terminal=ds._seal_completion(v.terminal['result']);self.assertEqual(terminal,args['completion_sha256'])
        proof=v.run_verify();self.pin=r.Pin(z.pin,'a'*64,args['attempt_sha256'],args['candidate_sha256'],terminal,args['stage_sha256'],args['replay_sha256'],
              args['paired_sha256'],j.digest(p._canonical([asdict(g) for g in args['gateway_reads']])),args['recipient_uid'],args['new_message_sha256'],j.digest(proof))
        root=self.f.fixture.root;self.dir=root/'final-evidence';self.dir.mkdir(mode=0o700);self.child=root/'final-source-child';self.child.mkdir(mode=0o700)
        self.pods=tuple(m.q.PodIdentity('gateway-source-'+str(n),uid(40000+n)) for n in range(3))
        before=json.loads(self.f.docs[1])['request']['body'];request=x.e._request(before[0]['value'],'102',before[2]['value'],1)
        for name,raw in [('proof',proof),('request',p._canonical(asdict(request))),('pods',p._canonical([asdict(q) for q in self.pods]))]:(self.child/name).write_bytes(raw)
        self.observer=self.f.observer;self.observer.observe_fence=Mock(side_effect=lambda:m.OutsideFence(self.observer.probe_id,datetime.now(timezone.utc),False))
        self.observer.confirm_accepted=Mock(side_effect=lambda *a,**kw:x.e.ExternalAcceptance(self.observer.probe_id,datetime.now(timezone.utc),True,200,*asdict(self.observer.challenge).values()))
        self.reader=Mock(side_effect=lambda **kw:x.c.pair.GatewayRead(kw['pod'].uid,datetime.now(timezone.utc),200,*asdict(self.observer.challenge).values()))

    def read(self,args):
        z=self.v.x;digests={str(launch.ROOT/x.d.ATTEMPT):j.digest(z.attempt),str(launch.ROOT/x.d.NAME):j.digest(z.candidate)}
        for name,path in ((x.INTENT,'intent'),(x.START,'start'),(x.NAME,'candidate')):
            if (self.child/path).is_file():digests[str(launch.ROOT/name)]=j.digest((self.child/path).read_bytes())
        if args[0]=='sha256sum' and len(args)==3 and args[2] in digests:return digests[args[2]]+'  '+args[2]+'\n'
        return self.f.remote_read(args)

    def command(self,args):
        self.assertIn('scripts.vps.cnpg_nats_real_final_exposure_entry',args);self.assertEqual(r.Pin.decode(args[-1].encode()),self.pin)
        self.assertNotIn(self.f.creds.password,str(args));return [sys.executable,'-B','-c',CHILD,str(self.child),self.pin.encode().decode()]

    def run_launcher(self,**changes):
        f=self.f;v=self.v;a=v.args;vals=dict(ssh=f.fixture.ssh,pin=self.pin,observer=self.observer,credentials=f.creds,record=v.record,journal=v.journal,
                  original_pair_raw=a['original_pair_raw'],stage_raw=a['stage_raw'],replay_raw=a['replay_raw'],paired_raw=a['paired_raw'],gateway_reads=a['gateway_reads'],
                  prior_directory=f.fixture.dir,fence_directory=f.newdir,drain_directory=v.x.directory,evidence_directory=self.dir);vals.update(changes)
        with patch.object(t.PinnedSsh,'read',side_effect=self.read),patch.object(t.PinnedSsh,'command',side_effect=self.command),patch.object(t,'read_gateway',self.reader):
            return launch.launch(**vals)

    def test_exact_framing_confirm_read_only_and_remote_hashes(self):
        result=self.run_launcher();self.assertFalse(result['activation']);self.assertEqual(result['candidate_sha256'],j.digest((self.child/'candidate').read_bytes()))
        self.assertEqual(set(x.name for x in self.dir.iterdir()),{k+'.json' for k in r.KINDS}|{r.COMPLETION_NAME});self.assertEqual(result['completion_sha256'],j.digest((self.dir/r.COMPLETION_NAME).read_bytes()));self.reader.assert_has_calls([unittest.mock.call(ssh=self.f.fixture.ssh,cluster_uid=self.pin.drain_pin.fence_pin.source_pin.cluster_uid,observer=self.observer,pod=p) for p in self.pods]);self.observer.confirm_accepted.assert_called_once_with(self.f.creds,retain_for_gateway=True)
        self.assertIsNone(self.observer._accepted_token)

    def test_fake_candidate_not_retained(self):
        (self.child/'tamper').touch()
        with self.assertRaises(Exception):self.run_launcher()
        self.assertFalse((self.dir/(r.KINDS[-1]+'.json')).exists());self.reader.assert_has_calls([unittest.mock.call(ssh=self.f.fixture.ssh,cluster_uid=self.pin.drain_pin.fence_pin.source_pin.cluster_uid,observer=self.observer,pod=p) for p in self.pods])

    def test_bad_terminal_or_restore_pin_no_source_started(self):
        for pin in (replace(self.pin,completion_sha256='0'*64),replace(self.pin,restore_proof_sha256='0'*64)):
            with self.assertRaises(Exception):self.run_launcher(pin=pin)
        self.assertEqual(list(self.dir.iterdir()),[]);self.observer.confirm_accepted.assert_not_called();self.reader.assert_not_called()

    def test_direct_gateway_failure_no_candidate(self):
        self.reader.side_effect=RuntimeError('test rejected direct observation')
        with self.assertRaises(Exception):self.run_launcher()
        self.assertFalse((self.dir/(r.KINDS[-1]+'.json')).exists())

    def test_source_hash_mismatch_never_reports_completion(self):
        old=self.read
        self.read=lambda args:'0'*64+'  '+args[2]+'\n' if args==['sha256sum','--',str(launch.ROOT/x.NAME)] else old(args)
        with self.assertRaises(Exception):self.run_launcher()
        self.assertTrue((self.dir/(r.KINDS[-1]+'.json')).exists());self.assertFalse((self.dir/r.COMPLETION_NAME).exists())

    def test_completed_exposure_reopens_only_exact_terminal(self):
        result=self.run_launcher();v=self.v;a=v.args;z=v.x;f=self.f
        prior=r.drain_rpc.prior.prior_store(f.fixture.dir,z.pin.fence_pin)
        fenced=r.drain_rpc.prior.Store.reopen(f.newdir,pin=z.pin.fence_pin,prior=prior,attempt_sha256=z.pin.fence_attempt_sha256,proof_sha256=z.pin.fence_proof_sha256)
        drained=r.drain_rpc.Store.reopen(z.directory,pin=z.pin,fenced=fenced,journal=v.journal,completion_sha256=self.pin.completion_sha256)
        inputs=r.Inputs(pin=self.pin,drained=drained,record=v.record,journal=v.journal,original_pair_raw=a['original_pair_raw'],stage_raw=a['stage_raw'],replay_raw=a['replay_raw'],paired_raw=a['paired_raw'],gateway_reads=a['gateway_reads'])
        terminal=r.Store.reopen(self.dir,inputs=inputs,completion_sha256=result['completion_sha256']);self.assertTrue(terminal.sealed);self.assertEqual(terminal.verify_complete()['candidate_sha256'],result['candidate_sha256'])
        with self.assertRaises(Exception):r.Store.reopen(self.dir,inputs=inputs,completion_sha256='0'*64)
        path=self.dir/(r.KINDS[3]+'.json');path.write_bytes(path.read_bytes()+b' ')
        with self.assertRaises(Exception):r.Store.reopen(self.dir,inputs=inputs,completion_sha256=result['completion_sha256'])
    def test_entry_source_scope_rejection_before_documents(self):
        client=Mock()
        with patch.object(entry.source,'source_inputs',side_effect=RuntimeError('synthetic scope')) as read,patch.object(x,'expose') as run:
            with self.assertRaises(RuntimeError):entry.operate(self.pin,client,object())
        client.document.assert_not_called();run.assert_not_called();read.assert_called_once()
