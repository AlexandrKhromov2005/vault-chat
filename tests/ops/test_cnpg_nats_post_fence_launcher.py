"""Separate prior chain, post-fence protocol and source completion contracts."""
from dataclasses import asdict,replace
from datetime import datetime,timedelta,timezone
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch,Mock

from scripts.vps import (cnpg_nats_post_fence_channel as rpc,cnpg_nats_post_fence_launcher as launch,
                         cnpg_nats_post_fence_entry as entry)
from tests.ops import test_cnpg_nats_observer_transport as transport_tests

f,t,j,private=rpc.f,rpc.t,rpc.j,rpc.private
CHILD=r'''
import pathlib,sys
from scripts.vps import cnpg_nats_post_fence_channel as r
base=pathlib.Path(sys.argv[1]);pin=r.Pin.decode(sys.argv[2].encode())
client=r.Client(r.rpc.Channel(0,1),session=pin.session,probe_id=pin.source_pin.probe_id)
assert r.j.digest(client.prior_external(pin.external_sha256))==pin.external_sha256
client.positive()
a=client.retain(r.KINDS[0],(base/'attempt').read_bytes())
assert not client.outside_observer().reachable
b=client.retain(r.KINDS[1],(base/'proof').read_bytes())
assert not client.outside_observer().reachable
client.finish({'status':'real-source-planned-post-fence','attempt_sha256':a,'proof_sha256':b,
               'activation':False,'restore_verified':False,'backup_verified':False,'data_rollback':False})
'''


class PostFenceLauncherTests(unittest.TestCase):
    def setUp(self):
        self.fixture=transport_tests.TransportTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups);x=self.fixture
        docs,_,_=x.documents();intent,start,ext,candidate=docs;prior=json.loads(intent)
        self.edge_uid=x.args['edge_identity'].uid;self.zero=dict(x.args['edge_identity'].spec,replicas=0)
        start_doc=json.loads(start);start_doc['request']=asdict(f.e._request(self.edge_uid,'100',self.zero,1));start=private._canonical(start_doc)
        ext_doc=json.loads(ext);ext_doc['attempt_sha256']=j.digest(start);ext=private._canonical(ext_doc)
        candidate_doc=json.loads(candidate);candidate_doc['start_sha256']=j.digest(start);candidate_doc['external_sha256']=j.digest(ext);candidate=private._canonical(candidate_doc)
        self.docs=(intent,start,ext,candidate)
        for kind,raw in zip(t.KINDS,self.docs,strict=True):x.store.retain(kind,raw)
        self.files=rpc.source.code_files(launch.prior_launch.LOCAL_ROOT)
        now=datetime.now(timezone.utc);self.observer=object.__new__(t.probe.Probe);self.observer._guard=Mock();self.observer._prepared=True
        self.observer._attempted=True;self.observer._accepted_message_id=x.pod.uid;self.observer._baseline=now-timedelta(seconds=10)
        self.observer.challenge=x.challenge;self.observer.probe_id=x.probe_id
        self.creds=t.probe.Credentials('canary@example.test','only-observer-password')
        oldpin=rpc.source.Pin(session='7'*64,cluster_uid=x.record.cluster_uid,probe_id=x.probe_id,baseline_at=self.observer._baseline.isoformat(),
           runtime_sha256=prior['runtime_identity_sha256'],paired_sha256=prior['paired_sha256'],journal_sha256=prior['journal_sha256'],
           edge_sha256=prior['edge_identity_sha256'],challenge=asdict(x.challenge),code_sha256=rpc.source.code_digest(self.files))
        self.pin=rpc.Pin(oldpin,'8'*64,j.digest(candidate),j.digest(intent),j.digest(start),j.digest(ext))
        self.positive=f.e.ExternalAcceptance(x.probe_id,now,True,200,*asdict(x.challenge).values())
        self.negatives=[f.m.OutsideFence(x.probe_id,now+timedelta(seconds=n),False) for n in (1,2)]
        self.observer.confirm_accepted=Mock(return_value=self.positive);self.observer.observe_fence=Mock(side_effect=self.negatives)
        self.attempt=private._canonical({'version':1,'kind':'real-source-planned-post-fence-attempt','scope':f.m.SCOPE,
           'cluster_uid':x.record.cluster_uid,'candidate_sha256':self.pin.candidate_sha256,'intent_sha256':self.pin.intent_sha256,
           'start_sha256':self.pin.start_sha256,'external_sha256':self.pin.external_sha256,'challenge_sha256':x.challenge_sha,
           'positive':asdict(self.positive),'request':asdict(f.e._request(self.edge_uid,'101',dict(self.zero,replicas=1),0)),
           'created_at':now,'activation':False,'data_rollback':False})
        self.proof=private._canonical({'version':1,'kind':'real-source-planned-post-fence-proof','scope':f.m.SCOPE,
           'cluster_uid':x.record.cluster_uid,'candidate_sha256':self.pin.candidate_sha256,'attempt_sha256':j.digest(self.attempt),
           'fence':asdict(f.e.edge.FenceReceipt(oldpin.edge_sha256,self.negatives[0].observed_at,f.m.SCOPE,self.edge_uid,'102',prior['edge_services_sha256'],x.probe_id)),
           'activation':False,'backup_verified':False,'restore_verified':False,'data_rollback':False})
        self.inputs=x.root/'source-process';self.inputs.mkdir();(self.inputs/'attempt').write_bytes(self.attempt);(self.inputs/'proof').write_bytes(self.proof)
        self.newdir=x.root/'post-fence';self.newdir.mkdir(mode=0o700)

    def remote_read(self,args):
        if args[0]=='test':return ''
        if args[0]=='k3s':return self.pin.source_pin.cluster_uid
        paths=args[2:];digests=dict(self.files);known={str(launch.ROOT/j.COMBINED_REAL_ACCEPTANCE_NAME):self.pin.candidate_sha256,
           str(launch.ROOT/f.ATTEMPT):j.digest(self.attempt),str(launch.ROOT/f.PROOF):j.digest(self.proof)}
        return ''.join((known[p] if p in known else digests[str(Path(p).relative_to(launch.ROOT))])+'  '+p+'\n' for p in paths)

    def remote_command(self,args):
        self.assertIn('scripts.vps.cnpg_nats_post_fence_entry',args);self.assertNotIn(self.creds.password,str(args));self.assertNotIn(self.creds.email,str(args))
        self.assertEqual(rpc.Pin.decode(args[-1].encode()),self.pin)
        return [sys.executable,'-c',CHILD,str(self.inputs),self.pin.encode().decode()]

    def run_launcher(self,**changes):
        vals=dict(ssh=self.fixture.ssh,pin=self.pin,observer=self.observer,credentials=self.creds,
                  prior_directory=self.fixture.dir,evidence_directory=self.newdir);vals.update(changes);return launch.launch(**vals)

    def test_actual_process_two_receipts_and_remote_hashes(self):
        with patch.object(t.PinnedSsh,'read',side_effect=self.remote_read) as reads,patch.object(t.PinnedSsh,'command',side_effect=self.remote_command) as command:
            result=self.run_launcher()
        self.assertEqual(result['attempt_sha256'],j.digest(self.attempt));self.assertEqual(result['proof_sha256'],j.digest(self.proof));self.assertFalse(result['activation'])
        command.assert_called_once();self.observer.confirm_accepted.assert_called_once_with(self.creds);self.assertEqual(self.observer.observe_fence.call_count,2)
        self.assertEqual(reads.call_args.args[0],['sha256sum','--',str(launch.ROOT/f.PROOF)])
        self.assertEqual(len(list(self.newdir.glob('*.json'))),2);self.assertEqual(len(list(self.fixture.dir.glob('*.json'))),4)

    def test_prior_terminal_and_chain_pin_before_ssh(self):
        with patch.object(t.PinnedSsh,'read') as reads,patch.object(t.PinnedSsh,'command') as cmd:
            with self.assertRaises(t.probe.ProbeError):self.run_launcher(pin=replace(self.pin,candidate_sha256='0'*64))
            (self.fixture.dir/'real-source-external-acceptance.json').write_bytes(b'tampered')
            with self.assertRaises(t.probe.ProbeError):self.run_launcher()
        reads.assert_not_called();cmd.assert_not_called()

    def test_prior_sealed_store_no_overwrite(self):
        old=rpc.prior_store(self.fixture.dir,self.pin);self.assertEqual(old.read_complete('real-source-external-acceptance'),self.docs[2])
        with self.assertRaises(t.probe.ProbeError):old.retain('real-source-intent',self.docs[0])
        with self.assertRaises(t.probe.ProbeError):rpc.Store(self.fixture.dir,pin=self.pin,prior=old)

    def test_source_cannot_fake_positive_observation(self):
        doc=json.loads(self.attempt);doc['positive']['new_message_sha256']='f'*64;(self.inputs/'attempt').write_bytes(private._canonical(doc))
        with patch.object(t.PinnedSsh,'read',side_effect=self.remote_read),patch.object(t.PinnedSsh,'command',side_effect=self.remote_command):
            with self.assertRaises(t.probe.ProbeError):self.run_launcher()
        self.assertEqual(list(self.newdir.iterdir()),[]);self.observer.observe_fence.assert_not_called()

    def test_missing_durable_source_proof_never_claims_completion(self):
        def read(args):
            if args==['sha256sum','--',str(launch.ROOT/f.PROOF)]:return '0'*64+'  '+str(launch.ROOT/f.PROOF)+'\n'
            return self.remote_read(args)
        with patch.object(t.PinnedSsh,'read',side_effect=read),patch.object(t.PinnedSsh,'command',side_effect=self.remote_command):
            with self.assertRaises(t.probe.ProbeError):self.run_launcher()
        self.assertEqual(len(list(self.newdir.glob('*.json'))),2)

    def test_root_entry_finishes_only_after_coordinator(self):
        client=Mock();client.prior_external.return_value=self.docs[2]
        result={'status':'real-source-planned-post-fence','attempt_sha256':j.digest(self.attempt),'proof_sha256':j.digest(self.proof),
                'activation':False,'backup_verified':False,'restore_verified':False,'data_rollback':False}
        with patch.object(rpc.source,'source_inputs',return_value={'cluster':None}),patch.object(f,'begin',return_value=result) as begin:
            entry.operate(self.pin,client,None)
        self.assertEqual(begin.call_args.kwargs['candidate_sha256'],self.pin.candidate_sha256);client.finish.assert_called_once_with(result)
        client.reset_mock()
        with patch.object(rpc.source,'source_inputs',return_value={'cluster':None}),patch.object(f,'begin',side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):entry.operate(self.pin,client,None)
        client.finish.assert_not_called()


if __name__=='__main__':unittest.main()
