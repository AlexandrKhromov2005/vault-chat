"""Real process framing and fixed source inputs; no live provider/VPS access."""
from dataclasses import asdict,replace
from datetime import datetime,timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch,Mock
from types import SimpleNamespace

from scripts.vps import (
    cnpg_nats_cutover_launcher as launch, cnpg_nats_source_entry as source,
    cnpg_nats_observer_transport as t,
)
from tests.ops import test_cnpg_nats_observer_transport as transport_tests

c,m,j,private=t.c,t.m,t.j,t.private

CHILD=r'''
import pathlib,sys
from scripts.vps import cnpg_nats_observer_channel as r
base=pathlib.Path(sys.argv[1])
client=r.Client(r.Channel(0,1),session=sys.argv[2],probe_id=sys.argv[3])
assert client.outside_observer().reachable is False
k=list(r.t.KINDS)
client.retain(k[0],(base/'0').read_bytes())
client.retain(k[1],(base/'1').read_bytes())
client.outside_acceptance()
client.retain(k[2],(base/'2').read_bytes())
client.gateway_reader(r.m.q.PodIdentity(sys.argv[4],sys.argv[5]))
h=client.retain(k[3],(base/'3').read_bytes())
client.finish({'status':'real-source-cutover-accepted-candidate','candidate_sha256':h,
               'activation':False,'restore_verified':False,'backup_verified':False})
'''


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.fixture=transport_tests.TransportTests()
        self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        f=self.fixture
        self.docs,self.proof,self.read=f.documents()
        self.base=f.root/'source-process-input';self.base.mkdir()
        for i,raw in enumerate(self.docs):(self.base/str(i)).write_bytes(raw)
        self.files=source.code_files(launch.LOCAL_ROOT)
        doc=json.loads(self.docs[0])
        self.observer=object.__new__(t.probe.Probe)
        self.observer._guard=Mock();self.observer._prepared=True;self.observer._attempted=False
        self.observer._fenced=True;self.observer._baseline=datetime.now(timezone.utc)
        self.observer.challenge=f.challenge;self.observer.probe_id=f.probe_id
        self.observer.observe_fence=Mock(side_effect=lambda:m.OutsideFence(f.probe_id,datetime.now(timezone.utc),False))
        self.observer.accept=Mock(return_value=self.proof)
        self.creds=t.probe.Credentials('canary@example.test','only-observer-password')
        self.pin=source.Pin(session='7'*64,cluster_uid=f.record.cluster_uid,probe_id=f.probe_id,
            baseline_at=self.observer._baseline.isoformat(),runtime_sha256=doc['runtime_identity_sha256'],
            paired_sha256=doc['paired_sha256'],journal_sha256=doc['journal_sha256'],edge_sha256=doc['edge_identity_sha256'],
            challenge=asdict(f.challenge),code_sha256=source.code_digest(self.files))

    def remote_read(self,args):
        if args[0]=='test':return ''
        if args[0]=='k3s':return self.pin.cluster_uid
        paths=args[2:];digests=dict(self.files)
        return ''.join((j.digest(self.docs[-1]) if Path(p)==launch.SOURCE_CANDIDATE else
             digests[str(Path(p).relative_to(source.ROOT))])+'  '+p+'\n' for p in paths)

    def remote_command(self,args):
        self.assertEqual(args[0],'env');self.assertIn('scripts.vps.cnpg_nats_source_entry',args)
        self.assertNotIn(self.creds.password,str(args));self.assertNotIn(self.creds.email,str(args))
        self.assertEqual(source.Pin.decode(args[-1].encode()),self.pin)
        return [sys.executable,'-c',CHILD,str(self.base),self.pin.session,self.pin.probe_id,
                self.fixture.pod.name,self.fixture.pod.uid]

    def run_launcher(self,**changes):
        args={'ssh':self.fixture.ssh,'pin':self.pin,'observer':self.observer,
              'credentials':self.creds,'evidence_directory':self.fixture.dir}
        return launch.launch(**dict(args,**changes))

    def test_actual_process_channel_completion_and_source_candidate_read(self):
        with patch.object(t.PinnedSsh,'read',side_effect=self.remote_read) as reads, \
             patch.object(t.PinnedSsh,'command',side_effect=self.remote_command) as command, \
             patch.object(t,'read_gateway',return_value=self.read):
            result=self.run_launcher()
        self.assertEqual(result['candidate_sha256'],j.digest(self.docs[-1]))
        self.assertFalse(result['activation']);self.assertFalse(result['restore_verified'])
        self.assertFalse(result['backup_verified']);command.assert_called_once()
        self.observer.accept.assert_called_once_with(self.creds)
        self.assertEqual(reads.call_args.args[0],['sha256sum','--',str(launch.SOURCE_CANDIDATE)])
        self.assertEqual(len(list(self.fixture.dir.glob('*.json'))),4)

    def test_reject_unprepared_observer_or_wrong_code_before_ssh(self):
        with patch.object(t.PinnedSsh,'read') as read,patch.object(t.PinnedSsh,'command') as cmd:
            self.observer._prepared=False
            with self.assertRaises(t.probe.ProbeError):self.run_launcher()
            self.observer._prepared=True
            with self.assertRaises(t.probe.ProbeError):self.run_launcher(pin=replace(self.pin,code_sha256='0'*64))
        read.assert_not_called();cmd.assert_not_called()

    def test_reject_source_pin_mismatch_before_acceptance(self):
        self.pin=replace(self.pin,paired_sha256='0'*64)
        with patch.object(t.PinnedSsh,'read',side_effect=self.remote_read), \
             patch.object(t.PinnedSsh,'command',side_effect=self.remote_command), \
             patch.object(t,'read_gateway') as direct:
            with self.assertRaises(t.probe.ProbeError):self.run_launcher()
        self.observer.accept.assert_not_called();direct.assert_not_called()
        self.assertEqual(list(self.fixture.dir.iterdir()),[])

    def test_missing_source_candidate_never_claims_success(self):
        def read(args):
            if args==['sha256sum','--',str(launch.SOURCE_CANDIDATE)]:return '0'*64+'  '+str(launch.SOURCE_CANDIDATE)+'\n'
            return self.remote_read(args)
        with patch.object(t.PinnedSsh,'read',side_effect=read), \
             patch.object(t.PinnedSsh,'command',side_effect=self.remote_command), \
             patch.object(t,'read_gateway',return_value=self.read):
            with self.assertRaises(t.probe.ProbeError):self.run_launcher()
        self.assertEqual(len(list(self.fixture.dir.glob('*.json'))),4)

    def test_fixed_source_inputs_pin_runtime_pair_and_edge_baseline(self):
        f=self.fixture;args=f.args
        root=f.root/'source';root.mkdir();inputs=f.root/'inputs';inputs.mkdir()
        directory=inputs/('nats-real-cutover-'+self.pin.session);directory.mkdir()
        marker=b'fixture-exact-cnpg-marker'
        a=[{'kind':'ConfigMap','metadata':{'name':'source','namespace':'vault-chat'}}]
        b=[{'kind':'ConfigMap','metadata':{'name':'ha','namespace':'vault-chat'}}]
        journal=replace(args['journal'],identity=replace(args['journal'].identity,
            cnpg_marker_sha256=j.digest(marker),standalone_render_sha256=source.render.digest(a),
            ha_render_sha256=source.render.digest(b)))
        journal_sha=j.digest(journal.encode())
        paired=json.loads(args['paired_raw']);paired['journal_sha256']=journal_sha
        paired_raw=private._canonical(paired)
        record=replace(f.record,cnpg_marker_sha256=j.digest(marker),standalone_render_sha256=source.render.digest(a),
            ha_render_sha256=source.render.digest(b),recovery_receipt_sha256=j.digest(paired_raw))
        edge=replace(args['edge_identity'],journal_sha256=journal_sha)
        pin=replace(self.pin,runtime_sha256=j.digest(record.encode()),paired_sha256=j.digest(paired_raw),
                    journal_sha256=journal_sha,edge_sha256=m.edge.identity_digest(edge))
        for name,value in [('runtime.json',record.encode()),('paired.json',paired_raw),('source.json',private._canonical(a)),
                           ('ha.json',private._canonical(b)),('edge.json',private._canonical(asdict(edge)))]:
            (directory/name).write_bytes(value)
        (root/'.env.cnpg').write_bytes(marker)
        cluster=SimpleNamespace(ROOT=root)
        def read(parent,name,limit=private.MAX_BYTES):
            if name==j.EDGE_FENCE_INTENT_NAME:return private._canonical({'baseline_at':pin.baseline_at})
            data=(Path(parent)/name).read_bytes();self.assertLessEqual(len(data),limit);return data
        with patch.object(source,'ROOT',root),patch.object(source,'INPUT_ROOT',inputs), \
             patch.object(source,'code_files',return_value=self.files),patch.object(source,'_directory'), \
             patch.object(m.entry,'require_lock'), \
             patch.object(j,'read_at',return_value=journal),patch.object(m.edge_intent,'require_bound'), \
             patch.object(private,'_read',side_effect=read):
            result=source.source_inputs(pin,cluster)
            self.assertEqual(result['record'],record);self.assertEqual(result['source'],a);self.assertEqual(result['ha'],b)
            with self.assertRaises(t.probe.ProbeError):source.source_inputs(replace(pin,baseline_at='2026-01-01T00:00:00+00:00'),cluster)
            (directory/'ha.json').write_bytes(private._canonical(a))
            with self.assertRaises(t.probe.ProbeError):source.source_inputs(pin,cluster)

    def test_source_finishes_only_after_coordinator_returns(self):
        client=Mock();result={'status':'real-source-cutover-accepted-candidate','candidate_sha256':'5'*64,
                             'activation':False,'restore_verified':False,'backup_verified':False}
        with patch.object(source,'source_inputs',return_value={'cluster':None}),patch.object(c,'execute',return_value=result):
            source.operate(self.pin,client,None)
        client.finish.assert_called_once_with(result)
        client.reset_mock()
        with patch.object(source,'source_inputs',return_value={'cluster':None}),patch.object(c,'execute',side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):source.operate(self.pin,client,None)
        client.finish.assert_not_called()


if __name__=='__main__':unittest.main()
