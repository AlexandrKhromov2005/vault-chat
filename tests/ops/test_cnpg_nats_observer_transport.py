"""Independent receipt store and pinned direct transport tests, no VPS network."""
from datetime import datetime, timezone
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock

from scripts.vps import cnpg_nats_observer_transport as t, cnpg_nats_observer_channel as r
from tests.ops.test_nats_cutover_edge_fence import uid
from tests.ops.test_cnpg_nats_real_migration import RealMigrationTests


class TransportTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.root=Path(d.name)
        self.key=self.root/'key';self.key.write_bytes(b'fixture only');self.key.chmod(0o600)
        self.hosts=self.root/'known_hosts';self.hosts.write_bytes(b'fixture only');self.hosts.chmod(0o600)
        self.ssh=t.PinnedSsh('192.0.2.1',22,'root',self.key,self.hosts)
        self.args,_,_=RealMigrationTests().fixture(self.root)
        self.record=self.args['record'];self.probe_id=self.args['probe_id'];self.challenge=t.c.e.Challenge('a'*64,'b'*64,'c'*64)
        self.challenge_sha=t.c.e._challenge(self.challenge)
        self.dir=self.root/'receipt';self.dir.mkdir(mode=0o700)
        self.store=t.EvidenceStore(self.dir,cluster_uid=self.record.cluster_uid,probe_id=self.probe_id,challenge_sha256=self.challenge_sha)
        self.pod=t.m.q.PodIdentity('gateway-test',uid(1200))

    def documents(self):
        c=t.c;m=t.m;j=t.j;p=t.private;now=datetime.now(timezone.utc)
        obj=m.intent._result(self.record,self.args['journal'],self.args['paired_sha256'],b'pending',now)
        obj.update(kind=m.KIND,edge_identity_sha256='1'*64,edge_intent_sha256='2'*64,edge_attempt_sha256='3'*64,
                   edge_probe_id=self.probe_id,edge_services_sha256='4'*64)
        intent=p._canonical(obj);is_=j.digest(intent)
        start=p._canonical({'version':1,'kind':'real-source-edge-start-attempt','scope':m.SCOPE,'intent_sha256':is_,
            'cluster_uid':self.record.cluster_uid,'probe_id':self.probe_id,'challenge_sha256':self.challenge_sha,
            'created_at':now,'request':{},'activation':False});ss=j.digest(start)
        proof=c.e.ExternalAcceptance(self.probe_id,now,True,200,*c.asdict(self.challenge).values())
        ext=p._canonical({'version':1,'kind':'real-source-edge-external-acceptance','scope':m.SCOPE,'cluster_uid':self.record.cluster_uid,
            'intent_sha256':is_,'attempt_sha256':ss,'proof':c.asdict(proof),'activation':False,'restore_verified':False})
        read=c.pair.GatewayRead(self.pod.uid,now,200,*c.asdict(self.challenge).values())
        candidate=p._canonical({'version':1,'kind':'real-source-cutover-acceptance-candidate','scope':m.SCOPE,
            'cluster_uid':self.record.cluster_uid,'runtime_identity_sha256':j.digest(self.record.encode()),'intent_sha256':is_,
            'start_sha256':ss,'external_sha256':j.digest(ext),'challenge_sha256':self.challenge_sha,
            'gateway_reads':[c.asdict(read)],'activation':False,'restore_verified':False,'backup_verified':False})
        return (intent,start,ext,candidate),proof,read

    def test_explicit_ssh_pin_and_fixed_forward(self):
        args=self.ssh.command(['k3s','kubectl','get','namespace','kube-system']);forward=self.ssh.forward(12345)
        self.assertIn('StrictHostKeyChecking=yes',args);self.assertIn('UserKnownHostsFile='+str(self.hosts),args)
        self.assertIn('ForwardAgent=no',args);self.assertEqual(forward[-4:],['-W','127.0.0.1:12345','--','192.0.2.1'])
        self.key.chmod(0o644)
        with self.assertRaises(t.probe.ProbeError):self.ssh.base()

    def test_exact_pod_uid_bracket(self):
        tunnel=t.GatewayTunnel(ssh=self.ssh,cluster_uid=self.record.cluster_uid,pod=self.pod)
        with patch.object(t.PinnedSsh,'read',side_effect=[self.record.cluster_uid,self.pod.uid+'\n\nRunning\nTrue\ngateway']) as read:
            tunnel.verify();self.assertEqual(read.call_count,2)
            self.assertIn(self.pod.name,read.call_args.args[0]);self.assertNotIn('-o json',str(read.call_args))
        with patch.object(t.PinnedSsh,'read',side_effect=[self.record.cluster_uid,uid(999)+'\n\nRunning\nTrue\ngateway']):
            with self.assertRaises(t.probe.ProbeError):tunnel.verify()

    def test_socketpair_forward_stream_and_bounded_cleanup(self):
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);self.addCleanup(listener.close)
        port=listener.getsockname()[1]
        received=[]
        def echo():
            conn,_=listener.accept()
            with conn,conn.makefile('rb') as wire:
                received.append(wire.read(16))
                conn.sendall(wire.read(8))
        thread=threading.Thread(target=echo,daemon=True);thread.start()
        setup=[sys.executable,'-c',f'import time;print("Forwarding from 127.0.0.1:{port} -> 8080",flush=True);time.sleep(30)']
        relay=[sys.executable,'-c',f'import socket,sys;s=socket.create_connection(("127.0.0.1",{port}));s.sendall(sys.stdin.buffer.read(24));sys.stdout.buffer.write(s.makefile("rb").read(8));sys.stdout.buffer.flush();s.close()']
        tunnel=t.GatewayTunnel(ssh=self.ssh,cluster_uid=self.record.cluster_uid,pod=self.pod)
        with patch.object(t.PinnedSsh,'read',side_effect=lambda args:self.record.cluster_uid if 'namespace' in args else self.pod.uid+'\n\nRunning\nTrue\ngateway'), \
             patch.object(t.PinnedSsh,'command',return_value=setup),patch.object(t.PinnedSsh,'forward',return_value=relay):
            with tunnel:
                with tunnel.connect(self.pod) as stream:stream.sendall(b'canary!!');self.assertEqual(stream.recv(8),b'canary!!')
                process=tunnel.proc
                with self.assertRaises(t.probe.ProbeError):tunnel.connect(t.m.q.PodIdentity('gateway-other',uid(999)))
            self.assertIsNotNone(process.poll());self.assertIsNone(tunnel.proc)
        thread.join(2);self.assertFalse(thread.is_alive())
        self.assertEqual(received,[bytes.fromhex('0d0a0d0a000d0a515549540a20000000')])

    def test_exact_store_chain_fsync_no_overwrite(self):
        docs,_,_=self.documents()
        for kind,raw in zip(t.KINDS,docs,strict=True):
            self.assertEqual(self.store.retain(kind,raw),t.j.digest(raw))
            path=self.dir/(kind+'.json');self.assertEqual(path.read_bytes(),raw);self.assertEqual(path.stat().st_mode&0o777,0o600)
        with self.assertRaises(t.probe.ProbeError):self.store.retain(next(iter(t.KINDS)),docs[0])
        with self.assertRaises(t.probe.ProbeError):t.EvidenceStore(self.dir,cluster_uid=self.record.cluster_uid,probe_id=self.probe_id,challenge_sha256=self.challenge_sha)

    def test_tampering_or_symlink_never_overwrites(self):
        docs,_,_=self.documents();k=list(t.KINDS)
        self.store.retain(k[0],docs[0]);(self.dir/(k[0]+'.json')).write_bytes(b'tampered')
        with self.assertRaises(t.probe.ProbeError):self.store.retain(k[1],docs[1])
        (self.dir/(k[0]+'.json')).write_bytes(docs[0]);target=self.root/'do-not-edit';target.write_bytes(b'unchanged')
        (self.dir/(k[1]+'.json')).symlink_to(target)
        with self.assertRaises(FileExistsError):self.store.retain(k[1],docs[1])
        self.assertEqual(target.read_bytes(),b'unchanged')

    def test_actual_authenticated_channel_framing_chain(self):
        docs,proof,read=self.documents()
        observer=object.__new__(t.probe.Probe);observer.probe_id=self.probe_id;observer.challenge=self.challenge;observer._fenced=True
        observer.prepare=Mock(return_value=t.m.OutsideFence(self.probe_id,datetime.now(timezone.utc),True))
        observer.observe_fence=Mock(return_value=t.m.OutsideFence(self.probe_id,datetime.now(timezone.utc),False))
        observer.accept=Mock(return_value=proof)
        creds=t.probe.Credentials('canary@example.test','fixture-password')
        left,right=socket.socketpair();self.addCleanup(left.close);self.addCleanup(right.close)
        client=r.Client(r.Channel(left.fileno(),left.fileno()),session='7'*64,probe_id=self.probe_id)
        server=r.Server(r.Channel(right.fileno(),right.fileno()),session='7'*64,observer=observer,credentials=creds,store=self.store,ssh=self.ssh)
        errors=[]
        def serve():
            try:
                for _ in range(8):server.serve_one()
            except BaseException as exc:errors.append(exc)
        with patch.object(t,'read_gateway',return_value=read) as direct:
            thread=threading.Thread(target=serve,daemon=True);thread.start()
            self.assertTrue(client.baseline().reachable);self.assertFalse(client.outside_observer().reachable)
            kinds=list(t.KINDS);client.retain(kinds[0],docs[0]);client.retain(kinds[1],docs[1]);self.assertEqual(client.outside_acceptance(),proof)
            client.retain(kinds[2],docs[2]);self.assertEqual(client.gateway_reader(self.pod),read);client.retain(kinds[3],docs[3]);thread.join(2)
            self.assertFalse(thread.is_alive());self.assertEqual(errors,[]);direct.assert_called_once()
        self.assertEqual(len(self.store.digests),4)

    def test_server_refuses_source_forged_external_receipt(self):
        docs,proof,_=self.documents();observer=object.__new__(t.probe.Probe);observer.probe_id=self.probe_id;observer.challenge=self.challenge;observer._fenced=True
        observer.accept=Mock(return_value=proof)
        left,right=socket.socketpair();self.addCleanup(left.close);self.addCleanup(right.close)
        server=r.Server(r.Channel(right.fileno(),right.fileno()),session='7'*64,observer=observer,
            credentials=t.probe.Credentials('canary@test','fixture'),store=self.store,ssh=self.ssh)
        client=r.Client(r.Channel(left.fileno(),left.fileno()),session='7'*64,probe_id=self.probe_id)
        thread=threading.Thread(target=lambda:[server.serve_one() for _ in range(5)],daemon=True);thread.start()
        k=list(t.KINDS);client.retain(k[0],docs[0]);client.retain(k[1],docs[1]);client.outside_acceptance()
        forged=docs[2].replace(b'"ready_http":200',b'"ready_http":201')
        with self.assertRaises(t.probe.ProbeError):client.retain(k[2],forged)
        client.retain(k[2],docs[2]);thread.join(2);self.assertFalse(thread.is_alive())
        self.assertEqual(self.store.digests[k[2]],t.j.digest(docs[2]))


if __name__=='__main__':unittest.main()
