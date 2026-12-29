"""Real loopback TLS/HTTP transport, dedicated fake room only; no VPS access."""
from datetime import timezone
import http.server
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import sys
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import uuid

from scripts.vps import cnpg_nats_outside_probe as m


def uid(n): return str(uuid.UUID(int=n))


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def reply(self,status,data):
        if isinstance(data,dict):data=json.dumps(data).encode()
        self.send_response(status);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    def dispatch(self):
        s=self.server;path=urlsplit(self.path).path
        if path=='/ready': return self.reply(s.ready_status,b'OK')
        if path=='/api/v1/auth/login' and self.command=='POST':
            s.login_count+=1
            if s.login_limit and s.login_count>s.login_limit:return self.reply(429,{})
            value=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            if value!={'email':'canary@example.test','password':'test-only'}:return self.reply(403,{})
            return self.reply(200,{'user_id':s.user_id,'token_type':'Bearer','access_token':'fixture-token'})
        if self.headers.get('Authorization')!='Bearer fixture-token':return self.reply(401,{})
        if path=='/api/v1/rooms/'+s.room.room_id+'/messages':
            if self.command=='GET':return self.reply(200,{'messages':s.rows,'next_cursor':''})
            value=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            s.send_count+=1
            row={'message_id':uid(7),'room_id':s.room.room_id,'sender_id':s.room.user_id,'sequence':2,
                 'client_message_id':value['client_message_id'],'text':value['text'],'attachment_ids':value['attachment_ids']}
            if not s.drop_new:s.rows.append(row)
            if s.fail_send:return self.reply(503,{})
            return self.reply(200,row)
        if path=='/api/v1/files/'+s.room.attachment_id+'/content':return self.reply(200,s.attachment)
        return self.reply(404,{})
    do_GET=do_POST=dispatch


class TestServer(http.server.ThreadingHTTPServer):
    def handle_error(self,request,client_address):
        # A successful TLS reachability-only probe intentionally sends no HTTP.
        if isinstance(sys.exc_info()[1],(BrokenPipeError,ConnectionResetError,ssl.SSLEOFError)):return
        super().handle_error(request,client_address)


class OutsideProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();p=Path(cls.tmp.name);cls.cert=p/'ca.pem';cls.key=p/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=canary.test',
                        '-addext','subjectAltName=DNS:canary.test','-keyout',str(cls.key),'-out',str(cls.cert)],
                       check=True,capture_output=True,timeout=30)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()

    def setUp(self):
        self.room=m.TestRoom(uid(1),uid(2),uid(3),uid(4),uid(5),'new canary')
        self.attachment=b'old attachment';self.challenge=m.e.Challenge(m.sha(b'old canary'),m.sha(self.attachment),m.sha(b'new canary'))
        self.credentials=m.Credentials('canary@example.test','test-only')
        self.server=TestServer(('127.0.0.1',0),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(self.cert,self.key)
        self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
        self.server.room=self.room;self.server.user_id=self.room.user_id;self.server.attachment=self.attachment
        self.server.ready_status=200;self.server.login_count=0;self.server.login_limit=0;self.server.send_count=0;self.server.fail_send=False;self.server.drop_new=False
        self.server.rows=[{'message_id':self.room.old_message_id,'room_id':self.room.room_id,'sender_id':self.room.user_id,
            'client_message_id':uid(6),'text':'old canary','sequence':1,'attachment_ids':[self.room.attachment_id]}]
        th=threading.Thread(target=self.server.serve_forever,daemon=True);th.start()
        def cleanup():self.server.shutdown();self.server.server_close();th.join(timeout=3)
        self.addCleanup(cleanup)
        self.probe=self.new_probe('canary.test')

    def new_probe(self,name):
        p=m.Probe(endpoint=m.Endpoint('127.0.0.1',name),ca_pem=self.cert.read_text(),nonce='b'*64,room=self.room,challenge=self.challenge)
        # Only the test connects to the ephemeral port; direct real TLS handshake.
        p._tcp=lambda:socket.create_connection(self.server.server_address,timeout=3)
        return p

    def prepare_fenced(self):
        self.assertTrue(self.probe.prepare(self.credentials).reachable)
        with socket.socket() as reserved:
            reserved.bind(('127.0.0.1',0)) # bound without listening: actual refused TCP
            with patch.object(self.probe,'_tcp',side_effect=lambda:socket.create_connection(reserved.getsockname(),timeout=3)):
                self.assertFalse(self.probe.observe_fence().reachable)

    def test_exact_tls_old_data_new_send_and_readback(self):
        self.prepare_fenced();receipt=self.probe.accept(self.credentials)
        self.assertEqual(receipt.probe_id,self.probe.probe_id);self.assertEqual(receipt.ready_http,200)
        self.assertTrue(receipt.tls_validated);self.assertEqual(receipt.attachment_sha256,self.challenge.attachment_sha256)
        self.assertEqual(receipt.observed_at.tzinfo,timezone.utc);self.assertEqual(self.server.send_count,1)
        with self.assertRaises(m.ProbeError):self.probe.accept(self.credentials)
        self.assertEqual(self.server.send_count,1)

    def test_direct_gateway_reads_exact_external_message_over_real_tls(self):
        self.server.login_limit=2
        self.prepare_fenced();self.probe.accept(self.credentials)
        pod=m.m.q.PodIdentity('gateway-test',uid(1000));seen=[]
        def connect(value):
            seen.append(value);return socket.create_connection(self.server.server_address,timeout=3)
        result=self.probe.read_gateway(pod,connect)
        self.assertEqual(result.pod_uid,pod.uid);self.assertEqual(result.new_message_sha256,self.challenge.new_message_sha256)
        self.assertTrue(seen and all(x==pod for x in seen));self.assertEqual(self.server.send_count,1)
        self.assertEqual(self.server.login_count,2)
        self.assertEqual(self.probe.read_gateway(pod,connect).pod_uid,pod.uid)
        self.assertEqual(self.server.login_count,2)
        self.server.rows[-1]['message_id']=uid(999)
        with self.assertRaises(m.ProbeError):self.probe.read_gateway(pod,connect)
        self.assertEqual(self.server.send_count,1);self.assertEqual(self.server.login_count,2)

    def test_confirm_accepted_is_fresh_read_without_new_send(self):
        with self.assertRaises(m.ProbeError):self.probe.confirm_accepted(self.credentials)
        self.prepare_fenced();first=self.probe.accept(self.credentials)
        second=self.probe.confirm_accepted(self.credentials)
        self.assertGreater(second.observed_at,first.observed_at)
        self.assertEqual(second.new_message_sha256,first.new_message_sha256)
        self.assertEqual(self.server.send_count,1)
        self.server.rows[-1]['message_id']=uid(999)
        with self.assertRaises(m.ProbeError):self.probe.confirm_accepted(self.credentials)
        self.assertEqual(self.server.send_count,1)

    def test_confirm_can_retain_only_new_accepted_session_for_direct_tls_reads(self):
        self.prepare_fenced();self.probe.accept(self.credentials);self.probe._accepted_token=None
        proof=self.probe.confirm_accepted(self.credentials,retain_for_gateway=True)
        pod=m.m.q.PodIdentity('gateway-test',uid(1000))
        result=self.probe.read_gateway(pod,lambda p:socket.create_connection(self.server.server_address,timeout=3))
        self.assertEqual(result.new_message_sha256,proof.new_message_sha256)
        self.assertEqual(self.server.send_count,1);self.assertEqual(self.server.login_count,3)
        self.probe._accepted_token=None
        self.server.rows[-1]['message_id']=uid(999)
        with self.assertRaises(m.ProbeError):self.probe.confirm_accepted(self.credentials,retain_for_gateway=True)
        self.assertIsNone(self.probe._accepted_token);self.assertEqual(self.server.send_count,1)

    def test_certificate_error_and_timeout_are_not_fence(self):
        self.probe.prepare(self.credentials)
        with patch.object(self.probe,'_tcp',side_effect=TimeoutError):
            with self.assertRaises(m.ProbeError): self.probe.observe_fence()
        self.assertTrue(self.probe.observe_fence().reachable)
        invalid=self.new_probe('other.test')
        with self.assertRaises(m.ProbeError):invalid.prepare(self.credentials)
        with self.assertRaises(m.ProbeError):self.probe.accept(self.credentials)
        self.assertEqual(self.server.send_count,0)

    def test_dedicated_room_exact_attachment_and_identity(self):
        self.server.rows[0]['text']='wrong';self.server.rows[0]['metadata']='old canary'
        with self.assertRaises(m.ProbeError):self.probe.prepare(self.credentials)
        self.server.rows[0]['text']='old canary';self.server.attachment=b'wrong'
        with self.assertRaises(m.ProbeError):self.probe.prepare(self.credentials)
        self.server.attachment=self.attachment;self.server.user_id=uid(99)
        with self.assertRaises(m.ProbeError):self.probe.prepare(self.credentials)
        self.assertEqual(self.server.send_count,0)

    def test_ambiguous_send_not_repeated(self):
        self.prepare_fenced();self.server.fail_send=True
        with self.assertRaises(m.ProbeError):self.probe.accept(self.credentials)
        self.server.fail_send=False
        with self.assertRaises(m.ProbeError):self.probe.accept(self.credentials)
        self.assertEqual(self.server.send_count,1)

    def test_post_response_not_readback(self):
        self.prepare_fenced();self.server.drop_new=True
        with self.assertRaises(m.ProbeError):self.probe.accept(self.credentials)
        self.assertEqual(self.server.send_count,1)

    def test_redirect_not_followed_and_no_identity_drift(self):
        self.server.ready_status=302
        with self.assertRaises(m.ProbeError):self.probe.prepare(self.credentials)
        self.server.ready_status=200;self.probe.prepare(self.credentials)
        self.probe.endpoint=m.Endpoint('127.0.0.2','canary.test')
        with self.assertRaises(m.ProbeError):self.probe.observe_fence()
        self.assertEqual(self.server.send_count,0)


if __name__=='__main__':unittest.main()
