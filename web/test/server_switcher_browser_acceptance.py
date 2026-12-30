#!/usr/bin/env python3
"""Real Chrome, two isolated HTTPS origins, no real accounts or external services."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import websocket
from device_identity_browser_acceptance import devtools_json, stop_process

ROOT=Path(__file__).resolve().parents[2]
HTML=(ROOT/'web/static/index.html').read_text()
assert HTML.count('src="/app/app.mjs"')==1
HTML=HTML.replace('src="/app/app.mjs"','src="/fixture.mjs"').encode()
MODULE=(ROOT/'web/static/app/server-switcher.mjs').read_bytes()
FIXTURE=b'''import {bindServerSwitcher} from '/app/server-switcher.mjs';
window.testActive=false;
document.getElementById('auth').hidden=false;
bindServerSwitcher({document,storage:localStorage,currentOrigin:location.origin,
 canSwitch:()=>!window.testActive,confirmNavigation:message=>confirm(message)});
document.body.dataset.ready='true';'''


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path=='/':data,kind=HTML,'text/html; charset=utf-8'
        elif self.path=='/fixture.mjs':data,kind=FIXTURE,'text/javascript; charset=utf-8'
        elif self.path=='/app/server-switcher.mjs':data,kind=MODULE,'text/javascript; charset=utf-8'
        elif self.path=='/app/style.css':data,kind=(ROOT/'web/static/app/style.css').read_bytes(),'text/css; charset=utf-8'
        else:self.send_error(404);return
        self.server.requests.append((self.path,bool(self.headers.get('Authorization')),bool(self.headers.get('Referer'))))
        self.send_response(200)
        self.send_header('Content-Type',kind);self.send_header('Cache-Control','no-store')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'")
        self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    def log_message(self,*_args):pass


def main():
    browser=shutil.which('google-chrome') or shutil.which('chromium')
    if not browser:raise RuntimeError('Chrome required')
    with tempfile.TemporaryDirectory(prefix='vault-server-switch-browser-',ignore_cleanup_errors=True) as tmp:
        folder=Path(tmp);cert=folder/'cert.pem';key=folder/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1',
            '-addext','subjectAltName=IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        public=subprocess.check_output(['openssl','x509','-in',str(cert),'-pubkey','-noout'])
        der=subprocess.check_output(['openssl','pkey','-pubin','-outform','DER'],input=public)
        pin=base64.b64encode(hashlib.sha256(der).digest()).decode()
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        servers=[];proc=None;conn=None
        try:
            for _ in range(2):
                http=ThreadingHTTPServer(('127.0.0.1',0),Handler);http.daemon_threads=True;http.requests=[]
                http.socket=tls.wrap_socket(http.socket,server_side=True);servers.append(http)
                threading.Thread(target=http.serve_forever,daemon=True).start()
            a,b=(f'https://127.0.0.1:{http.server_port}' for http in servers)
            profile=folder/'profile';args=[browser,'--headless=new','--disable-gpu','--disable-background-networking',
               '--disable-component-update','--disable-default-apps','--disable-sync','--no-first-run','--proxy-server=direct://',
               f'--user-data-dir={profile}','--remote-debugging-port=0',f'--ignore-certificate-errors-spki-list={pin}']
            # This runner is deliberately invoked inside a root-mapped, no-egress user/net namespace.
            if os.geteuid()==0:args.append('--no-sandbox')
            env=dict(os.environ,NO_PROXY='127.0.0.1,localhost',no_proxy='127.0.0.1,localhost')
            with open(folder/'chrome.log','w') as log:
                proc=subprocess.Popen([*args,'about:blank'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=log,env=env,start_new_session=True)
                port_file=profile/'DevToolsActivePort';deadline=time.monotonic()+45
                while not port_file.exists():
                    if proc.poll() is not None or time.monotonic()>deadline:raise RuntimeError('Chrome failed to start')
                    time.sleep(.1)
                port=int(port_file.read_text().splitlines()[0]);deadline=time.monotonic()+10
                while True:
                    try:page=next(x for x in devtools_json(port,'/json/list') if x.get('type')=='page');break
                    except (OSError,StopIteration,ValueError):
                        if time.monotonic()>deadline:raise
                        time.sleep(.1)
                conn=websocket.create_connection(page['webSocketDebuggerUrl'],timeout=20,suppress_origin=True);seq=0;dialogs=[]
                def send(method,params=None):
                    nonlocal seq
                    seq+=1;conn.send_text(json.dumps({'id':seq,'method':method,'params':params or {}}));return seq
                def call(method,params=None):
                    ident=send(method,params)
                    while True:
                        msg=json.loads(conn.recv())
                        if msg.get('method')=='Page.javascriptDialogOpening':
                            dialogs.append(msg['params']['message']);send('Page.handleJavaScriptDialog',{'accept':True})
                        if msg.get('id')!=ident:continue
                        if 'error' in msg:raise RuntimeError(f'DevTools {method}: {msg["error"]}')
                        return msg.get('result',{})
                def evaluate(js):
                    result=call('Runtime.evaluate',{'expression':js,'returnByValue':True})
                    if 'exceptionDetails' in result:raise RuntimeError(str(result['exceptionDetails']))
                    return result.get('result',{}).get('value')
                def ready(origin):
                    deadline=time.monotonic()+20
                    while time.monotonic()<deadline:
                        try:
                            if evaluate('location.origin')==origin and evaluate('document.body?.dataset.ready')=='true':return
                        except RuntimeError:pass
                        time.sleep(.15)
                    raise RuntimeError(f'Origin {origin} not ready')
                def choose(origin):
                    evaluate("document.getElementById('switch-server-auth').click();"+
                         "document.getElementById('server-switch-input').value="+json.dumps(origin)+";"+
                         "document.getElementById('server-switch-form').requestSubmit();true")
                    # Confirm is handled by CDP; navigation destroys the old context.
                    send('Runtime.evaluate',{'expression':"document.querySelector('#server-switch-list a').click()"})
                call('Page.enable');call('Page.navigate',{'url':a+'/'});ready(a)
                assert evaluate('window.isSecureContext') is True
                evaluate("sessionStorage.setItem('test-login','synthetic-A');true")
                # Refuse actual click while the call gate is active, then permit explicit choice.
                evaluate("window.testActive=true;document.getElementById('switch-server-auth').click();document.getElementById('server-switch-input').value="+json.dumps(b)+";document.getElementById('server-switch-form').requestSubmit();document.querySelector('#server-switch-list a').click();true")
                assert evaluate('location.origin')==a and evaluate("document.getElementById('server-switch-error').textContent").startswith('Сначала')
                evaluate('window.testActive=false;true')
                evaluate("document.getElementById('server-switch-close').click();true")
                choose(b);ready(b)
                assert evaluate("sessionStorage.getItem('test-login')") is None
                assert evaluate("localStorage.getItem('vault-chat.server-profiles.v1')") is None
                evaluate("sessionStorage.setItem('test-login','synthetic-B');true")
                choose(a);ready(a)
                assert evaluate("sessionStorage.getItem('test-login')")=='synthetic-A'
                assert len(dialogs)==2 and b in dialogs[0] and a in dialogs[1]
                for http in servers:
                    assert all(not auth for _,auth,_ in http.requests)
                    assert all(not referrer for path,_,referrer in http.requests if path=='/')
                print('WEB_SERVER_SWITCH_TWO_HTTPS_ORIGINS_ISOLATED_SESSION_NO_REFERRER_PASS')
        finally:
            if conn:conn.close()
            if proc:stop_process(proc)
            for http in servers:http.shutdown();http.server_close()


if __name__=='__main__':main()
