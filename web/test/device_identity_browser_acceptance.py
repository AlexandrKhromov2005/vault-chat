#!/usr/bin/env python3
"""Real-Chrome acceptance for the Web device identity flow.

Requires Chrome/Chromium and the Python websocket-client package. Uses only a
loopback module server and Chrome DevTools Protocol; no external services or
real credentials are involved.
"""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener

import websocket

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / 'web' / 'static' / 'app'
FIXTURE = ROOT / 'web' / 'test' / 'device_identity_browser_fixture.mjs'
GATEWAY_FIXTURE = ROOT / 'web' / 'test' / 'device_identity_gateway_browser_fixture.mjs'
E2EE_VECTORS = (ROOT / 'interop' / 'e2ee' / 'test-vectors').resolve()
E2EE_PKG_WEB = (ROOT / 'interop' / 'e2ee' / 'pkg-web').resolve()
CSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'"


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/':
            data = b'''<!doctype html><meta charset="utf-8"><title>device identity acceptance</title>
<body><output id="result">PENDING</output>
<script type="module" src="/test/device_identity_browser_fixture.mjs"></script></body>'''
            content_type = 'text/html; charset=utf-8'
        else:
            if self.path == '/test/device_identity_browser_fixture.mjs':
                source = FIXTURE
                content_type = 'text/javascript; charset=utf-8'
            elif self.path in (
                '/app/e2ee/test-vectors/device-identity.json',
                '/app/e2ee/device-identity.json',
            ):
                source = (E2EE_VECTORS / 'device-identity.json').resolve()
                if not source.is_relative_to(E2EE_VECTORS):
                    self.send_error(404)
                    return
                content_type = 'application/json; charset=utf-8'
            elif self.path.startswith('/app/e2ee/'):
                relative = self.path.removeprefix('/app/e2ee/')
                if relative.startswith('pkg-web/'):
                    relative = relative.removeprefix('pkg-web/')
                if Path(relative).suffix not in ('.js', '.wasm'):
                    self.send_error(404)
                    return
                source = (E2EE_PKG_WEB / relative).resolve()
                if not source.is_relative_to(E2EE_PKG_WEB):
                    self.send_error(404)
                    return
                content_type = ('application/wasm' if source.suffix == '.wasm'
                                else 'text/javascript; charset=utf-8')
            elif self.path.startswith('/app/') and self.path.endswith('.mjs'):
                source = (APP / self.path.removeprefix('/app/')).resolve()
                if not source.is_relative_to(APP.resolve()):
                    self.send_error(404)
                    return
                content_type = 'text/javascript; charset=utf-8'
            else:
                self.send_error(404)
                return
            try:
                data = source.read_bytes()
            except OSError:
                self.send_error(404)
                return
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Security-Policy', CSP)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args):
        pass


def devtools_json(port, path):
    opener = build_opener(ProxyHandler({}))
    with opener.open(f'http://127.0.0.1:{port}{path}', timeout=5) as response:
        return json.load(response)


def stop_process(process):
    if process.poll() is not None:
        return
    os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def cleanup_directory(directory):
    for attempt in range(50):
        try:
            shutil.rmtree(directory)
            return
        except FileNotFoundError:
            return
        except OSError:
            if attempt == 49:
                raise
            time.sleep(0.1)


def require_loopback(value, label):
    parsed = urlsplit(value)
    if parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost', '::1'):
        raise RuntimeError(f'{label} must use loopback HTTP')
    return value.rstrip('/')


def gateway_configuration():
    base = require_loopback(os.environ['VAULT_CHAT_WEB_GATEWAY_URL'], 'Gateway URL')
    dsn = os.environ.get('VAULT_CHAT_WEB_INVITE_DATABASE_URL', '')
    parsed = urlsplit(dsn)
    if parsed.scheme not in ('postgres', 'postgresql') or parsed.hostname not in ('127.0.0.1', 'localhost', '::1'):
        raise RuntimeError('invitation database must use loopback PostgreSQL')
    unique = uuid.uuid4().hex[:12]
    email = f'device-browser-{unique}@example.com'
    environment = dict(os.environ, AUTH_DATABASE_URL=dsn)
    output = subprocess.check_output(
        ['go', 'run', './cmd/invite', email], cwd=ROOT, env=environment, text=True, timeout=90,
    )
    invitation = json.loads(output).get('invitation_token')
    if not isinstance(invitation, str) or not invitation:
        raise RuntimeError('invitation command returned no token')
    return {
        'base': base,
        'email': email,
        'username': f'device_{unique}',
        'password': 'Password123',
        'invitationToken': invitation,
    }


def main():
    browser = shutil.which('google-chrome') or shutil.which('chromium')
    if not browser:
        raise RuntimeError('Google Chrome or Chromium is required')

    gateway = gateway_configuration() if os.environ.get('VAULT_CHAT_WEB_GATEWAY_URL') else None
    fixture = None
    fixture_thread = None
    if gateway is None:
        fixture = ThreadingHTTPServer(('127.0.0.1', 0), FixtureHandler)
        fixture.daemon_threads = True
        fixture_thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        fixture_thread.start()
    process = None
    connection = None
    try:
        with tempfile.TemporaryDirectory(prefix='vault-device-browser-', ignore_cleanup_errors=True) as directory:
            profile = Path(directory) / 'profile'
            environment = dict(os.environ)
            environment['NO_PROXY'] = '127.0.0.1,localhost'
            environment['no_proxy'] = environment['NO_PROXY']
            process = subprocess.Popen([
                browser,
                '--headless=new',
                '--disable-gpu',
                '--disable-background-networking',
                '--disable-component-update',
                '--disable-default-apps',
                '--disable-sync',
                '--no-first-run',
                '--proxy-server=direct://',
                f'--user-data-dir={profile}',
                '--remote-debugging-port=0',
                'about:blank',
            ], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                text=True, env=environment, start_new_session=True)
            try:
                port_file = profile / 'DevToolsActivePort'
                deadline = time.monotonic() + 60
                while not port_file.exists():
                    if process.poll() is not None:
                        raise RuntimeError(f'Chrome exited with {process.returncode}')
                    if time.monotonic() >= deadline:
                        raise RuntimeError('Chrome DevTools endpoint did not become ready')
                    time.sleep(0.1)
                port = int(port_file.read_text().splitlines()[0])
                deadline = time.monotonic() + 10
                while True:
                    try:
                        targets = devtools_json(port, '/json/list')
                        page = next(target for target in targets if target.get('type') == 'page')
                        break
                    except (OSError, StopIteration, json.JSONDecodeError):
                        if time.monotonic() >= deadline:
                            raise RuntimeError('Chrome page target did not become ready')
                        time.sleep(0.1)
                connection = websocket.create_connection(
                    page['webSocketDebuggerUrl'], timeout=75, suppress_origin=True,
                )
                next_id = 0

                def call(method, params=None):
                    nonlocal next_id
                    next_id += 1
                    message_id = next_id
                    connection.send_text(json.dumps({'id': message_id, 'method': method, 'params': params or {}}))
                    while True:
                        message = json.loads(connection.recv())
                        if message.get('id') != message_id:
                            continue
                        if 'error' in message:
                            raise RuntimeError(f'DevTools {method}: {message["error"]}')
                        return message.get('result', {})

                call('Page.enable')
                page_url = f'{gateway["base"]}/' if gateway else f'http://127.0.0.1:{fixture.server_port}/'
                call('Page.navigate', {'url': page_url})
                if gateway:
                    expected_origin = gateway['base']
                    deadline = time.monotonic() + 15
                    while True:
                        evaluated = call('Runtime.evaluate', {
                            'expression': 'location.origin', 'returnByValue': True,
                        })
                        if evaluated.get('result', {}).get('value') == expected_origin:
                            break
                        if time.monotonic() >= deadline:
                            raise RuntimeError('Gateway page did not become ready')
                        time.sleep(0.1)
                    config = {key: value for key, value in gateway.items() if key != 'base'}
                    source = GATEWAY_FIXTURE.read_text()
                    call('Runtime.evaluate', {
                        'expression': f'{source}\nwindow.deviceIdentityAcceptance = ' +
                            f'runDeviceIdentityGatewayAcceptance({json.dumps(config)})',
                    })
                deadline = time.monotonic() + 15
                while True:
                    evaluated = call('Runtime.evaluate', {
                        'expression': 'typeof window.deviceIdentityAcceptance',
                        'returnByValue': True,
                    })
                    if evaluated.get('result', {}).get('value') == 'object':
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError('browser fixture did not initialize')
                    time.sleep(0.1)
                evaluated = call('Runtime.evaluate', {
                    'expression': '''(async () => {
  try {
    return {ok: true, value: await window.deviceIdentityAcceptance};
  } catch (error) {
    return {ok: false, error: String(error), stack: error && error.stack};
  }
})()''',
                    'awaitPromise': True,
                    'returnByValue': True,
                })
                if 'exceptionDetails' in evaluated:
                    raise RuntimeError(f'browser evaluation failed: {evaluated["exceptionDetails"]}')
                outcome = evaluated.get('result', {}).get('value')
                if not outcome or not outcome.get('ok'):
                    raise RuntimeError(f'browser acceptance failed: {outcome}')
                result = outcome['value']
                expected = {'challengeCount': 1, 'completeCount': 1, 'verifiedCount': 1, 'revokeCount': 1}
                if gateway:
                    expected['remoteRevoked'] = True
                    expected['trustVersion'] = 2
                else:
                    expected['trustVersion'] = 3
                for key, value in expected.items():
                    if result.get(key) != value:
                        raise RuntimeError(f'unexpected {key}: {result}')
                if not isinstance(result.get('deviceId'), str) or len(result['deviceId']) != 36:
                    raise RuntimeError(f'invalid device ID: {result}')
                if not isinstance(result.get('fingerprint'), str) or len(result['fingerprint']) != 64:
                    raise RuntimeError(f'invalid fingerprint: {result}')
                mode = 'Gateway' if gateway else 'synthetic API'
                print(f'Chrome Worker/IndexedDB/Web Locks/WebCrypto device identity acceptance ({mode}): OK')
                print(json.dumps(result, sort_keys=True))
            finally:
                if connection:
                    connection.close()
                if process:
                    stderr = process.stderr.read() if process.poll() is not None else ''
                    stop_process(process)
                    if process.returncode not in (0, -signal.SIGTERM) and stderr:
                        print(stderr[-2000:])
    finally:
        if fixture:
            fixture.shutdown()
            fixture.server_close()
        if fixture_thread:
            fixture_thread.join(timeout=5)
        if 'directory' in locals():
            cleanup_directory(directory)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, websocket.WebSocketException) as error:
        raise SystemExit(f'Chrome device identity acceptance failed: {error}')
