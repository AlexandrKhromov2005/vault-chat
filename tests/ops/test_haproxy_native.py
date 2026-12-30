"""Focused unit tests for bounded HAProxy native textfile collection."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.monitoring import haproxy_native, operations  # noqa: E402


NATIVE_TEXT = '\n'.join([
    '# HELP haproxy_backend_current_sessions Current sessions',
    'haproxy_backend_current_sessions{proxy="gateways"} 3',
    'haproxy_backend_current_sessions{proxy="other"} 99',
    'haproxy_backend_connection_errors_total{proxy="gateways"} 2',
    'haproxy_backend_queue{proxy="gateways"} 7',
    'haproxy_server_status{proxy="gateways",server="gateway-1",state="UP"} 1',
    'haproxy_server_status{proxy="gateways",server="gateway-2",state="DOWN"} 0',
    'haproxy_server_status{proxy="other",server="other-1",state="UP"} 1',
    '',
])


class FakeResponse:
    def __init__(self, body, status=200, content_length=None):
        self.status = status
        self.body = body if isinstance(body, bytes) else body.encode('utf-8')
        self.position = 0
        self.read_sizes = []
        self.closed = False
        self.headers = {}
        if content_length is not None:
            self.headers['Content-Length'] = str(content_length)

    def getheader(self, name):
        return self.headers.get(name)

    def read(self, size):
        self.read_sizes.append(size)
        chunk = self.body[self.position:self.position + size]
        self.position += len(chunk)
        return chunk

    def close(self):
        self.closed = True


class FakeConnection:
    instances = []
    response = FakeResponse('')
    error = None

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.request_args = None
        self.closed = False
        FakeConnection.instances.append(self)

    def request(self, method, path, *args, **kwargs):
        self.request_args = (method, path, args, kwargs)
        if FakeConnection.error is not None:
            raise FakeConnection.error

    def getresponse(self):
        return FakeConnection.response

    def close(self):
        self.closed = True


class HaproxyNativeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_fetch_is_direct_bounded_loopback_get_without_redirects(self):
        FakeConnection.instances = []
        FakeConnection.error = None
        FakeConnection.response = FakeResponse(NATIVE_TEXT)
        with mock.patch.object(haproxy_native.http.client, 'HTTPConnection',
                               FakeConnection):
            text = haproxy_native.fetch_metrics()
        self.assertEqual(text, NATIVE_TEXT)
        connection = FakeConnection.instances[0]
        self.assertEqual((connection.host, connection.port, connection.timeout),
                         ('127.0.0.1', 19101, 2))
        self.assertEqual(connection.request_args[:2], ('GET', '/metrics'))
        self.assertTrue(connection.closed)
        self.assertTrue(FakeConnection.response.closed)

        FakeConnection.instances = []
        FakeConnection.response = FakeResponse('redirect', status=302)
        with mock.patch.object(haproxy_native.http.client, 'HTTPConnection',
                               FakeConnection):
            with self.assertRaises(haproxy_native.ScrapeError):
                haproxy_native.fetch_metrics()
        self.assertTrue(FakeConnection.instances[0].closed)
        self.assertTrue(FakeConnection.response.closed)

    def test_fetch_rejects_declared_and_streamed_oversize_responses(self):
        limit = haproxy_native.MAX_RESPONSE_BYTES
        FakeConnection.instances = []
        FakeConnection.error = None
        FakeConnection.response = FakeResponse('x' * (limit + 1),
                                               content_length=limit + 1)
        with mock.patch.object(haproxy_native.http.client, 'HTTPConnection',
                               FakeConnection):
            with self.assertRaises(haproxy_native.ScrapeError):
                haproxy_native.fetch_metrics()
        self.assertEqual(FakeConnection.response.read_sizes, [])
        self.assertTrue(FakeConnection.instances[0].closed)

        FakeConnection.instances = []
        FakeConnection.response = FakeResponse('x' * (limit + 1))
        with mock.patch.object(haproxy_native.http.client, 'HTTPConnection',
                               FakeConnection):
            with self.assertRaises(haproxy_native.ScrapeError):
                haproxy_native.fetch_metrics()
        response = FakeConnection.response
        self.assertLessEqual(sum(response.read_sizes), limit + 1)
        self.assertTrue(FakeConnection.instances[0].closed)
        self.assertTrue(response.closed)

    def test_healthy_collect_publishes_only_gateway_up_samples_atomically(self):
        with mock.patch.object(haproxy_native, 'fetch_metrics',
                               return_value=NATIVE_TEXT):
            self.assertTrue(haproxy_native.collect(self.root, now=100.5))
        target = self.root / 'haproxy.prom'
        text = target.read_text()
        self.assertIn('haproxy_backend_current_sessions{proxy="gateways"} 3', text)
        self.assertIn('haproxy_backend_connection_errors_total{proxy="gateways"} 2',
                      text)
        self.assertIn(
            'haproxy_server_status{proxy="gateways",server="gateway-1",'
            'state="UP"} 1',
            text,
        )
        self.assertNotIn('proxy="other"', text)
        self.assertNotIn('gateway-2', text)
        self.assertNotIn('haproxy_backend_queue', text)
        self.assertIn('haproxy_scrape_success 1', text)
        self.assertIn('haproxy_scrape_timestamp_seconds 100.5', text)
        self.assertEqual(target.stat().st_mode & 0o777, 0o644)
        self.assertEqual([path.name for path in self.root.iterdir()],
                         ['haproxy.prom'])

    def test_failure_replaces_stale_samples_with_success_zero(self):
        with mock.patch.object(haproxy_native, 'fetch_metrics',
                               return_value=NATIVE_TEXT):
            self.assertTrue(haproxy_native.collect(self.root, now=10))
        with mock.patch.object(haproxy_native, 'fetch_metrics',
                               side_effect=OSError('unavailable')):
            self.assertFalse(haproxy_native.collect(self.root, now=20))
        text = (self.root / 'haproxy.prom').read_text()
        self.assertIn('haproxy_scrape_success 0', text)
        self.assertIn('haproxy_scrape_timestamp_seconds 20', text)
        for name in ('haproxy_backend_current_sessions',
                     'haproxy_backend_connection_errors_total',
                     'haproxy_server_status'):
            self.assertNotIn(name, text)

    def test_missing_expected_family_is_a_scrape_failure(self):
        missing = '\n'.join(
            line for line in NATIVE_TEXT.splitlines()
            if not line.startswith('haproxy_backend_connection_errors_total')
        )
        with mock.patch.object(haproxy_native, 'fetch_metrics',
                               return_value=missing):
            self.assertFalse(haproxy_native.collect(self.root, now=30))
        text = (self.root / 'haproxy.prom').read_text()
        self.assertIn('haproxy_scrape_success 0', text)
        self.assertNotIn('haproxy_backend_current_sessions', text)

    def test_unsafe_labels_malformed_lines_and_nonfinite_values_are_rejected(self):
        cases = {
            'extra label':
                'haproxy_backend_current_sessions{proxy="gateways",evil="x"} 1',
            'unsafe server':
                'haproxy_server_status{proxy="gateways",server="bad\\"}",'
                'state="UP"} 1',
            'unsafe state':
                'haproxy_server_status{proxy="gateways",server="gw",'
                'state="UP,evil"} 1',
            'duplicate label':
                'haproxy_backend_current_sessions{proxy="gateways",'
                'proxy="gateways"} 1',
            'nan value':
                'haproxy_backend_current_sessions{proxy="gateways"} nan',
            'infinite value':
                'haproxy_backend_connection_errors_total{proxy="gateways"} 1e999',
        }
        for label, replacement in cases.items():
            with self.subTest(case=label):
                lines = [
                    line for line in NATIVE_TEXT.splitlines()
                    if not line.startswith(replacement.split('{', 1)[0] + '{')
                ]
                lines.append(replacement)
                with self.assertRaises(haproxy_native.ScrapeError):
                    haproxy_native.parse_metrics('\n'.join(lines))

    def test_remove_removes_only_haproxy_prom(self):
        (self.root / 'haproxy.prom').write_text('old\n')
        (self.root / 'operations.prom').write_text('operations\n')
        (self.root / 'other.prom').write_text('other\n')
        haproxy_native.remove(self.root)
        self.assertFalse((self.root / 'haproxy.prom').exists())
        self.assertEqual((self.root / 'operations.prom').read_text(),
                         'operations\n')
        self.assertEqual((self.root / 'other.prom').read_text(), 'other\n')
        haproxy_native.remove(self.root)

    def test_operations_collects_haproxy_only_when_k3s_is_active(self):
        env = {
            'VAULT_METRICS_DIR': str(self.root),
            'VAULT_BACKUP_ROOT': str(self.root / 'backups'),
        }
        def run_for(active):
            def run(command, **kwargs):
                self.assertIn('timeout', kwargs)
                if command[:2] == ['systemctl', 'is-active']:
                    self.assertEqual(
                        command,
                        ['systemctl', 'is-active', '--quiet', 'k3s.service'],
                    )
                    return subprocess.CompletedProcess(command, active)
                return subprocess.CompletedProcess(command, 0,
                                                   stdout='success\n',
                                                   stderr='')
            return run

        with mock.patch.dict(os.environ, env, clear=False):
            (self.root / 'haproxy.prom').write_text('stale\n')
            with mock.patch.object(operations.subprocess, 'run',
                                   side_effect=run_for(3)):
                operations.collect()
            self.assertFalse((self.root / 'haproxy.prom').exists())
            operations_text = (self.root / 'operations.prom').read_text()
            for metric in ('vault_backup_last_success_timestamp_seconds',
                           'vault_backup_last_attempt_success',
                           'vault_certbot_last_attempt_success',
                           'vault_operations_collected_timestamp_seconds'):
                self.assertIn(metric, operations_text)

            with mock.patch.object(operations.subprocess, 'run',
                                   side_effect=run_for(0)), \
                 mock.patch.object(haproxy_native, 'fetch_metrics',
                                   return_value=NATIVE_TEXT):
                operations.collect()
            self.assertIn('haproxy_scrape_success 1',
                          (self.root / 'haproxy.prom').read_text())
            self.assertIn('vault_operations_collected_timestamp_seconds',
                          (self.root / 'operations.prom').read_text())

    def test_operations_timeout_during_active_check_removes_haproxy_only(self):
        (self.root / 'haproxy.prom').write_text('stale\n')
        (self.root / 'keep.prom').write_text('keep\n')
        env = {
            'VAULT_METRICS_DIR': str(self.root),
            'VAULT_BACKUP_ROOT': str(self.root / 'backups'),
        }
        def run(command, **kwargs):
            if command[:2] == ['systemctl', 'is-active']:
                raise subprocess.TimeoutExpired(command, kwargs['timeout'])
            return subprocess.CompletedProcess(command, 0, stdout='success\n',
                                               stderr='')
        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(operations.subprocess, 'run', side_effect=run):
            operations.collect()
        self.assertFalse((self.root / 'haproxy.prom').exists())
        self.assertEqual((self.root / 'keep.prom').read_text(), 'keep\n')
        self.assertTrue((self.root / 'operations.prom').exists())


if __name__ == '__main__':
    unittest.main()
