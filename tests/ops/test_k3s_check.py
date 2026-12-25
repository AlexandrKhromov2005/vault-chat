"""Unit tests for the pure k3s monitoring checker; no network or subprocesses."""
import base64
import json
from pathlib import Path
import sys
import unittest
import urllib.parse
import urllib.request
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.monitoring import k3s_check  # noqa: E402

PUBLIC_IP = '203.0.113.10'
PASSWORD = 'synthetic-grafana-password-value'
BODY_MARKER = 'SECRET-BODY-MARKER'


def monitoring_settings(**overrides):
    result = {
        'PROMETHEUS_PORT': 19090,
        'ALERTMANAGER_PORT': 19093,
        'GRAFANA_PORT': 13000,
        'NODE_EXPORTER_PORT': 19100,
        'BLACKBOX_PORT': 19115,
        'ALERT_JOURNAL_PORT': 19080,
    }
    result.update(overrides)
    return result


def vector_payload(samples):
    return json.dumps({
        'status': 'success',
        'data': {
            'resultType': 'vector',
            'result': [
                {'metric': metric, 'value': [1, str(value)]}
                for metric, value in samples
            ],
        },
    }).encode('utf-8')


def default_prometheus_samples():
    return {
        k3s_check.NODE_LOAD_QUERY: [
            ({'__name__': 'node_load15', 'instance': '127.0.0.1:19100'}, '0.42'),
        ],
        k3s_check.APP_UP_QUERY: [
            ({'__name__': 'up', 'job': job, 'instance': f'{job}:9100'}, 1)
            for job in ('auth', 'chat', 'media', 'calls')
        ] + [
            ({'__name__': 'up', 'job': 'gateway', 'instance': f'gateway-{index}:9100'}, 1)
            for index in (1, 2, 3)
        ],
        k3s_check.LOCAL_UP_QUERY: [
            ({'__name__': 'up', 'job': job, 'instance': f'127.0.0.1:{port}'}, 1)
            for job, port in (
                ('node', 19100), ('alertmanager', 19093), ('grafana', 13000),
                ('blackbox', 19115), ('prometheus', 19090),
            )
        ],
        k3s_check.STORAGE_PROBE_QUERY: [
            ({
                '__name__': 'probe_success',
                'job': 'storage-ready',
                'instance': k3s_check.MINIO_READY_URL,
            }, 1),
        ],
        k3s_check.DATA_TCP_PROBE_QUERY: [
            ({
                '__name__': 'probe_success',
                'job': 'data-tcp',
                'instance': target,
            }, 1)
            for target in k3s_check.DATA_TCP_TARGETS
        ],
        k3s_check.GATEWAY_READY_PROBE_QUERY: [
            ({
                '__name__': 'probe_success',
                'job': 'gateway-ready',
                'instance': f'https://{PUBLIC_IP}/ready',
            }, 1),
        ],
    }


def grafana_frames_payload(points=(0.5, 0.75)):
    return {
        'results': {
            'A': {
                'status': 200,
                'frames': [{
                    'schema': {
                        'fields': [
                            {'name': 'Time', 'type': 'time'},
                            {'name': 'Value', 'type': 'number'},
                        ],
                    },
                    'data': {'values': [[1, 2], list(points)]},
                }],
            },
        },
    }


def header_value(request, name):
    for key, value in request.headers.items():
        if key.lower() == name.lower():
            return value
    return None


class FakeMonitoring:
    def __init__(
        self,
        settings,
        *,
        prometheus=None,
        endpoints=None,
        grafana_health=None,
        grafana_query=None,
    ):
        self.settings = settings
        self.prometheus = default_prometheus_samples()
        if prometheus:
            self.prometheus.update(prometheus)
        self.endpoints = {name: (200, b'ok') for name in (
            'prometheus', 'alertmanager', 'grafana',
            'node-exporter', 'blackbox', 'alert-journal',
        )}
        if endpoints:
            self.endpoints.update(endpoints)
        self.grafana_health = grafana_health or {'status': 'OK'}
        self.grafana_query = grafana_query or grafana_frames_payload()
        self.calls = []

    def respond(self, value, request):
        if callable(value):
            return value(request)
        if isinstance(value, tuple) and len(value) == 2:
            return value
        if isinstance(value, list):
            return 200, vector_payload(value)
        if isinstance(value, dict):
            return 200, json.dumps(value).encode('utf-8')
        if isinstance(value, str):
            return 200, value.encode('utf-8')
        if isinstance(value, bytes):
            return 200, value
        raise AssertionError(f'Unsupported fake response: {value!r}')

    def __call__(self, request, *, timeout):
        self.calls.append((request, timeout))
        parts = urllib.parse.urlsplit(request.full_url)
        if parts.hostname != '127.0.0.1':
            raise AssertionError(f'unexpected host: {parts.hostname}')
        port = parts.port
        path = parts.path
        settings = self.settings
        if path == '/api/v1/query' and port == settings['PROMETHEUS_PORT']:
            query = urllib.parse.parse_qs(parts.query)['query'][0]
            if query not in self.prometheus:
                return 404, b''
            return self.respond(self.prometheus[query], request)
        if (
            path == k3s_check.GRAFANA_HEALTH_PATH
            and port == settings['GRAFANA_PORT']
        ):
            return self.respond(self.grafana_health, request)
        if path == k3s_check.GRAFANA_QUERY_PATH and port == settings['GRAFANA_PORT']:
            return self.respond(self.grafana_query, request)
        for name, port_key, endpoint_path in k3s_check.LOOPBACK_ENDPOINTS:
            if port == settings[port_key] and path == endpoint_path:
                return self.respond(self.endpoints[name], request)
        return 404, b''


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class K3sCheckTests(unittest.TestCase):
    def cnpg_samples(self):
        selector = '{job=~"postgres-auth|postgres-chat|postgres-media|postgres-calls"}'
        up, roles = [], []
        for domain in ('auth', 'chat', 'media', 'calls'):
            for index in range(3):
                labels = {'job': 'postgres-' + domain, 'instance': domain + str(index) + ':9187'}
                up.append(({'__name__': 'up', **labels}, 1))
                roles.append(({'__name__': 'cnpg_pg_replication_in_recovery', **labels}, int(index > 0)))
        return {
            k3s_check.DATA_TCP_PROBE_QUERY: default_prometheus_samples()[k3s_check.DATA_TCP_PROBE_QUERY][:1],
            'up' + selector: up,
            'cnpg_pg_replication_in_recovery' + selector: roles,
        }

    def test_cnpg_requires_twelve_native_targets_and_redis_probe(self):
        settings = monitoring_settings()
        fake = FakeMonitoring(settings, prometheus=self.cnpg_samples())
        k3s_check.check(settings, PASSWORD, request=fake, cnpg=True, timeout=0)

    def test_cnpg_rejects_missing_unhealthy_or_duplicate_members_and_two_primaries(self):
        settings = monitoring_settings()
        for case in ('missing', 'down', 'duplicate', 'two-primaries', 'missing-role', 'old-probe'):
            with self.subTest(case=case):
                samples = self.cnpg_samples()
                up = next(v for k, v in samples.items() if k.startswith('up'))
                roles = next(v for k, v in samples.items() if k.startswith('cnpg_pg'))
                if case == 'missing':
                    up.pop()
                elif case == 'down':
                    up[0] = (up[0][0], 0)
                elif case == 'duplicate':
                    up[1] = up[0]
                elif case == 'two-primaries':
                    roles[1] = (roles[1][0], 0)
                elif case == 'missing-role':
                    roles.pop()
                else:
                    samples[k3s_check.DATA_TCP_PROBE_QUERY] = default_prometheus_samples()[k3s_check.DATA_TCP_PROBE_QUERY]
                fake = FakeMonitoring(settings, prometheus=samples)
                with self.assertRaises(k3s_check.CheckError):
                    k3s_check.check(settings, PASSWORD, request=fake, cnpg=True, timeout=0)

    def test_port_forward_command_uses_loopback_deployment_and_six_ports(self):
        settings = monitoring_settings()
        original = dict(settings)
        command = k3s_check.port_forward_command(settings)
        self.assertEqual(command, [
            'k3s', 'kubectl', '-n', 'vault-chat-monitoring',
            'port-forward', '--address', '127.0.0.1', 'deployment/vault-monitoring',
            '19090:19090', '19093:19093', '13000:13000',
            '19100:19100', '19115:19115', '19080:19080',
        ])
        self.assertEqual(k3s_check.command(settings), command)
        self.assertEqual(k3s_check.port_forward(settings), command)
        self.assertEqual(settings, original)
        joined = ' '.join(command)
        self.assertNotIn('service/', joined)
        self.assertNotIn('svc/', joined)
        self.assertNotIn('0.0.0.0', joined)

        bad_settings = [
            {},
            monitoring_settings(PROMETHEUS_PORT=80),
            monitoring_settings(PROMETHEUS_PORT=65536),
            monitoring_settings(PROMETHEUS_PORT=True),
            monitoring_settings(PROMETHEUS_PORT='19090'),
            monitoring_settings(ALERTMANAGER_PORT=19090),
        ]
        for bad in bad_settings:
            with self.subTest(settings=bad):
                with self.assertRaises(ValueError):
                    k3s_check.port_forward_command(bad)

    def test_success_checks_endpoints_prometheus_and_authenticated_grafana(self):
        settings = monitoring_settings()
        fake = FakeMonitoring(settings)
        self.assertIsNone(k3s_check.check(
            settings, PASSWORD, request=fake, timeout=0, request_timeout=0.25,
        ))

        urls = [request.full_url for request, _ in fake.calls]
        for url in k3s_check.endpoint_urls(settings).values():
            self.assertIn(url, urls)
        self.assertEqual(len(k3s_check.endpoint_urls(settings)), 6)

        expected_auth = 'Basic ' + base64.b64encode(
            f'admin:{PASSWORD}'.encode('utf-8')
        ).decode('ascii')
        queries = []
        grafana_api_calls = []
        for request, timeout in fake.calls:
            self.assertEqual(timeout, 0.25)
            parts = urllib.parse.urlsplit(request.full_url)
            self.assertEqual(parts.hostname, '127.0.0.1')
            self.assertNotIn(PASSWORD, request.full_url)
            self.assertNotIn(PUBLIC_IP, request.full_url)
            if parts.path == '/api/v1/query':
                queries.append(urllib.parse.parse_qs(parts.query)['query'][0])
            if parts.path in (
                k3s_check.GRAFANA_HEALTH_PATH, k3s_check.GRAFANA_QUERY_PATH,
            ):
                grafana_api_calls.append(request)
                self.assertEqual(header_value(request, 'Authorization'), expected_auth)
        for expected in (
            k3s_check.NODE_LOAD_QUERY,
            k3s_check.APP_UP_QUERY,
            k3s_check.LOCAL_UP_QUERY,
            k3s_check.STORAGE_PROBE_QUERY,
            k3s_check.DATA_TCP_PROBE_QUERY,
        ):
            self.assertIn(expected, queries)
        self.assertNotIn(k3s_check.GATEWAY_READY_PROBE_QUERY, queries)
        self.assertEqual(len(grafana_api_calls), 2)
        health_request, query_request = sorted(
            grafana_api_calls,
            key=lambda request: request.get_method(),
        )
        self.assertEqual(health_request.get_method(), 'GET')
        self.assertEqual(
            health_request.full_url,
            f'http://127.0.0.1:{settings["GRAFANA_PORT"]}'
            f'{k3s_check.GRAFANA_HEALTH_PATH}',
        )
        self.assertEqual(query_request.get_method(), 'POST')
        body = json.loads(query_request.data.decode('utf-8'))
        query_spec = body['queries'][0]
        self.assertEqual(query_spec['datasource']['uid'], 'vault-prometheus')
        self.assertEqual(query_spec['expr'], 'node_load15')
        self.assertTrue(query_spec['instant'])
        self.assertFalse(query_spec['range'])
        self.assertNotIn(PASSWORD, query_request.data.decode('utf-8'))

    def test_gateway_ready_requires_explicit_post_edge_flag(self):
        settings = monitoring_settings()
        fake = FakeMonitoring(settings)
        k3s_check.check(
            settings, PASSWORD, request=fake, timeout=0, public_ip=PUBLIC_IP,
        )
        queries = [
            urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)['query'][0]
            for request, _ in fake.calls
            if request.full_url.startswith(
                f'http://127.0.0.1:{settings["PROMETHEUS_PORT"]}/api/v1/query'
            )
        ]
        self.assertNotIn(k3s_check.GATEWAY_READY_PROBE_QUERY, queries)

        failing_gateway = FakeMonitoring(
            settings,
            prometheus={k3s_check.GATEWAY_READY_PROBE_QUERY: [(
                {
                    '__name__': 'probe_success',
                    'job': 'gateway-ready',
                    'instance': f'https://{PUBLIC_IP}/ready',
                },
                0,
            )]},
        )
        k3s_check.check(
            settings, PASSWORD, request=failing_gateway, timeout=0,
            public_ip=PUBLIC_IP, post_edge=False,
        )

        post_edge = FakeMonitoring(settings)
        k3s_check.check(
            settings, PASSWORD, request=post_edge, timeout=0,
            public_ip=PUBLIC_IP, post_edge=True,
        )
        post_edge_queries = [
            urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)['query'][0]
            for request, _ in post_edge.calls
            if request.full_url.startswith(
                f'http://127.0.0.1:{settings["PROMETHEUS_PORT"]}/api/v1/query'
            )
        ]
        self.assertIn(k3s_check.GATEWAY_READY_PROBE_QUERY, post_edge_queries)

        with self.assertRaises(k3s_check.CheckError):
            k3s_check.check(
                settings, PASSWORD, request=failing_gateway, timeout=0,
                public_ip=PUBLIC_IP, post_edge=True,
            )
        for invalid_ip in (None, '', 'not-an-ip', '2001:db8::1'):
            with self.subTest(invalid_ip=invalid_ip):
                fake = FakeMonitoring(settings)
                with self.assertRaises(ValueError):
                    k3s_check.check(
                        settings, PASSWORD, request=fake, timeout=0,
                        public_ip=invalid_ip, post_edge=True,
                    )
                self.assertEqual(fake.calls, [])

    def test_each_of_six_loopback_endpoints_must_return_200(self):
        settings = monitoring_settings()
        for name, port_key, endpoint_path in k3s_check.LOOPBACK_ENDPOINTS:
            with self.subTest(endpoint=name):
                fake = FakeMonitoring(
                    settings,
                    endpoints={name: (503, BODY_MARKER.encode('utf-8'))},
                )
                with self.assertRaises(k3s_check.CheckError) as caught:
                    k3s_check.check(settings, PASSWORD, request=fake, timeout=0)
                self.assertIn(name, str(caught.exception))
                self.assertNotIn(BODY_MARKER, str(caught.exception))
                self.assertNotIn(PASSWORD, str(caught.exception))

    def test_prometheus_mock_failures_are_rejected_without_body_leaks(self):
        settings = monitoring_settings()
        base = default_prometheus_samples()

        def samples(query):
            return list(base[query])

        app_job_down = [
            (metric, 0 if metric.get('job') == 'chat' else value)
            for metric, value in samples(k3s_check.APP_UP_QUERY)
        ]
        gateway_two = [
            item for item in samples(k3s_check.APP_UP_QUERY)
            if item[0].get('job') != 'gateway'
        ] + [
            ({'__name__': 'up', 'job': 'gateway', 'instance': f'gateway-{index}:9100'}, 1)
            for index in (1, 2)
        ]
        gateway_duplicate = [
            item for item in samples(k3s_check.APP_UP_QUERY)
            if item[0].get('job') != 'gateway'
        ] + [
            ({'__name__': 'up', 'job': 'gateway', 'instance': 'gateway-1:9100'}, 1)
            for _ in range(3)
        ]
        local_down = [
            (metric, 0 if metric.get('job') == 'blackbox' else value)
            for metric, value in samples(k3s_check.LOCAL_UP_QUERY)
        ]
        data_down = [
            (metric, 0 if metric.get('instance') == k3s_check.DATA_TCP_TARGETS[0] else value)
            for metric, value in samples(k3s_check.DATA_TCP_PROBE_QUERY)
        ]
        cases = [
            ('malformed json', {
                k3s_check.NODE_LOAD_QUERY:
                    b'{"status":"success","' + BODY_MARKER.encode('utf-8'),
            }),
            ('node load empty', {k3s_check.NODE_LOAD_QUERY: []}),
            ('node load nonnumeric', {
                k3s_check.NODE_LOAD_QUERY: [
                    ({'__name__': 'node_load15'}, BODY_MARKER),
                ],
            }),
            ('node load nan', {
                k3s_check.NODE_LOAD_QUERY: [
                    ({'__name__': 'node_load15'}, 'NaN'),
                ],
            }),
            ('node load inf', {
                k3s_check.NODE_LOAD_QUERY: [
                    ({'__name__': 'node_load15'}, 'Inf'),
                ],
            }),
            ('node load wrong result type', {
                k3s_check.NODE_LOAD_QUERY: {
                    'status': 'success',
                    'data': {'resultType': 'matrix', 'result': []},
                },
            }),
            ('prometheus error status', {
                k3s_check.NODE_LOAD_QUERY: {
                    'status': 'error', 'error': BODY_MARKER, 'data': {},
                },
            }),
            ('app job missing', {
                k3s_check.APP_UP_QUERY: [
                    item for item in samples(k3s_check.APP_UP_QUERY)
                    if item[0].get('job') != 'auth'
                ],
            }),
            ('app job down', {k3s_check.APP_UP_QUERY: app_job_down}),
            ('gateway fewer than three', {
                k3s_check.APP_UP_QUERY: gateway_two,
            }),
            ('gateway duplicate instances', {
                k3s_check.APP_UP_QUERY: gateway_duplicate,
            }),
            ('exporter job down', {k3s_check.LOCAL_UP_QUERY: local_down}),
            ('exporter job missing', {
                k3s_check.LOCAL_UP_QUERY: [
                    item for item in samples(k3s_check.LOCAL_UP_QUERY)
                    if item[0].get('job') != 'alertmanager'
                ],
            }),
            ('storage probe down', {
                k3s_check.STORAGE_PROBE_QUERY: [(
                    {
                        '__name__': 'probe_success',
                        'job': 'storage-ready',
                        'instance': k3s_check.MINIO_READY_URL,
                    },
                    0,
                )],
            }),
            ('storage wrong target', {
                k3s_check.STORAGE_PROBE_QUERY: [(
                    {
                        '__name__': 'probe_success',
                        'job': 'storage-ready',
                        'instance': f'http://other.invalid/{BODY_MARKER}',
                    },
                    1,
                )],
            }),
            ('data probe missing', {
                k3s_check.DATA_TCP_PROBE_QUERY:
                    samples(k3s_check.DATA_TCP_PROBE_QUERY)[:-1],
            }),
            ('data probe down', {k3s_check.DATA_TCP_PROBE_QUERY: data_down}),
            ('data probe wrong target', {
                k3s_check.DATA_TCP_PROBE_QUERY: samples(k3s_check.DATA_TCP_PROBE_QUERY) + [(
                    {
                        '__name__': 'probe_success',
                        'job': 'data-tcp',
                        'instance': f'other.{BODY_MARKER}:5432',
                    },
                    1,
                )],
            }),
        ]
        for name, prometheus in cases:
            with self.subTest(case=name):
                fake = FakeMonitoring(settings, prometheus=prometheus)
                with self.assertRaises(k3s_check.CheckError) as caught:
                    k3s_check.check(settings, PASSWORD, request=fake, timeout=0)
                message = str(caught.exception)
                self.assertNotIn(PASSWORD, message)
                self.assertNotIn(BODY_MARKER, message)
                self.assertIsNone(caught.exception.__cause__)
                self.assertIsNone(caught.exception.__context__)

    def test_grafana_mock_failures_are_rejected_without_body_leaks(self):
        settings = monitoring_settings()
        wrong_points = grafana_frames_payload()
        wrong_points['results']['A']['frames'][0]['data']['values'][1] = [BODY_MARKER]
        nan_points = grafana_frames_payload()
        nan_points['results']['A']['frames'][0]['data']['values'][1] = ['NaN']
        no_points = grafana_frames_payload()
        no_points['results']['A']['frames'][0]['data']['values'][1] = []
        cases = [
            ('health status not OK', {
                'grafana_health': {'status': 'ERROR', 'message': BODY_MARKER},
            }),
            ('health unauthorized', {
                'grafana_health': (401, BODY_MARKER.encode('utf-8')),
            }),
            ('health invalid json', {
                'grafana_health': b'{' + BODY_MARKER.encode('utf-8'),
            }),
            ('query error field', {
                'grafana_query': {
                    'results': {'A': {'error': BODY_MARKER, 'frames': []}},
                },
            }),
            ('query no frames', {
                'grafana_query': {'results': {'A': {'status': 200, 'frames': []}}},
            }),
            ('query no points', {'grafana_query': no_points}),
            ('query nonnumeric points', {'grafana_query': wrong_points}),
            ('query nonfinite points', {'grafana_query': nan_points}),
            ('query http error', {
                'grafana_query': (500, BODY_MARKER.encode('utf-8')),
            }),
        ]
        for name, overrides in cases:
            with self.subTest(case=name):
                fake = FakeMonitoring(settings, **overrides)
                with self.assertRaises(k3s_check.CheckError) as caught:
                    k3s_check.check(settings, PASSWORD, request=fake, timeout=0)
                message = str(caught.exception)
                self.assertNotIn(PASSWORD, message)
                self.assertNotIn(BODY_MARKER, message)
                self.assertIsNone(caught.exception.__cause__)
                self.assertIsNone(caught.exception.__context__)

    def test_default_request_never_proxies_or_redirects_credentials(self):
        with mock.patch.object(urllib.request, 'build_opener') as build:
            self.assertIs(k3s_check._direct_opener(), build.return_value.open)
            proxy, redirect = build.call_args.args
            self.assertEqual(proxy.proxies, {})
            req = urllib.request.Request('http://127.0.0.1:3000/api/health',
                                         headers={'Authorization': 'Basic synthetic'})
            self.assertIsNone(redirect.redirect_request(
                req, None, 302, 'redirect', {}, 'https://example.invalid/'))
        bad = grafana_frames_payload()
        del bad['results']['A']['frames'][0]['schema']
        fake = FakeMonitoring(monitoring_settings(), grafana_query=bad)
        with self.assertRaises(k3s_check.CheckError):
            k3s_check.check_grafana(monitoring_settings(), PASSWORD, request=fake)

    def test_request_exception_is_sanitized(self):
        settings = monitoring_settings()

        def broken(request, *, timeout):
            raise RuntimeError(f'{PASSWORD} {BODY_MARKER}')

        with self.assertRaises(k3s_check.CheckError) as caught:
            k3s_check.check(settings, PASSWORD, request=broken, timeout=0)
        message = str(caught.exception)
        self.assertNotIn(PASSWORD, message)
        self.assertNotIn(BODY_MARKER, message)
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    def test_bounded_retry_uses_injected_clock_and_sleep(self):
        settings = monitoring_settings()
        clock = FakeClock()
        fake = FakeMonitoring(settings)
        failures = [1]

        def flaky(request, *, timeout):
            if failures[0] > 0:
                failures[0] -= 1
                fake.calls.append((request, timeout))
                return 503, b'not ready'
            return fake(request, timeout=timeout)

        self.assertIsNone(k3s_check.check(
            settings, PASSWORD, request=flaky,
            timeout=5, request_timeout=0.5, retry_interval=1,
            clock=clock, sleep=clock.sleep,
        ))
        self.assertEqual(clock.sleeps, [1.0])
        self.assertEqual(clock.now, 1.0)
        self.assertTrue(all(timeout == 0.5 for _, timeout in fake.calls))

    def test_retry_is_bounded_when_clock_does_not_advance(self):
        settings = monitoring_settings()
        clock = FakeClock()
        fake = FakeMonitoring(
            settings,
            endpoints={'prometheus': (503, b'not ready')},
        )
        with self.assertRaises(k3s_check.CheckError):
            k3s_check.check(
                settings, PASSWORD, request=fake,
                timeout=3, retry_interval=1,
                clock=clock, sleep=clock.sleep,
            )
        endpoint_calls = [
            request for request, _ in fake.calls
            if urllib.parse.urlsplit(request.full_url).path == '/-/ready'
            and urllib.parse.urlsplit(request.full_url).port
            == settings['PROMETHEUS_PORT']
        ]
        self.assertEqual(len(endpoint_calls), 4)
        self.assertLessEqual(clock.now, 3)

        static_clock = FakeClock()
        no_sleep_fake = FakeMonitoring(
            settings,
            endpoints={'prometheus': (503, b'not ready')},
        )
        with self.assertRaises(k3s_check.CheckError):
            k3s_check.check(
                settings, PASSWORD, request=no_sleep_fake,
                timeout=1, retry_interval=1,
                clock=lambda: 0.0, sleep=lambda _seconds: None,
            )
        self.assertEqual(len(no_sleep_fake.calls), 2)

    def test_password_newline_and_bytes_are_accepted_without_url_leaks(self):
        settings = monitoring_settings()
        fake = FakeMonitoring(settings)
        self.assertIsNone(k3s_check.check(
            settings, (PASSWORD + '\n').encode('utf-8'), request=fake, timeout=0,
        ))
        expected_auth = 'Basic ' + base64.b64encode(
            f'admin:{PASSWORD}'.encode('utf-8')
        ).decode('ascii')
        for request, _ in fake.calls:
            self.assertNotIn(PASSWORD, request.full_url)
            if request.full_url.endswith(k3s_check.GRAFANA_HEALTH_PATH):
                self.assertEqual(header_value(request, 'Authorization'), expected_auth)

    def test_invalid_inputs_fail_before_any_request(self):
        settings = monitoring_settings()
        fake = FakeMonitoring(settings)
        for bad_settings in (
            {},
            monitoring_settings(PROMETHEUS_PORT=80),
            monitoring_settings(ALERTMANAGER_PORT=19090),
        ):
            with self.subTest(settings=bad_settings):
                with self.assertRaises(ValueError):
                    k3s_check.check(bad_settings, PASSWORD, request=fake, timeout=0)
                self.assertEqual(fake.calls, [])

        for password in (None, '', '\n', b'', b'\xff'):
            with self.subTest(password=password):
                with self.assertRaises(ValueError):
                    k3s_check.check(settings, password, request=fake, timeout=0)
                self.assertEqual(fake.calls, [])
        with self.assertRaises(ValueError):
            k3s_check.check(
                settings, PASSWORD, grafana_password=PASSWORD,
                request=fake, timeout=0,
            )
        self.assertEqual(fake.calls, [])

        with self.assertRaises(TypeError):
            k3s_check.check(settings, PASSWORD, request='not callable', timeout=0)
        with self.assertRaises(ValueError):
            k3s_check.check(
                settings, PASSWORD, request=fake, timeout=0, user='bad:user',
            )
        for timeout in (-1, float('nan'), True):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    k3s_check.check(
                        settings, PASSWORD, request=fake, timeout=timeout,
                    )
        for request_timeout in (0, -1, float('inf'), True):
            with self.subTest(request_timeout=request_timeout):
                with self.assertRaises(ValueError):
                    k3s_check.check(
                        settings, PASSWORD, request=fake,
                        timeout=0, request_timeout=request_timeout,
                    )
        for interval in (-1, float('nan'), True):
            with self.subTest(interval=interval):
                with self.assertRaises(ValueError):
                    k3s_check.check(
                        settings, PASSWORD, request=fake,
                        timeout=0, retry_interval=interval,
                    )
        for attempts in (0, -1, True, 1.5):
            with self.subTest(attempts=attempts):
                with self.assertRaises(ValueError):
                    k3s_check.check(
                        settings, PASSWORD, request=fake,
                        timeout=0, attempts=attempts,
                    )
        with self.assertRaises(TypeError):
            k3s_check.check(
                settings, PASSWORD, request=fake, timeout=0, clock='clock',
            )
        with self.assertRaises(TypeError):
            k3s_check.check(
                settings, PASSWORD, request=fake, timeout=0, sleep='sleep',
            )
        self.assertEqual(fake.calls, [])


if __name__ == '__main__':
    unittest.main()
