"""Focused k3s monitoring transition tests; no subprocess or real cluster access."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.monitoring import (  # noqa: E402
    k3s_check, k3s_forward, k3s_transition, k3s_workloads,
)

PUBLIC_IP = '203.0.113.10'
PASSWORD = b'synthetic-grafana-password\n'
TOKEN = b'synthetic-telegram-token\n'
CHAT_ID = '12345'
MONITORING_ENV = (
    'PROMETHEUS_PORT=29090\n'
    'ALERTMANAGER_PORT=29093\n'
    'GRAFANA_PORT=23000\n'
    'NODE_EXPORTER_PORT=29100\n'
    'BLACKBOX_PORT=29115\n'
    'ALERT_JOURNAL_PORT=29080\n'
)


class FakeRun:
    def __init__(self, trace, fail=False):
        self.trace = trace
        self.fail = fail
        self.calls = []

    def __call__(self, command, **options):
        self.calls.append((list(command), dict(options)))
        self.trace.append(('run', list(command)))
        if self.fail:
            raise RuntimeError('command failed')
        return ''


class FakeUnit:
    def __init__(self, trace):
        self.trace = trace
        self.calls = []

    def __call__(self, action, *arguments):
        self.calls.append((action, arguments))
        self.trace.append(('unit', action, arguments))


class FakeKubectl:
    def __init__(self, trace, pods='', namespace='namespace/vault-chat-monitoring'):
        self.trace = trace
        self.pods = pods
        self.namespace = namespace
        self.calls = []

    def __call__(self, *arguments, **options):
        self.calls.append((arguments, dict(options)))
        self.trace.append(('kubectl', arguments))
        if arguments[:2] == ('get', 'namespace'):
            return self.namespace
        if arguments[:2] == ('get', 'pods'):
            return self.pods
        return ''


class FakeProcess:
    def __init__(self, trace, wait_timeout=False):
        self.trace = trace
        self.wait_timeout = wait_timeout
        self.terminated = 0
        self.killed = 0
        self.waits = []

    def poll(self):
        return None

    def terminate(self):
        self.terminated += 1
        self.trace.append(('terminate',))

    def wait(self, timeout=None):
        self.waits.append(timeout)
        self.trace.append(('wait', timeout))
        if self.wait_timeout:
            self.wait_timeout = False
            raise subprocess.TimeoutExpired('k3s', timeout)
        return 0

    def kill(self):
        self.killed += 1
        self.trace.append(('kill',))


class FakePopen:
    def __init__(self, trace, process):
        self.trace = trace
        self.process = process
        self.calls = []

    def __call__(self, command, **options):
        self.calls.append((list(command), dict(options)))
        self.trace.append(('popen', list(command)))
        return self.process


def ports_free_factory(trace, free):
    def ports_free():
        trace.append(('ports_free',))
        return free
    return ports_free


class TransitionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / '.env.monitoring').write_text(MONITORING_ENV)
        (self.root / '.env.vps').write_text('S3_METRICS_ACCESS_KEY=synthetic-metrics-access-key\nS3_METRICS_SECRET_KEY=synthetic-metrics-secret-key-0123456789\n')
        self.password = self.root / 'secrets/grafana_admin_password'
        self.password.parent.mkdir(parents=True)
        self.password.write_bytes(PASSWORD)

    def write_telegram(self, token=TOKEN, chat_id=CHAT_ID):
        directory = self.root / 'secrets/monitoring'
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'telegram_token').write_bytes(token)
        (directory / 'telegram_chat_id').write_text(chat_id)

    def test_preflight_validates_then_pulls_every_pinned_image(self):
        trace = []
        run = FakeRun(trace)
        k3s_transition.preflight(self.root, PUBLIC_IP, run)
        images = sorted(set(k3s_workloads.IMAGES.values()))
        self.assertEqual(
            [call for call, _ in run.calls],
            [['k3s', 'crictl', 'pull', image] for image in images],
        )
        self.assertEqual([options for _, options in run.calls],
                         [{'timeout': 600}] * len(images))

    def test_verified_cache_requires_exact_repository_and_digest(self):
        digest = 'sha256:' + 'a' * 64
        image = 'grafana/grafana:13.2.4@' + digest
        def observation(ref):
            return mock.Mock(return_value=json.dumps({'status':{'repoDigests':[ref]}}))
        self.assertTrue(k3s_transition._verified_cached_image(image, observation('docker.io/grafana/grafana@'+digest)))
        self.assertFalse(k3s_transition._verified_cached_image(image, observation('docker.io/other/grafana@'+digest)))
        self.assertFalse(k3s_transition._verified_cached_image(image, observation('docker.io/grafana/grafana@sha256:'+'b'*64)))
        self.assertFalse(k3s_transition._verified_cached_image(image, mock.Mock(side_effect=RuntimeError('absent'))))
        self.assertTrue(k3s_transition._verified_cached_image('python:3.13-alpine@'+digest, observation('docker.io/library/python@'+digest)))

    def test_verified_cache_preflight_pulls_only_missing_and_checks_after_pull(self):
        image = 'grafana/grafana:13.2.4@sha256:' + 'a'*64
        verified = {'status':{'repoDigests':['docker.io/grafana/grafana@sha256:'+'a'*64]}}
        with mock.patch.object(k3s_workloads, 'IMAGES', {'grafana':image}), \
                mock.patch.object(k3s_transition.k3s_runtime, 'render'):
            run=mock.Mock(return_value=json.dumps(verified))
            k3s_transition.preflight(self.root,PUBLIC_IP,run,prefer_cached=True)
            run.assert_called_once_with(['k3s','crictl','inspecti',image],capture=True,timeout=30)
            run=mock.Mock(side_effect=[RuntimeError('not cached'),'',json.dumps(verified)])
            k3s_transition.preflight(self.root,PUBLIC_IP,run,prefer_cached=True)
            self.assertEqual(run.call_args_list[1],mock.call(['k3s','crictl','pull',image],timeout=600))
            run=mock.Mock(side_effect=['{}','','{}'])
            with self.assertRaises(RuntimeError):
                k3s_transition.preflight(self.root,PUBLIC_IP,run,prefer_cached=True)

    def test_preflight_fails_closed_before_pull_on_bad_inputs_or_secrets(self):
        trace = []
        run = FakeRun(trace)
        (self.root / '.env.monitoring').write_text('PROMETHEUS_PORT=80\n')
        with self.assertRaises(ValueError):
            k3s_transition.preflight(self.root, PUBLIC_IP, run)
        self.assertEqual(run.calls, [])

        (self.root / '.env.monitoring').write_text(MONITORING_ENV)
        self.password.unlink()
        with self.assertRaises(RuntimeError):
            k3s_transition.preflight(self.root, PUBLIC_IP, run)
        self.assertEqual(run.calls, [])

        self.password.write_bytes(b'   \n')
        with self.assertRaises(RuntimeError):
            k3s_transition.preflight(self.root, PUBLIC_IP, run)
        self.assertEqual(run.calls, [])

    def test_preflight_telegram_without_verified_egress_fails_before_pull(self):
        for token, chat_id in ((TOKEN, CHAT_ID), (TOKEN, None), (None, CHAT_ID)):
            with self.subTest(chat_id=chat_id is not None), \
                    tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / '.env.monitoring').write_text(MONITORING_ENV)
                (root / 'secrets').mkdir()
                (root / 'secrets/grafana_admin_password').write_bytes(PASSWORD)
                directory_path = root / 'secrets/monitoring'
                directory_path.mkdir()
                if token is not None:
                    (directory_path / 'telegram_token').write_bytes(token)
                if chat_id is not None:
                    (directory_path / 'telegram_chat_id').write_text(chat_id)
                run = FakeRun([])
                with self.assertRaises(ValueError):
                    k3s_transition.preflight(root, PUBLIC_IP, run)
                self.assertEqual(run.calls, [])

    def test_stop_legacy_disables_units_stops_compose_and_checks_ports(self):
        trace = []
        run = FakeRun(trace)
        unit = FakeUnit(trace)
        k3s_transition.stop_legacy(
            self.root, run, unit, ports_free_factory(trace, True),
        )
        self.assertEqual(unit.calls, [
            ('disable', ('--now', 'vault-monitoring.service',
                         'vault-alert-journal.service')),
        ])
        self.assertEqual(run.calls[0][0],
                         [self.root / 'scripts/vps.sh', 'monitoring', 'stop'])
        self.assertEqual([event[0] for event in trace],
                         ['unit', 'run', 'ports_free'])

    def test_stop_legacy_fails_closed_before_ports_can_be_checked(self):
        trace = []
        run = FakeRun(trace, fail=True)
        unit = FakeUnit(trace)
        ports = ports_free_factory(trace, True)
        with self.assertRaisesRegex(RuntimeError, 'command failed'):
            k3s_transition.stop_legacy(self.root, run, unit, ports)
        self.assertNotIn(('ports_free',), trace)

        trace.clear()
        run = FakeRun(trace)
        unit = FakeUnit(trace)
        with self.assertRaisesRegex(RuntimeError, 'ports'):
            k3s_transition.stop_legacy(
                self.root, run, unit, ports_free_factory(trace, False),
            )
        self.assertEqual(trace[-1], ('ports_free',))

    def test_start_cluster_applies_runtime_then_exact_rollout_namespace(self):
        trace = []
        kubectl = FakeKubectl(trace)
        k3s_transition.start_cluster(self.root, PUBLIC_IP, kubectl)
        self.assertEqual([arguments[0] for arguments, _ in kubectl.calls],
                         ['apply', 'apply', 'apply', 'apply', 'rollout'])
        arguments, options = kubectl.calls[-1]
        self.assertEqual(arguments, (
            'rollout', 'status', 'deployment/vault-monitoring', '--timeout=300s',
        ))
        self.assertEqual(options['namespace'], 'vault-chat-monitoring')
        self.assertTrue(options['capture'])
        for _, call_options in kubectl.calls:
            if call_options.get('namespace') is not None:
                self.assertEqual(call_options['namespace'], 'vault-chat-monitoring')

    def test_temporary_forward_checks_pre_edge_and_always_terminates(self):
        trace = []
        process = FakeProcess(trace)
        popen = FakePopen(trace, process)
        checks = []

        def check(settings, password, **options):
            trace.append(('check',))
            checks.append((dict(settings), password, options))
            return None

        with mock.patch.object(k3s_transition.k3s_check, 'check',
                               side_effect=check):
            k3s_transition.temporary_forward(self.root, PUBLIC_IP, popen)

        command, options = popen.calls[0]
        self.assertEqual(command, k3s_transition.k3s_check.port_forward_command(k3s_transition.config.settings(self.root)))
        self.assertEqual(options, {
            'stdin': subprocess.DEVNULL,
            'stdout': subprocess.DEVNULL,
            'stderr': subprocess.DEVNULL,
        })
        self.assertEqual(checks[0][1], PASSWORD)
        self.assertEqual(checks[0][2]['public_ip'], PUBLIC_IP)
        self.assertIs(checks[0][2]['post_edge'], False)
        self.assertEqual([event[0] for event in trace],
                         ['popen', 'check', 'terminate', 'wait'])
        self.assertEqual(process.terminated, 1)
        self.assertEqual(process.killed, 0)
        joined = ' '.join(command) + repr(options)
        self.assertNotIn(PASSWORD.decode().strip(), joined)
        self.assertNotIn(TOKEN.decode().strip(), joined)

    def test_temporary_forward_check_failure_kills_bounded_forward(self):
        trace = []
        process = FakeProcess(trace, wait_timeout=True)
        popen = FakePopen(trace, process)
        with mock.patch.object(k3s_transition.k3s_check, 'check',
                               side_effect=RuntimeError('check failed')):
            with self.assertRaisesRegex(RuntimeError, 'check failed'):
                k3s_transition.temporary_forward(self.root, PUBLIC_IP, popen)
        self.assertEqual(process.terminated, 1)
        self.assertEqual(process.killed, 1)
        self.assertEqual(
            [event[0] for event in trace],
            ['popen', 'terminate', 'wait', 'kill', 'wait'],
        )
        self.assertEqual(
            process.waits,
            [k3s_transition.PROCESS_TIMEOUT, k3s_transition.PROCESS_TIMEOUT],
        )
        for _, options in popen.calls:
            self.assertNotIn(PASSWORD.decode().strip(), repr(options))

    def test_temporary_forward_refuses_existing_marker_before_popen_or_check(self):
        (self.root / '.env.cluster').write_bytes(b'VAULT_RUNTIME=k3s\n')
        trace = []
        process = FakeProcess(trace)
        popen = FakePopen(trace, process)
        with mock.patch.object(k3s_transition.k3s_check, 'check') as check:
            with self.assertRaises(RuntimeError):
                k3s_transition.temporary_forward(self.root, PUBLIC_IP, popen)
        self.assertEqual(popen.calls, [])
        check.assert_not_called()
        self.assertEqual(trace, [])

    def test_stop_cluster_stops_forward_deletes_only_deployment_and_verifies(self):
        trace = []
        kubectl = FakeKubectl(trace)
        unit = FakeUnit(trace)
        k3s_transition.stop_cluster(
            self.root, kubectl, unit, ports_free_factory(trace, True),
        )
        self.assertEqual(unit.calls, [
            ('disable', ('--now', 'vault-k3s-monitoring-forward.service')),
        ])
        delete_arguments, delete_options = kubectl.calls[1]
        self.assertEqual(delete_arguments, (
            'delete', 'deployment/vault-monitoring', '--ignore-not-found',
            '--cascade=foreground', '--timeout=120s',
        ))
        self.assertEqual(delete_options['namespace'], 'vault-chat-monitoring')
        get_arguments, get_options = kubectl.calls[2]
        self.assertEqual(get_arguments,
                         ('get', 'pods', '-o', 'name'))
        self.assertEqual(get_options['namespace'], 'vault-chat-monitoring')
        joined = ' '.join(delete_arguments)
        for forbidden in ('persistentvolumeclaim', 'namespace ', ' -f ', '--all'):
            self.assertNotIn(forbidden, joined)
        self.assertEqual([event[0] for event in trace],
                         ['unit', 'kubectl', 'kubectl', 'kubectl', 'ports_free'])

    def test_stop_cluster_handles_absent_namespace_after_partial_apply(self):
        trace = []
        kubectl = FakeKubectl(trace, namespace='')
        k3s_transition.stop_cluster(self.root, kubectl, FakeUnit(trace), ports_free_factory(trace, True))
        self.assertEqual([event[0] for event in trace], ['unit', 'kubectl', 'ports_free'])
        self.assertEqual(kubectl.calls[0][0][:3], ('get', 'namespace', 'vault-chat-monitoring'))

    def test_stop_cluster_fails_closed_on_remaining_pods_or_busy_ports(self):
        trace = []
        kubectl = FakeKubectl(trace, pods='pod/vault-monitoring-abc')
        unit = FakeUnit(trace)
        with self.assertRaisesRegex(RuntimeError, 'Pods remain'):
            k3s_transition.stop_cluster(
                self.root, kubectl, unit, ports_free_factory(trace, True),
            )
        self.assertNotIn(('ports_free',), trace)

        trace.clear()
        kubectl = FakeKubectl(trace, pods='')
        unit = FakeUnit(trace)
        with self.assertRaisesRegex(RuntimeError, 'ports'):
            k3s_transition.stop_cluster(
                self.root, kubectl, unit, ports_free_factory(trace, False),
            )
        self.assertEqual(trace[-1], ('ports_free',))

    def test_restore_legacy_orders_starts_ready_script_and_enable(self):
        trace = []
        run = FakeRun(trace)
        unit = FakeUnit(trace)
        k3s_transition.restore_legacy(self.root, run, unit)
        self.assertEqual(unit.calls[:2], [
            ('start', ('vault-alert-journal.service',)),
            ('start', ('vault-monitoring.service',)),
        ])
        self.assertEqual(run.calls[0][0],
                         [self.root / 'scripts/vps.sh', 'monitoring', 'up'])
        self.assertEqual(unit.calls[2], (
            'enable', ('vault-monitoring.service', 'vault-alert-journal.service'),
        ))
        self.assertEqual([event[0] for event in trace],
                         ['unit', 'unit', 'run', 'unit'])

    def test_restore_legacy_does_not_enable_when_readiness_script_fails(self):
        trace = []
        run = FakeRun(trace, fail=True)
        unit = FakeUnit(trace)
        with self.assertRaisesRegex(RuntimeError, 'command failed'):
            k3s_transition.restore_legacy(self.root, run, unit)
        self.assertEqual([call[0] for call in unit.calls], ['start', 'start'])
        self.assertNotIn('enable', [call[0] for call in unit.calls])


if __name__ == '__main__':
    unittest.main()
