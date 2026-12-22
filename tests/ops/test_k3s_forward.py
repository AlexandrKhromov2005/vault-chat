"""Boot-time k3s monitoring forwarder tests; no subprocesses or real cluster."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.monitoring import k3s_forward  # noqa: E402

MARKER = b'VAULT_RUNTIME=k3s\n'
MONITORING_ENV = (
    'PROMETHEUS_PORT=29090\n'
    'ALERTMANAGER_PORT=29093\n'
    'GRAFANA_PORT=23000\n'
    'NODE_EXPORTER_PORT=29100\n'
    'BLACKBOX_PORT=29115\n'
    'ALERT_JOURNAL_PORT=29080\n'
)


class FakeExec:
    def __init__(self):
        self.calls = []

    def __call__(self, program, arguments):
        self.calls.append((program, arguments))


class K3sForwardTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / '.env.monitoring').write_text(MONITORING_ENV)

    def write_marker(self, content=MARKER):
        (self.root / '.env.cluster').write_bytes(content)

    def test_missing_or_wrong_marker_refuses_before_settings_or_exec(self):
        cases = [
            ('missing', None),
            ('empty', b''),
            ('not durable newline', b'VAULT_RUNTIME=k3s'),
            ('extra newline', b'VAULT_RUNTIME=k3s\n\n'),
            ('wrong runtime', b'VAULT_RUNTIME=compose\n'),
            ('carriage return', b'VAULT_RUNTIME=k3s\r\n'),
            ('unrelated', b'VAULT_HOST=example\n'),
        ]
        for name, content in cases:
            with self.subTest(case=name):
                marker = self.root / '.env.cluster'
                if content is None:
                    marker.unlink(missing_ok=True)
                else:
                    marker.write_bytes(content)
                exec_fn = FakeExec()
                with mock.patch.object(
                    k3s_forward.config, 'settings', side_effect=AssertionError('read settings'),
                ):
                    with self.assertRaises(RuntimeError):
                        k3s_forward.forward(self.root, exec_fn=exec_fn)
                self.assertEqual(exec_fn.calls, [])

        (self.root / '.env.cluster').unlink(missing_ok=True)
        (self.root / '.env.cluster').mkdir()
        with self.assertRaises(RuntimeError):
            k3s_forward.build_command(self.root)

    def test_exact_marker_and_settings_produce_loopback_execvp_arg_vector(self):
        self.write_marker()
        exec_fn = FakeExec()
        with (
            mock.patch.object(
                k3s_forward.config, 'settings', wraps=k3s_forward.config.settings,
            ) as settings,
            mock.patch.object(
                k3s_forward.k3s_check,
                'port_forward_command',
                wraps=k3s_forward.k3s_check.port_forward_command,
            ) as builder,
        ):
            k3s_forward.forward(self.root, exec_fn=exec_fn)

        settings.assert_called_once_with(self.root)
        builder.assert_called_once()
        self.assertEqual(builder.call_args.args[0]['PROMETHEUS_PORT'], 29090)
        expected = [
            'k3s', 'kubectl', '-n', 'vault-chat-monitoring',
            'port-forward', '--address', '127.0.0.1',
            'deployment/vault-monitoring',
            '29090:29090', '29093:29093', '23000:23000',
            '29100:29100', '29115:29115', '29080:29080',
        ]
        self.assertEqual(exec_fn.calls, [('k3s', expected)])
        program, arguments = exec_fn.calls[0]
        self.assertEqual(arguments[0], program)
        joined = ' '.join(arguments)
        self.assertNotIn('0.0.0.0', joined)
        self.assertNotIn('::', joined)
        self.assertNotIn('service/', joined)
        self.assertNotIn('svc/', joined)
        self.assertNotIn('203.0.113.10', joined)

    def test_forward_reads_no_credentials_or_secret_files(self):
        self.write_marker()
        sentinels = {
            '.env.vps': 'SECRET_ENV_MARKER\n',
            '.env.rpc': 'SECRET_RPC_MARKER\n',
            'secrets/grafana_admin_password': 'SECRET_GRAFANA_MARKER\n',
            'secrets/monitoring/telegram_token': 'SECRET_TELEGRAM_MARKER\n',
        }
        for relative, content in sentinels.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)

        reads = []
        real_open = Path.open

        def tracked_open(path, *args, **kwargs):
            reads.append(path)
            return real_open(path, *args, **kwargs)

        exec_fn = FakeExec()
        with mock.patch.object(Path, 'open', tracked_open):
            k3s_forward.forward(self.root, exec_fn=exec_fn)

        opened = {path.relative_to(self.root) for path in reads}
        self.assertEqual(opened, {Path('.env.cluster'), Path('.env.monitoring')})
        joined = ' '.join(exec_fn.calls[0][1])
        for content in sentinels.values():
            self.assertNotIn(content.strip(), joined)
        self.assertNotIn('SECRET_', joined)

    def test_cli_uses_explicit_root_and_returns_failure_without_exec(self):
        self.write_marker()
        exec_fn = FakeExec()
        self.assertEqual(
            k3s_forward.main([str(self.root)], exec_fn=exec_fn),
            0,
        )
        self.assertEqual(len(exec_fn.calls), 1)
        self.assertEqual(exec_fn.calls[0][0], 'k3s')

        (self.root / '.env.cluster').unlink()
        exec_fn = FakeExec()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                k3s_forward.main([str(self.root)], exec_fn=exec_fn),
                1,
            )
        self.assertEqual(exec_fn.calls, [])
        self.assertIn('.env.cluster', stderr.getvalue())
        self.assertEqual(k3s_forward.DEFAULT_ROOT, Path('/opt/vault-chat'))

        (self.root / '.env.cluster').write_text('VAULT_RUNTIME=compose\n')
        exec_fn = FakeExec()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                k3s_forward.main([str(self.root)], exec_fn=exec_fn),
                1,
            )
        self.assertEqual(exec_fn.calls, [])
        self.assertIn('VAULT_RUNTIME', stderr.getvalue())

    def test_service_is_gated_hardened_and_uses_exec_without_shell(self):
        unit = (
            ROOT / 'deployments/monitoring/vault-k3s-monitoring-forward.service'
        ).read_text()
        lines = {line.strip() for line in unit.splitlines() if line.strip()}
        for expected in (
            'Requires=k3s.service',
            'After=k3s.service',
            'ConditionPathExists=/opt/vault-chat/.env.cluster',
            'Type=simple',
            'User=root',
            'ExecStart=/usr/bin/python3 /opt/vault-chat/scripts/monitoring/k3s_forward.py',
            'Restart=always',
            'Environment=KUBECONFIG=/etc/rancher/k3s/k3s.yaml',
            'NoNewPrivileges=yes',
            'CapabilityBoundingSet=',
            'ProtectSystem=strict',
            'ProtectHome=yes',
            'PrivateTmp=yes',
            'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK',
            'IPAddressAllow=localhost',
            'WantedBy=multi-user.target',
        ):
            self.assertIn(expected, lines)
        restart_sec = next(line for line in lines if line.startswith('RestartSec='))
        self.assertGreater(int(restart_sec.removeprefix('RestartSec=').removesuffix('s')), 0)
        self.assertNotIn('/bin/sh', unit)
        self.assertNotIn('sh -c', unit)
        self.assertFalse(any('ExecStartPre' in line and 'sh' in line for line in lines))

        install = (ROOT / 'scripts/vps/monitoring.sh').read_text()
        self.assertNotIn('vault-k3s-monitoring-forward', install)
        source = (
            ROOT / 'scripts/monitoring/k3s_forward.py'
        ).read_text()
        self.assertNotIn('subprocess', source)
        self.assertNotIn('os.system', source)
        self.assertNotIn('shell=True', source)
        self.assertIn('os.execvp', source)


if __name__ == '__main__':
    unittest.main()
