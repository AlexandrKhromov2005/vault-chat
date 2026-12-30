from pathlib import Path
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
IMAGE = 'coturn/coturn:4.19.2-alpine3.24@sha256:974824bdefa8759b7aa4508daf5066fdd9f5411e925055b6132fb2904aecca01'


class TurnEntrypoint(unittest.TestCase):
    def render(self, private=None, relay=None, verbose=False):
        with tempfile.TemporaryDirectory(prefix='vault-turn-config-') as directory:
            fixture = Path(directory)
            secret = fixture / 'secret'
            secret.write_text('synthetic-turn-secret')
            secret.chmod(0o644)
            probe = fixture / 'turnserver'
            probe.write_text("#!/bin/sh\nsed -n -e 's/^external-ip=/external-ip=/p' -e 's/^relay-ip=/relay-ip=/p' -e '/^verbose$/p' /tmp/turnserver.conf\n")
            probe.chmod(0o755)
            environment = ['-e', 'TURN_PUBLIC_IP=192.0.2.10']
            if private is not None:
                environment += ['-e', f'TURN_PRIVATE_IP={private}']
            if relay is not None:
                environment += ['-e', f'TURN_RELAY_IP={relay}']
            if verbose:
                environment += ['-e', 'TURN_VERBOSE=true']
            command = [
                'docker', 'run', '--rm', '--network', 'none', '--user', '65532:65532', '--read-only',
                '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--tmpfs', '/tmp',
                *environment,
                '-v', f'{secret}:/run/secrets/turn_secret:ro',
                '-v', f'{ROOT / "deployments/turnserver-entrypoint.sh"}:/usr/local/bin/turn-entrypoint:ro',
                '-v', f'{probe}:/usr/local/bin/turnserver:ro',
                '--entrypoint', '/usr/local/bin/turn-entrypoint', IMAGE,
            ]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=True)
            return result.stdout.strip().splitlines()

    def test_public_to_private_mapping_is_never_zero(self):
        for private in (None, '10.20.30.40'):
            with self.subTest(private=private):
                self.assertEqual(self.render(private), [f'external-ip=192.0.2.10/{private or "192.0.2.10"}'])

    def test_relay_ip_is_opt_in(self):
        self.assertEqual(self.render(relay='127.0.0.1'), [
            'relay-ip=127.0.0.1',
            'external-ip=192.0.2.10/192.0.2.10',
        ])

    def test_verbose_logging_is_opt_in(self):
        self.assertEqual(self.render(verbose=True), [
            'external-ip=192.0.2.10/192.0.2.10',
            'verbose',
        ])


class TurnEntrypointSource(unittest.TestCase):
    """Exercise the entrypoint in a private file/exec namespace, not /run/secrets."""

    SECRET = 'synthetic-turn-secret-sentinel'
    CERT = 'synthetic-certificate-fixture'
    KEY = 'synthetic-private-key-fixture'
    DENIED = (
        'denied-peer-ip=10.0.0.0-10.255.255.255',
        'denied-peer-ip=172.16.0.0-172.31.255.255',
        'denied-peer-ip=192.168.0.0-192.168.255.255',
        'denied-peer-ip=169.254.0.0-169.254.255.255',
        'denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
        'denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
    )

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='vault-turn-source-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.namespace = self.root / 'namespace'
        self.secrets = self.namespace / 'run/secrets'
        self.tmp = self.namespace / 'tmp'
        self.secrets.mkdir(parents=True, mode=0o700)
        self.tmp.mkdir(mode=0o700)
        self.secret = self.secrets / 'turn_secret'
        self.secret.write_text(self.SECRET + '\n')
        self.secret.chmod(0o400)
        self.bindir = self.root / 'bin'
        self.bindir.mkdir(mode=0o700)
        self.trace = self.root / 'trace'
        turnserver = self.bindir / 'turnserver'
        turnserver.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$TRACE"\n')
        turnserver.chmod(0o700)
        source = (ROOT / 'deployments/turnserver-entrypoint.sh').read_text()
        self.assertIn('/run/secrets/turn_tls/tls.crt', source)
        self.assertIn('/run/secrets/turn_tls/tls.key', source)
        self.assertIn('/run/secrets/turn_secret', source)
        # Test-only namespace fixture: redirect the fixed container paths into
        # the temporary directory before replacing the placeholder with it.
        fixture = source.replace('/run/secrets/', '@TURN_NAMESPACE@/run/secrets/')
        fixture = fixture.replace('/tmp/', '@TURN_NAMESPACE@/tmp/')
        fixture = fixture.replace('@TURN_NAMESPACE@', str(self.namespace))
        self.script = self.root / 'turnserver-entrypoint.sh'
        self.script.write_text(fixture)
        self.script.chmod(0o700)
        self.config = self.tmp / 'turnserver.conf'

    def reset_tls(self):
        directory = self.secrets / 'turn_tls'
        if directory.exists():
            shutil.rmtree(directory)

    def write_tls(self, cert=None, key=None):
        directory = self.secrets / 'turn_tls'
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.cert = directory / 'tls.crt'
        self.key = directory / 'tls.key'
        self.cert.write_text(self.CERT if cert is None else cert)
        self.key.write_text(self.KEY if key is None else key)
        self.cert.chmod(0o400)
        self.key.chmod(0o400)

    def run_entrypoint(self, toggle=None, extra=None):
        environment = {
            'PATH': f'{self.bindir}:{os.environ["PATH"]}',
            'HOME': str(self.root),
            'TRACE': str(self.trace),
            'TURN_PUBLIC_IP': '192.0.2.10',
        }
        if toggle is not None:
            environment['TURN_TLS_ENABLED'] = toggle
        if extra:
            environment.update(extra)
        return subprocess.run(['sh', str(self.script)], env=environment,
                              capture_output=True, text=True, timeout=10)

    def assert_baseline(self, lines):
        for line in (
                'listening-ip=0.0.0.0',
                'listening-port=3478',
                'fingerprint',
                'use-auth-secret',
                'realm=vault-chat',
                'stale-nonce',
                'max-allocate-lifetime=600',
                'min-port=50000',
                'max-port=50099',
                'no-multicast-peers',
                'no-tcp-relay',
                f'pidfile={self.tmp / "turnserver.pid"}',
                f'static-auth-secret={self.SECRET}',
                'external-ip=192.0.2.10/192.0.2.10'):
            self.assertIn(line, lines)
        self.assertEqual([line for line in lines if line.startswith('denied-peer-ip=')],
                         list(self.DENIED))

    def test_source_uses_fixed_paths_and_no_deprecated_version_flag(self):
        source = (ROOT / 'deployments/turnserver-entrypoint.sh').read_text()
        self.assertIn('/run/secrets/turn_tls/tls.crt', source)
        self.assertIn('/run/secrets/turn_tls/tls.key', source)
        self.assertNotIn('no-tlsv1_1', source)

    def test_default_listener_is_clear_turn_with_explicit_no_tls_and_no_dtls(self):
        for toggle in (None, 'false'):
            with self.subTest(toggle=toggle):
                self.config.unlink(missing_ok=True)
                self.trace.unlink(missing_ok=True)
                result = self.run_entrypoint(toggle)
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = self.config.read_text().splitlines()
                self.assert_baseline(lines)
                self.assertIn('no-tls', lines)
                self.assertIn('no-dtls', lines)
                self.assertNotIn('tls-listening-port=5349', lines)
                self.assertFalse([line for line in lines if line.startswith(
                    ('cert=', 'pkey=', 'no-tlsv'))])
                self.assertEqual(self.trace.read_text().splitlines(),
                                 ['-c', str(self.config)])
                self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
                self.assertNotIn(self.SECRET, result.stdout + result.stderr)

    def test_tls_enabled_adds_dual_stack_listener_and_keeps_existing_settings(self):
        self.write_tls()
        result = self.run_entrypoint('true')
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = self.config.read_text().splitlines()
        self.assert_baseline(lines)
        self.assertIn('tls-listening-port=5349', lines)
        self.assertIn(f'cert={self.cert}', lines)
        self.assertIn(f'pkey={self.key}', lines)
        self.assertIn('no-dtls', lines)
        self.assertNotIn('no-tls', lines)
        self.assertFalse([line for line in lines if line.startswith('no-tlsv')])
        self.assertEqual(self.trace.read_text().splitlines(), ['-c', str(self.config)])
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        for value in (self.SECRET, self.CERT, self.KEY):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_tls_and_private_metrics_can_coexist_without_exposing_secret(self):
        self.write_tls()
        result = self.run_entrypoint('true', {'TURN_METRICS_ENABLED': 'true'})
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = self.config.read_text().splitlines()
        for value in ('tls-listening-port=5349', 'no-dtls', 'prometheus',
                      'prometheus-address=127.0.0.1', 'prometheus-port=19641',
                      'prometheus-path=/metrics'):
            self.assertIn(value, lines)
        self.assertNotIn('no-tls', lines)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        self.assertNotIn(self.SECRET, result.stdout + result.stderr)

    def test_invalid_metrics_toggle_refuses_config_before_exec(self):
        result = self.run_entrypoint('false', {'TURN_METRICS_ENABLED': 'invalid'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('TURN_METRICS_ENABLED', result.stderr)
        self.assertFalse(self.config.exists())
        self.assertFalse(self.trace.exists())
        self.assertNotIn(self.SECRET, result.stdout + result.stderr)

    def test_invalid_toggle_fails_closed_before_exec_without_secret_text(self):
        for toggle in ('', '1', 'yes', 'TRUE', ' true'):
            with self.subTest(toggle=toggle):
                self.config.unlink(missing_ok=True)
                self.trace.unlink(missing_ok=True)
                result = self.run_entrypoint(toggle)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('TURN_TLS_ENABLED', result.stderr)
                self.assertNotIn(self.SECRET, result.stdout + result.stderr)
                self.assertFalse(self.trace.exists())
                self.assertFalse(self.config.exists())

    def assert_tls_refused(self, expected):
        result = self.run_entrypoint('true')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(expected, result.stderr)
        self.assertNotIn(self.SECRET, result.stdout + result.stderr)
        self.assertFalse(self.trace.exists())
        self.assertFalse(self.config.exists())

    def test_tls_enabled_rejects_missing_or_empty_or_invalid_material(self):
        self.reset_tls()
        self.assert_tls_refused('tls.crt')

        self.reset_tls()
        directory = self.secrets / 'turn_tls'
        directory.mkdir(mode=0o700, parents=True)
        self.write_tls()
        self.key.unlink()
        self.assert_tls_refused('tls.key')

        self.reset_tls()
        self.write_tls(cert='')
        self.assert_tls_refused('tls.crt')

        self.reset_tls()
        self.write_tls(key='')
        self.assert_tls_refused('tls.key')

        self.reset_tls()
        directory = self.secrets / 'turn_tls'
        directory.mkdir(mode=0o700, parents=True)
        (directory / 'tls.crt').mkdir(mode=0o700)
        key = directory / 'tls.key'
        key.write_text(self.KEY)
        key.chmod(0o400)
        self.assert_tls_refused('tls.crt')

        if os.geteuid() != 0:
            self.reset_tls()
            self.write_tls()
            self.key.chmod(0o000)
            self.assert_tls_refused('tls.key')

    def test_incomplete_configuration_does_not_replace_previous_file(self):
        previous = 'previous configuration\n'
        self.config.write_text(previous)
        result = self.run_entrypoint(extra={'TURN_PUBLIC_IP': ''})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.config.read_text(), previous)
        self.assertEqual(list(self.tmp.glob('turnserver.conf.*')), [])

    def test_config_replaces_preexisting_permissive_file_privately(self):
        self.config.write_text('stale turnserver config\n')
        self.config.chmod(0o644)
        result = self.run_entrypoint()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        self.assertNotIn('stale turnserver config', self.config.read_text())


if __name__ == '__main__':
    unittest.main()
