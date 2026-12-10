"""The Calls container healthcheck does not start an Erlang VM.

Compose runs the healthcheck every 5 seconds. Calls used to answer it with
`erl -eval`, which boots a VM and starts grpcbox for one RPC: on the 2-vCPU
stand of docs/load/chat.md that made the idle Calls container cost about
0.1 CPU, in bursts that landed on the latency of Chat. The probe is now the
static Go binary of the other services, sent in plaintext to the health port
Calls binds to loopback only.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'calls/bin/calls-healthcheck'


class CallsHealthcheckTest(unittest.TestCase):
    def test_script_runs_the_go_probe_against_the_loopback_health_port(self):
        text = SCRIPT.read_text()
        commands = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')]
        self.assertEqual(commands, ['exec /usr/local/bin/healthcheck -grpc-loopback 127.0.0.1:50055 -timeout 2s'])
        for vm in ('erl', 'escript', 'run_erl', 'erl_call'):
            self.assertNotRegex(text, rf'(^|\s){vm}(\s|$)')

    def test_health_port_is_the_loopback_one_calls_serves(self):
        config = (ROOT / 'calls/src/vault_calls_config.erl').read_text()
        health = config[config.index('health_spec() ->'):]
        self.assertRegex(health, r"#\{port => 50055, ip => \{127, 0, 0, 1\}\}")
        self.assertIn('#{ssl => false}', health)

    def test_image_carries_the_static_probe(self):
        dockerfile = (ROOT / 'Dockerfile.calls').read_text()
        self.assertRegex(dockerfile, r'go build [^\n]*-o /out/healthcheck \./cmd/healthcheck')
        self.assertIn('CGO_ENABLED=0', dockerfile)
        runtime = dockerfile[dockerfile.rindex('\nFROM '):]
        self.assertIn('COPY --from=probe /out/healthcheck /usr/local/bin/healthcheck', runtime)

    def test_compose_files_probe_calls_with_the_script(self):
        files = sorted(ROOT.glob('deployments/docker-compose*.yml')) + sorted((ROOT / 'tests').rglob('*.yml'))
        probes = [(path.relative_to(ROOT), line.strip()) for path in files
                  for line in path.read_text().splitlines() if 'calls-healthcheck' in line]
        self.assertGreaterEqual(len(probes), 2, 'the Calls probes moved; update this test')
        for path, line in probes:
            with self.subTest(probe=str(path)):
                self.assertEqual(re.sub(r'\s+', ' ', line), 'test: ["CMD", "/usr/local/bin/calls-healthcheck"]')


if __name__ == '__main__':
    unittest.main()
