"""The load stand of tests/load generates what the VPS configuration requires.

`xmake chat-load` is not part of `xmake ci`, so a variable added to
deployments/docker-compose.vps.yml would otherwise break it unnoticed.
"""
import importlib.util
import ipaddress
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('chat_load', ROOT / 'tests/load/chat_load.py')
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)


class LoadStandTest(unittest.TestCase):
    def test_every_required_password_is_generated(self):
        compose = (ROOT / 'deployments/docker-compose.vps.yml').read_text()
        required = set(re.findall(r'\$\{([A-Z0-9_]+):\?required\}', compose))
        self.assertTrue(required)
        self.assertEqual(set(load.PASSWORDS), required)

    def test_gateway_2_overlay_trusts_the_test_balancer_and_keeps_its_profile(self):
        stack = (ROOT / 'tests/load/stack.yml').read_text()
        block = re.search(r'^  gateway-2:\n((?:    .*\n)+)', stack, re.MULTILINE)
        self.assertIsNotNone(block)
        self.assertIn('profiles: [second-replica]', block.group(1))
        self.assertIn('GATEWAY_TRUSTED_PROXIES: 198.18.0.82/32,127.0.0.1/32', block.group(1))

    def test_stand_and_drill_networks_use_isolated_nonoverlapping_subnets(self):
        drills = (ROOT / 'tests/ops/drills.yml').read_text()
        networks = drills.split('\nnetworks:\n', 1)[1].split('\nvolumes:', 1)[0]
        subnets = []
        for path in (ROOT / 'tests/load/stack.yml', ROOT / 'tests/ops/drills.yml'):
            for value in re.findall(r'^\s*- subnet: (\S+)$', path.read_text(), re.MULTILINE):
                network = ipaddress.ip_network(value)
                self.assertTrue(network.subnet_of(ipaddress.ip_network('198.18.0.0/15')), value)
                for other in subnets:
                    self.assertFalse(network.overlaps(other), f'{network} overlaps {other}')
                subnets.append(network)
        expected = {'push-egress': '198.18.12.0/24', 'push-signals': '198.18.13.0/24',
                    'push-drill': '198.18.14.0/24'}
        for name, subnet in expected.items():
            block = re.search(rf'^  {re.escape(name)}:\n((?:    .*\n)+)', networks, re.MULTILINE)
            self.assertIsNotNone(block, name)
            self.assertIn('internal: true', block.group(1))
            self.assertIn(f'- subnet: {subnet}', block.group(1))

    def test_load_haproxy_config_removes_only_the_production_reject_line(self):
        production = load.HAPROXY_CONFIG.read_bytes()
        lines = production.splitlines(keepends=True)
        rejects = [i for i, line in enumerate(lines)
                   if line.lstrip().startswith(b'tcp-request connection reject ')]
        matches = [i for i in rejects if lines[i].rstrip(b'\r\n') == load.HAPROXY_PER_IP_REJECT]
        self.assertEqual(rejects, matches)
        self.assertEqual(len(matches), 1)
        index = matches[0]
        reject_line = lines[index]
        expected = b''.join(lines[:index] + lines[index + 1:])
        self.assertEqual(len(expected), len(production) - len(reject_line))
        socket_lines = [line for line in lines
                        if line.lstrip().startswith((b'maxconn ', b'tune.'))]
        self.assertTrue(socket_lines)

        with tempfile.TemporaryDirectory(prefix='vault-chat-load-test-') as directory:
            temporary = Path(directory)
            temporary.chmod(0o700)
            generated_path = load.load_haproxy_config(temporary)
            self.assertEqual(generated_path, temporary / 'haproxy.cfg')
            generated = generated_path.read_bytes()
            self.assertEqual(generated, expected)
            self.assertEqual(len(generated), len(production) - len(reject_line))
            self.assertIn(reject_line, production)
            self.assertNotIn(reject_line, generated)
            for line in socket_lines:
                self.assertIn(line, generated)
            self.assertEqual(load.HAPROXY_CONFIG.read_bytes(), production)

    def test_load_haproxy_config_rejects_missing_duplicated_or_changed_syntax(self):
        production = load.HAPROXY_CONFIG.read_bytes()
        lines = production.splitlines(keepends=True)
        matches = [i for i, line in enumerate(lines)
                   if line.rstrip(b'\r\n') == load.HAPROXY_PER_IP_REJECT]
        self.assertEqual(len(matches), 1)
        index = matches[0]
        reject_line = lines[index]
        changed_line = reject_line.replace(b'gt 100', b'gt 101')
        self.assertNotEqual(changed_line, reject_line)
        variants = {
            'missing': b''.join(lines[:index] + lines[index + 1:]),
            'duplicated': b''.join(lines[:index + 1] + [reject_line] + lines[index + 1:]),
            'changed': b''.join(lines[:index] + [changed_line] + lines[index + 1:]),
        }
        for name, content in variants.items():
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory(prefix='vault-chat-load-test-') as directory:
                    temporary = Path(directory)
                    temporary.chmod(0o700)
                    source = temporary / 'production-haproxy.cfg'
                    source.write_bytes(content)
                    output = temporary / 'out'
                    output.mkdir(mode=0o700)
                    with mock.patch.object(load, 'ROOT', temporary), \
                            mock.patch.object(load, 'HAPROXY_CONFIG', source):
                        with self.assertRaises(RuntimeError):
                            load.load_haproxy_config(output)
                    self.assertFalse((output / 'haproxy.cfg').exists())


if __name__ == '__main__':
    unittest.main()
