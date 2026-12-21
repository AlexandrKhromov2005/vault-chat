"""The balancer acceptance reads live HAProxy stats without changing production."""
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    'balancer_acceptance', ROOT / 'tests/compose/balancer_acceptance.py')
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)


class FrontendScurTest(unittest.TestCase):
    HEADER = '# pxname,svname,qcur,qmax,scur,smax,desc'

    def test_selects_public_frontend_from_csv(self):
        stats = '\r\n'.join([
            self.HEADER,
            'public,FRONTEND,,,17,120,"ignored, quoted"',
            'gateways,gateway,0,0,9,90,',
            'gateways,FRONTEND,,,9,90,',
            'pinned_gateway,FRONTEND,,,1,1,',
        ]) + '\r\n'
        self.assertEqual(acceptance.parse_frontend_scur(stats), 17)

    def test_rejects_malformed_or_ambiguous_stats(self):
        variants = {
            'empty': '',
            'wrong header': '# pxname,svname\npublic,FRONTEND',
            'missing row': f'{self.HEADER}\ngateways,FRONTEND,,,9,90,',
            'duplicate rows': f'{self.HEADER}\npublic,FRONTEND,,,1,1,\npublic,FRONTEND,,,2,2,',
            'not an integer': f'{self.HEADER}\npublic,FRONTEND,,,1x,1,',
            'missing value': f'{self.HEADER}\npublic,FRONTEND,,,',
        }
        for name, stats in variants.items():
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    acceptance.parse_frontend_scur(stats)

    def test_stats_socket_exists_only_in_the_acceptance_overlay(self):
        pinned = (ROOT / 'tests/compose/balancer_pinned.cfg').read_text()
        directives = [line.strip() for line in
                      re.findall(r'^\s*stats\s+socket\s+.*$', pinned, re.MULTILINE)]
        self.assertEqual(directives, [
            f'stats socket {acceptance.STATS_SOCKET} mode 600 level admin'])
        production = (ROOT / 'deployments/haproxy/haproxy.cfg').read_text()
        self.assertIsNone(re.search(r'^\s*stats\s+socket\s', production, re.MULTILINE))
        self.assertNotIn(acceptance.STATS_SOCKET, production)
        stack = (ROOT / 'tests/compose/balancer_stack.yml').read_text()
        block = re.search(r'^  haproxy:\n((?:    .*\n)+)', stack, re.MULTILINE)
        self.assertIsNotNone(block)
        self.assertIn('tmpfs: [/tmp]', block.group(1))


if __name__ == '__main__':
    unittest.main()
