"""PostgreSQL is reported healthy only once it accepts TCP connections.

On an empty volume the image's entrypoint first runs a temporary server that
listens on the Unix socket only (listen_addresses=''), runs the init
scripts, stops it and starts the real server. pg_isready over the socket
already succeeds during that phase, so a migration that waited for
`service_healthy` could connect over TCP and get "connection refused". The
probes therefore ask over TCP on the loopback address.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


def probes():
    files = sorted(ROOT.glob('deployments/docker-compose*.yml')) + sorted((ROOT / 'tests').rglob('*.yml'))
    for path in files:
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if 'pg_isready' in line:
                yield path.relative_to(ROOT), number, line.strip()


class PostgresHealthTest(unittest.TestCase):
    def test_every_pg_isready_probe_asks_over_tcp(self):
        found = list(probes())
        self.assertGreaterEqual(len(found), 9, 'the probes moved; update this test')
        for path, number, line in found:
            with self.subTest(probe=f'{path}:{number}'):
                self.assertRegex(line, r'pg_isready\s+-h\s+127\.0\.0\.1\s')


if __name__ == '__main__':
    unittest.main()
