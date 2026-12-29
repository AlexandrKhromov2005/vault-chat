"""The commands of docs/demo.md stop before Compose and the tests on an unsafe local file."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ('scripts/gen-jwt-keys.sh', 'scripts/dev/init-local-db.py', 'scripts/dev/init-local-turn-secret.sh',
           'scripts/dev/local-env.py')
DSN = 'postgres://auth:{}@127.0.0.1:5432/auth_db?sslmode=disable'


class DemoGuideTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='vault-chat-demo-guide-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / 'checkout'
        self.outside = Path(directory.name) / 'outside'
        for name in SCRIPTS:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if (ROOT / name).exists():
                target.write_bytes((ROOT / name).read_bytes())
        (self.root / 'secrets').mkdir(mode=0o700)
        # gen-jwt-keys.sh keeps an existing key; a short one saves time.
        subprocess.run(['openssl', 'genrsa', '-out', str(self.root / 'secrets/auth_jwt_private.pem'), '2048'],
                       check=True, capture_output=True)
        self.called = Path(directory.name) / 'called'
        self.tools = Path(directory.name) / 'bin'
        self.tools.mkdir()
        for tool in ('docker', 'curl', 'node', 'go'):
            (self.tools / tool).write_text(
                f'#!/bin/sh\necho "{tool} ${{VAULT_CHAT_WEB_INVITE_DATABASE_URL-}}'
                f'${{VAULT_CHAT_COMPOSE_AUTH_DATABASE_URL-}} ${{COMPOSE_ENV_FILES-}}" >>"{self.called}"\n')
            (self.tools / tool).chmod(0o755)
        text = (ROOT / 'docs/demo.md').read_text()
        blocks = re.findall(r'```sh\n(.*?)```', text, re.S)
        self.preparation = blocks[0].split('cd vault-chat\n')[1]
        self.checks = next(block for block in blocks if 'node --test' in block)

    def run_block(self, block):
        """Feeds a block to a shell line by line, as when it is pasted into a terminal."""
        self.called.unlink(missing_ok=True)
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith(('VAULT_CHAT_', 'COMPOSE_')) and not key.endswith('_DB_PASSWORD')}
        result = subprocess.run(['sh'], input=block, cwd=self.root, capture_output=True, text=True, timeout=60,
                                env={**environment, 'PATH': f"{self.tools}:{os.environ['PATH']}"})
        return result, self.called.read_text().splitlines() if self.called.exists() else []

    def unsafe(self, path):
        """Things that are not a file of ours, by name."""
        def link():
            self.outside.write_text('AUTH_DB_PASSWORD=outside\n')
            path.symlink_to(self.outside)
        return {'symlink': link, 'dangling symlink': lambda: path.symlink_to(self.root / 'missing'),
                'directory': path.mkdir, 'fifo': lambda: os.mkfifo(path), 'empty file': path.touch}

    @staticmethod
    def clear(path):
        if path.is_dir() and not path.is_symlink():
            path.rmdir()
        else:
            path.unlink(missing_ok=True)

    def test_an_unsafe_file_stops_the_preparation_before_compose(self):
        for name in ('.env', 'secrets/turn_secret'):
            path = self.root / name
            for kind, make in self.unsafe(path).items():
                with self.subTest(f'{name}: {kind}'):
                    self.clear(path)
                    make()
                    result, calls = self.run_block(self.preparation)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(calls, [])
            self.clear(path)

    def test_the_preparation_creates_the_files_once(self):
        files = self.root / '.env', self.root / 'secrets/turn_secret'
        for attempt in ('first', 'repeated'):
            with self.subTest(attempt):
                result, calls = self.run_block(self.preparation)
                self.assertEqual((result.returncode, [call.split()[0] for call in calls]), (0, ['docker', 'curl']),
                                 result.stderr)
                content = [path.read_text() for path in files]
                if attempt == 'first':
                    created = content
        self.assertEqual(content, created)

    def test_an_unsafe_env_stops_the_checks_before_the_tests(self):
        path = self.root / '.env'
        for kind, make in self.unsafe(path).items():
            with self.subTest(kind):
                self.clear(path)
                make()
                result, calls = self.run_block(self.checks)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])

    def test_the_checks_read_env_as_data(self):
        path = self.root / '.env'
        for content, password in (('AUTH_DB_PASSWORD=p/w@:1\n', 'p%2Fw%40%3A1'),
                                  ('# comment\nAUTH_DB_PASSWORD=plain\n', 'plain')):
            with self.subTest(content):
                path.write_text(content)
                result, calls = self.run_block(self.checks)
                self.assertEqual(result.returncode, 0, result.stderr)
                dsn = DSN.format(password)
                self.assertEqual(calls, [f'node {dsn} ', f'go {dsn} {path}'])
        for content in ('AUTH_DB_PASSWORD=$(touch executed)\n', 'AUTH_DB_PASSWORD=plain\ntouch executed\n'):
            with self.subTest(content):
                path.write_text(content)
                result, calls = self.run_block(self.checks)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])
        self.assertFalse((self.root / 'executed').exists())


if __name__ == '__main__':
    unittest.main()
