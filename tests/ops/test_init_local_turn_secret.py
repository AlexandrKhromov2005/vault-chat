"""The TURN secret of the local stack and the preparation in docs/demo.md."""
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = 'scripts/dev/init-local-turn-secret.sh'


class TurnSecretTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='vault-chat-turn-secret-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.secrets = self.root / 'secrets'
        self.secrets.mkdir(mode=0o700)
        self.path = self.secrets / 'turn_secret'

    def run_script(self):
        return subprocess.run(['sh', str(ROOT / SCRIPT), str(self.secrets)], capture_output=True, text=True, timeout=30)

    def refused(self):
        """Things that are not a secret of ours, by name."""
        outside = self.root / 'outside'

        def link():
            outside.write_text('outside\n')
            self.path.symlink_to(outside)
        return {'symlink': link, 'dangling symlink': lambda: self.path.symlink_to(self.root / 'missing'),
                'directory': self.path.mkdir, 'fifo': lambda: os.mkfifo(self.path), 'empty file': self.path.touch}

    def clear(self):
        if self.path.is_dir() and not self.path.is_symlink():
            self.path.rmdir()
        else:
            self.path.unlink(missing_ok=True)

    def test_creates_once_and_keeps(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        first = self.run_script()
        self.assertEqual(first.returncode, 0, first.stderr)
        secret = self.path.read_text()
        self.assertRegex(secret, r'\A[0-9a-f]{64}\n\Z')
        self.assertNotIn(secret.strip(), first.stdout + first.stderr)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.assertEqual(self.run_script().returncode, 0)
        self.assertEqual(self.path.read_text(), secret)

    def test_refuses_anything_but_a_regular_file(self):
        for name, make in self.refused().items():
            with self.subTest(name):
                self.clear()
                make()
                result = self.run_script()
                self.assertEqual(result.returncode, 1)
                self.assertIn('remove it', result.stderr)
        self.assertEqual((self.root / 'outside').read_text(), 'outside\n')
        self.assertFalse((self.root / 'missing').exists())

    def test_the_demo_guide_reaches_compose_only_with_a_secret(self):
        blocks = re.findall(r'```sh\n(.*?)```', (ROOT / 'docs/demo.md').read_text(), re.S)
        preparation = blocks[0].split('cd vault-chat\n')[1]
        for name in ('scripts/gen-jwt-keys.sh', 'scripts/dev/init-local-db.py', SCRIPT):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        # gen-jwt-keys.sh keeps an existing key; a short one saves time.
        subprocess.run(['openssl', 'genrsa', '-out', str(self.secrets / 'auth_jwt_private.pem'), '2048'],
                       check=True, capture_output=True)
        tools, called = self.root / 'bin', self.root / 'called'
        tools.mkdir()
        for tool in ('docker', 'curl'):
            (tools / tool).write_text(f'#!/bin/sh\necho {tool} >>"{called}"\n')
            (tools / tool).chmod(0o755)

        def prepare():
            called.unlink(missing_ok=True)
            # Fed line by line, as when the block is pasted into a terminal.
            result = subprocess.run(['sh'], input=preparation, cwd=self.root, capture_output=True, text=True, timeout=60,
                                    env={**os.environ, 'PATH': f"{tools}:{os.environ['PATH']}"})
            return result, called.read_text().split() if called.exists() else []
        for name, make in self.refused().items():
            with self.subTest(name):
                self.clear()
                make()
                result, calls = prepare()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])
        self.clear()
        for attempt in ('first', 'repeated'):
            with self.subTest(attempt):
                result, calls = prepare()
                self.assertEqual((result.returncode, calls), (0, ['docker', 'curl']), result.stderr)
                kept = (self.root / '.env').read_text(), self.path.read_text()
                if attempt == 'first':
                    created = kept
        self.assertEqual(kept, created)


if __name__ == '__main__':
    unittest.main()
