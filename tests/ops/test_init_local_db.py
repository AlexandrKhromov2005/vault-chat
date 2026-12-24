"""Local database credential initialization must be private and non-destructive."""
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/dev/init-local-db.py'
SERVICES = {
    'AUTH': ('auth_app', 'auth_db', 5432),
    'CHAT': ('chat_app', 'chat_db', 5433),
    'MEDIA': ('media_app', 'media_db', None),
    'CALLS': ('calls_app', 'calls_db', 5434),
}
CREDENTIALS = tuple(
    f'{prefix}_{kind}'
    for prefix in SERVICES
    for kind in ('DB_PASSWORD', 'RUNTIME_DB_PASSWORD')
)


def parse_env(path):
    return dict(
        line.split('=', 1)
        for line in path.read_text().splitlines()
        if line and not line.startswith('#') and '=' in line
    )


class LocalDatabaseInitialization(unittest.TestCase):
    def run_script(self, *args, cwd=None):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=cwd, capture_output=True, text=True, timeout=10,
        )

    def test_generates_eight_separate_credentials_and_local_dsns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / '.env'
            result = self.run_script(str(target), cwd=root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            values = parse_env(target)
            self.assertEqual(set(values), set(CREDENTIALS) | {
                f'{prefix}_DATABASE_URL' for prefix, (_, _, port) in SERVICES.items() if port is not None
            })
            passwords = [values[key] for key in CREDENTIALS]
            self.assertEqual(len(set(passwords)), 8)
            for password in passwords:
                self.assertRegex(password, r'^[0-9a-f]{48}$')
            known_defaults = {
                'auth', 'chat', 'media', 'calls',
                'auth-runtime', 'chat-runtime', 'media-runtime', 'calls-runtime',
            }
            self.assertFalse(known_defaults.intersection(passwords))
            for prefix, (role, database, port) in SERVICES.items():
                if port is None:
                    self.assertNotIn(f'{prefix}_DATABASE_URL', values)
                    continue
                url = urlsplit(values[f'{prefix}_DATABASE_URL'])
                self.assertEqual(url.scheme, 'postgres')
                self.assertEqual(url.username, role)
                self.assertEqual(url.password, values[f'{prefix}_RUNTIME_DB_PASSWORD'])
                self.assertEqual(url.hostname, 'localhost')
                self.assertEqual(url.port, port)
                self.assertEqual(url.path, '/' + database)
                self.assertEqual(url.query, 'sslmode=disable')

    def test_requires_an_explicit_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self.run_script(cwd=root)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / '.env').exists())

    def test_refuses_to_overwrite_existing_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / '.env'
            original = b'# existing configuration\nAUTH_DB_PASSWORD=keep-existing\n'
            target.write_bytes(original)
            target.chmod(0o640)
            result = self.run_script(str(target))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)

    def test_refuses_symlink_without_touching_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            victim = root / 'victim'
            victim.write_text('keep-me')
            link = root / '.env'
            link.symlink_to(victim)
            result = self.run_script(str(link))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(victim.read_text(), 'keep-me')
            self.assertTrue(link.is_symlink())
            dangling = root / 'dangling'
            dangling.symlink_to(root / 'missing-target')
            result = self.run_script(str(dangling))
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / 'missing-target').exists())


if __name__ == '__main__':
    unittest.main()
