"""scripts/dev/local-env.py takes one plain AUTH_DB_PASSWORD or refuses the file."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/dev/local-env.py'


class LocalEnvTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='vault-chat-local-env-')
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / '.env'

    def run_script(self, command, content):
        self.path.write_bytes(content)
        return subprocess.run([sys.executable, str(SCRIPT), command, str(self.path)],
                              capture_output=True, text=True, timeout=30)

    def test_accepts_one_plain_value(self):
        for content in (b'AUTH_DB_PASSWORD=synthetic\n', b'# AUTH_DB_PASSWORD=old\r\nAUTH_DB_PASSWORD=synthetic\r\n',
                        b'AUTH_RUNTIME_DB_PASSWORD=other\nAUTH_DB_PASSWORD=synthetic'):
            with self.subTest(content):
                check = self.run_script('check', content)
                self.assertEqual((check.returncode, check.stdout, check.stderr), (0, '', ''))
                self.assertEqual(self.run_script('auth-dsn', content).stdout,
                                 'postgres://auth:synthetic@127.0.0.1:5432/auth_db?sslmode=disable\n')

    def test_refuses_what_compose_could_read_differently(self):
        for content in (b'OTHER=synthetic\n', b'AUTH_DB_PASSWORD=\n', b'AUTH_DB_PASSWORD=synthetic\n' * 2,
                        b'AUTH_DB_PASSWORD=a\nexport AUTH_DB_PASSWORD=synthetic\n', b'AUTH_DB_PASSWORD: synthetic\n',
                        b'AUTH_DB_PASSWORD="synthetic"\n', b'AUTH_DB_PASSWORD=${synthetic}\n',
                        b'AUTH_DB_PASSWORD=a synthetic\n', b'AUTH_DB_PASSWORD=synthetic#a\n', b'\xffsynthetic\n',
                        b'AUTH_DB_PASSWORD=synthetic\n' + b'#' * 65536):
            for command in ('check', 'auth-dsn'):
                with self.subTest(content[:60], command=command):
                    result = self.run_script(command, content)
                    self.assertEqual((result.returncode, result.stdout), (1, ''))
                    self.assertNotIn('synthetic', result.stderr)
                    self.assertNotIn('Traceback', result.stderr)


if __name__ == '__main__':
    unittest.main()
