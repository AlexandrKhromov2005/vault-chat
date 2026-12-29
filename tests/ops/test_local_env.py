"""scripts/dev/local-env.py takes one plain AUTH_DB_PASSWORD or refuses the file."""
import os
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

    def run_script(self, command, content, **exported):
        self.path.write_bytes(content)
        environment = {key: value for key, value in os.environ.items() if key != 'AUTH_DB_PASSWORD'}
        return subprocess.run([sys.executable, str(SCRIPT), command, str(self.path)], env={**environment, **exported},
                              capture_output=True, text=True, timeout=30)

    def assert_refused(self, result):
        self.assertEqual((result.returncode, result.stdout), (1, ''))
        self.assertNotIn('synthetic', result.stderr)
        self.assertNotIn('Traceback', result.stderr)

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
                    self.assert_refused(self.run_script(command, content))

    def test_refuses_a_file_outside_the_generated_format(self):
        # Compose reads a quoted value to its closing quote, so a line inside it is not a variable.
        for content in (b'OTHER="a\nAUTH_DB_PASSWORD=synthetic\nb"\n', b"OTHER='a\nAUTH_DB_PASSWORD=synthetic\nb'\n",
                        b'OTHER=a\0b\nAUTH_DB_PASSWORD=synthetic\n', b'AUTH_DB_PASSWORD=synthetic\0\n',
                        b'# a\0\nAUTH_DB_PASSWORD=synthetic\n', b'OTHER=a\rAUTH_DB_PASSWORD=synthetic\n',
                        b'export OTHER=a\nAUTH_DB_PASSWORD=synthetic\n', b'AUTH_DB_PASSWORD=synthetic\nno assignment\n'):
            for command in ('check', 'auth-dsn'):
                with self.subTest(content, command=command):
                    self.assert_refused(self.run_script(command, content))

    def test_refuses_an_exported_password_that_compose_would_prefer(self):
        content = b'AUTH_DB_PASSWORD=synthetic\n'
        for command in ('check', 'auth-dsn'):
            for exported in ('other-synthetic', ''):
                with self.subTest(exported, command=command):
                    result = self.run_script(command, content, AUTH_DB_PASSWORD=exported)
                    self.assert_refused(result)
                    self.assertIn('unset AUTH_DB_PASSWORD', result.stderr)
            self.assertEqual(self.run_script(command, content, AUTH_DB_PASSWORD='synthetic').returncode, 0)


if __name__ == '__main__':
    unittest.main()
