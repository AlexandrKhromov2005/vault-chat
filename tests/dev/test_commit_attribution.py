import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOOK = ROOT / '.githooks' / 'commit-msg'


class CommitAttribution(unittest.TestCase):
    def run_hook(self, message):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'message'
            path.write_text(message)
            return subprocess.run(
                ['sh', str(HOOK), str(path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

    def test_plain_message_accepted(self):
        self.assertEqual(self.run_hook('fix: resolve login issue\n').returncode, 0)

    def test_human_co_author_accepted(self):
        message = 'feat: add feature\n\nCo-authored-by: John Doe <john@example.com>\n'
        self.assertEqual(self.run_hook(message).returncode, 0)

    def test_claude_co_author_rejected_case_insensitively(self):
        for value in ('Claude Opus 5.5 <claude@example.com>', 'claude <claude@example.com>'):
            with self.subTest(value=value):
                message = f'fix: patch issue\n\nCo-authored-by: {value}\n'
                self.assertNotEqual(self.run_hook(message).returncode, 0)

    def test_anthropic_co_author_rejected(self):
        message = 'docs: update guide\n\nCo-authored-by: Assistant <noreply@anthropic.com>\n'
        self.assertNotEqual(self.run_hook(message).returncode, 0)


if __name__ == '__main__':
    unittest.main()
