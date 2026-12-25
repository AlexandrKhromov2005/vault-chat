"""Daily MinIO monitoring token reconciliation is narrow and retryable."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.monitoring import minio_token as m


class MinioToken(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.markdir = self.root / 'run'
        self.root.joinpath('.env.cluster').write_bytes(m.CLUSTER_MARKER_CONTENT)
        self.root.joinpath('.env.monitoring').write_text('fixture')
        self.root.joinpath('.env.vps').write_text('S3_METRICS_ACCESS_KEY=synthetic-metrics-access-key\nS3_METRICS_SECRET_KEY=synthetic-metrics-secret-key-0123456789\nUNRELATED_SECRET=not-needed\n')
        self.calls = []
        self.now = 1700000000

    def fake(self, command, **options):
        self.calls.append((command, options))
        return SimpleNamespace(returncode=0)

    def refresh(self, **kw):
        return m.refresh(self.root, now=self.now, marker_dir=self.markdir, run=self.fake, **kw)

    def test_exact_token_secret_and_daily_marker(self):
        self.assertNotIn('UNRELATED_SECRET', m.read_env_values(self.root))
        self.assertTrue(self.refresh())
        self.assertEqual(len(self.calls), 2)
        command, options = self.calls[1]
        self.assertEqual(command[:4], ['k3s', 'kubectl', '-n', m.NAMESPACE])
        self.assertEqual(options['stdout'], subprocess.DEVNULL)
        self.assertEqual(options['stderr'], subprocess.DEVNULL)
        self.assertEqual(options['timeout'], m.KUBECTL_TIMEOUT)
        data = json.loads(options['input'])
        self.assertEqual(data['metadata'], {'name': m.SECRET_NAME, 'namespace': m.NAMESPACE})
        self.assertEqual(set(data['data']), {'token'})
        token = base64.b64decode(data['data']['token']).decode()
        self.assertEqual(len(token.split('.')), 3)
        self.assertNotIn(token, ' '.join(command))
        marker = self.markdir / m.MARKER_NAME
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.refresh())
        self.assertEqual(len(self.calls), 2)
        self.now += 86400
        self.assertTrue(self.refresh())
        self.assertEqual(len(self.calls), 4)

    def test_failed_apply_does_not_advance_marker(self):
        def fail(command, **options):
            self.calls.append((command, options))
            return SimpleNamespace(returncode=int('apply' in command))
        self.assertFalse(m.refresh(self.root, now=self.now, marker_dir=self.markdir, run=fail))
        self.assertFalse((self.markdir / m.MARKER_NAME).exists())
        self.assertTrue(self.refresh())

    def test_invalid_runtime_or_missing_namespace_never_applies(self):
        self.root.joinpath('.env.cluster').write_text('VAULT_RUNTIME=compose\n')
        self.assertFalse(self.refresh())
        self.assertEqual(self.calls, [])
        self.root.joinpath('.env.cluster').write_bytes(m.CLUSTER_MARKER_CONTENT)
        self.assertFalse(m.refresh(self.root, now=self.now, marker_dir=self.markdir,
                                   run=lambda *a, **k: SimpleNamespace(returncode=1)))
        self.assertFalse((self.markdir / m.MARKER_NAME).exists())
