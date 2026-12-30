"""MinIO monitoring credentials are isolated and JWT tokens are short lived."""
import base64
import hashlib
import hmac
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.vps import minio_metrics as m


def values():
    return {m.ACCESS_KEY_ENV: 'synthetic-metrics-access-key',
            m.SECRET_KEY_ENV: 'synthetic-metrics-secret-key-0123456789',
            m.ROOT_ACCESS_KEY_ENV: 'synthetic-root-access-key',
            m.ROOT_SECRET_KEY_ENV: 'synthetic-root-secret-key-0123456789',
            m.MEDIA_ACCESS_KEY_ENV: 'synthetic-media-access-key',
            m.MEDIA_SECRET_KEY_ENV: 'synthetic-media-secret-key-0123456789'}


def decode(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


class MinioMetrics(unittest.TestCase):
    def test_isolated_credentials_and_rejects_reuse(self):
        data = values()
        self.assertEqual(m.secret_entries(data), {'s3-metrics': {
            'access-key': data[m.ACCESS_KEY_ENV].encode(), 'secret-key': data[m.SECRET_KEY_ENV].encode(),
        }})
        for key in (m.ACCESS_KEY_ENV, m.SECRET_KEY_ENV):
            for invalid in ('', 'short', data[m.ROOT_SECRET_KEY_ENV], data[m.MEDIA_SECRET_KEY_ENV]):
                with self.assertRaises(RuntimeError) as err:
                    m.monitor_credentials({**data, key: invalid})
                if invalid:
                    self.assertNotIn(invalid, str(err.exception))

    def test_hs512_claims_and_signature(self):
        data = values()
        token = m.bearer_token(data, now=1700000000)
        head, body, signature = token.split('.')
        self.assertEqual(json.loads(decode(head)), {'alg': 'HS512', 'typ': 'JWT'})
        self.assertEqual(json.loads(decode(body)), {'iss': 'prometheus',
                         'sub': data[m.ACCESS_KEY_ENV], 'exp': 1700000000 + 30 * 86400})
        self.assertTrue(hmac.compare_digest(decode(signature), hmac.new(
            data[m.SECRET_KEY_ENV].encode(), f'{head}.{body}'.encode(), hashlib.sha512).digest()))
        self.assertNotIn(data[m.SECRET_KEY_ENV], token)

    def test_missing_env_fails_without_secret(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaisesRegex(RuntimeError, 'missing or unreadable'):
                m.read_env_values(Path(root) / 'not-there')
