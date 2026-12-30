"""Focused k3s monitoring runtime adapter tests; no subprocess or cluster access."""
import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.monitoring import k3s_runtime  # noqa: E402

PUBLIC_IP = '203.0.113.10'
NAMESPACE = 'vault-chat-monitoring'
PASSWORD = b'synthetic-grafana-password-value\n'
TOKEN = b'synthetic-telegram-token-value\n'
CHAT_ID = 12345
TELEGRAM_EGRESS = ['149.154.167.220/32']


class FakeKubectl:
    def __init__(self, fail_on=None, message=''):
        self.calls = []
        self.fail_on = fail_on
        self.message = message

    def __call__(self, *arguments, **options):
        self.calls.append((arguments, dict(options)))
        if self.fail_on == len(self.calls):
            raise RuntimeError(self.message)


class K3sRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.write_file('.env.vps', b'S3_METRICS_ACCESS_KEY=synthetic-metrics-access-key\nS3_METRICS_SECRET_KEY=synthetic-metrics-secret-key-0123456789\n')

    def write_file(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def write_password(self):
        self.write_file('secrets/grafana_admin_password', PASSWORD)

    def write_telegram(self, chat_id=str(CHAT_ID), token=TOKEN):
        self.write_file('secrets/monitoring/telegram_token', token)
        self.write_file('secrets/monitoring/telegram_chat_id', chat_id.encode())

    def test_render_uses_settings_and_fixed_required_static_paths(self):
        self.write_file('.env.monitoring', b'PROMETHEUS_PORT=29090\n')
        self.write_password()
        required = set(k3s_runtime.k3s_workloads.REQUIRED_CONFIG_KEYS)
        self.assertEqual(set(k3s_runtime.CONFIG_PATHS), required)
        for key, path in k3s_runtime.CONFIG_PATHS.items():
            expected = (
                ROOT / 'scripts/monitoring/alerts.py' if key == 'alerts.py'
                else ROOT / 'deployments/monitoring' / key
            )
            self.assertTrue(path.is_relative_to(ROOT))
            self.assertEqual(path, expected)

        manifest = k3s_runtime.render(self.root, PUBLIC_IP)
        self.assertEqual(manifest['kind'], 'List')
        dep = next(item for item in manifest['items'] if item['kind'] == 'Deployment')
        self.assertEqual(dep['metadata']['namespace'], NAMESPACE)
        containers = {
            container['name']: container
            for container in dep['spec']['template']['spec']['containers']
        }
        self.assertIn(
            '--web.listen-address=127.0.0.1:29090',
            containers['prometheus']['args'],
        )
        secret_volumes = [
            volume for volume in dep['spec']['template']['spec']['volumes']
            if volume['name'] == 'grafana-secret'
        ]
        self.assertEqual(len(secret_volumes), 1)
        self.assertEqual(
            secret_volumes[0]['secret']['secretName'],
            'vault-monitoring-secrets',
        )
        self.assertEqual(
            secret_volumes[0]['secret']['items'],
            [{'key': 'grafana_admin_password', 'path': 'grafana_admin_password'}],
        )

        maps = {
            item['metadata']['name']: item['data']
            for item in manifest['items'] if item['kind'] == 'ConfigMap'
        }
        self.assertEqual(
            maps['vault-monitoring-blackbox']['blackbox.yml'],
            (ROOT / 'deployments/monitoring/blackbox.yml').read_text(),
        )
        self.assertEqual(
            maps['vault-monitoring-alert-journal']['alerts.py'],
            (ROOT / 'scripts/monitoring/alerts.py').read_text(),
        )
        self.assertNotIn(PASSWORD.decode().strip(), json.dumps(manifest))

    def test_cnpg_ca_lookup_requests_json_and_validates_actual_identity(self):
        domain = 'auth'
        name = k3s_runtime._application_ca_name(domain)
        public_ca = '-----BEGIN CERTIFICATE-----\nYWJjZA==\n-----END CERTIFICATE-----\n'
        document = {'apiVersion':'v1','kind':'ConfigMap','metadata':{
            'name':name,'namespace':k3s_runtime.APP_NAMESPACE},'data':{'ca.crt':public_ca}}
        calls = []
        def kubectl(*args, **kw):
            calls.append((args,kw))
            # Simulate the real kubectl default human-readable output.
            if args[-2:] != ('-o','json'):
                return 'NAME DATA AGE\n' + name + ' 1 1m\n'
            return json.dumps(document)
        self.assertEqual(k3s_runtime._validated_application_ca_configmap(kubectl, domain),public_ca)
        self.assertEqual(calls,[(('get','configmap',name,'-o','json'),{
            'namespace':k3s_runtime.APP_NAMESPACE,'capture':True})])
        document['metadata']['namespace']='foreign'
        with self.assertRaises(RuntimeError):
            k3s_runtime._validated_application_ca_configmap(kubectl,domain)

    def test_apply_namespace_secret_then_remaining_list_from_stdin(self):
        self.write_password()
        kubectl = FakeKubectl()
        self.assertIsNone(
            k3s_runtime.apply(self.root, PUBLIC_IP, kubectl=kubectl),
        )
        self.assertEqual(len(kubectl.calls), 4)

        namespace_args, namespace_options = kubectl.calls[0]
        self.assertEqual(namespace_options['namespace'], None)
        self.assertTrue(namespace_options['capture'])
        self.assertEqual(namespace_args[0], 'apply')
        self.assertIn('--server-side', namespace_args)
        self.assertEqual(namespace_args[-2:], ('-f', '-'))
        namespace_doc = json.loads(namespace_options['stdin'])
        self.assertEqual(namespace_doc['kind'], 'Namespace')
        self.assertEqual(namespace_doc['metadata']['name'], NAMESPACE)

        secret_args, secret_options = kubectl.calls[1]
        self.assertEqual(secret_options['namespace'], NAMESPACE)
        self.assertTrue(secret_options['capture'])
        self.assertEqual(secret_args[0], 'apply')
        self.assertIn('--server-side', secret_args)
        self.assertEqual(secret_args[-2:], ('-f', '-'))
        secret_doc = json.loads(secret_options['stdin'])
        self.assertEqual(secret_doc['kind'], 'Secret')
        self.assertEqual(
            secret_doc['metadata'], {'name': 'vault-monitoring-secrets', 'namespace': NAMESPACE},
        )
        encoded = secret_doc['data']['grafana_admin_password']
        self.assertEqual(base64.b64decode(encoded), PASSWORD)
        self.assertNotIn(PASSWORD.decode().strip(), secret_options['stdin'])

        minio_args, minio_options = kubectl.calls[2]
        minio_doc = json.loads(minio_options['stdin'])
        self.assertEqual(minio_doc['metadata'], {'name': 'vault-minio-metrics-token', 'namespace': NAMESPACE})
        self.assertEqual(set(minio_doc['data']), {'token'})
        token = base64.b64decode(minio_doc['data']['token']).decode()
        self.assertEqual(len(token.split('.')), 3)
        self.assertNotIn('synthetic-metrics-secret-key', minio_options['stdin'])
        self.assertNotIn(token, ' '.join(minio_args))
        list_args, list_options = kubectl.calls[3]
        self.assertNotIn(token, list_options['stdin'])
        self.assertEqual(list_options['namespace'], NAMESPACE)
        self.assertTrue(list_options['capture'])
        self.assertEqual(list_args[0], 'apply')
        self.assertIn('--server-side', list_args)
        self.assertEqual(list_args[-2:], ('-f', '-'))
        remaining = json.loads(list_options['stdin'])
        self.assertEqual(remaining['apiVersion'], 'v1')
        self.assertEqual(remaining['kind'], 'List')
        self.assertTrue(remaining['items'])
        for item in remaining['items']:
            self.assertNotIn(item['kind'], ('Namespace', 'Secret'))
            self.assertEqual(item['metadata']['namespace'], NAMESPACE)

        secret_text = PASSWORD.decode().strip()
        for arguments, options in kubectl.calls:
            joined = ' '.join(str(argument) for argument in arguments)
            self.assertNotIn(secret_text, joined)
            self.assertNotIn(encoded, joined)
            self.assertNotIn(secret_text, str(options.get('namespace')))
        self.assertNotIn(secret_text, namespace_options['stdin'])
        self.assertNotIn(encoded, namespace_options['stdin'])
        self.assertNotIn(secret_text, list_options['stdin'])
        self.assertNotIn(encoded, list_options['stdin'])
        self.assertNotIn(minio_doc['data']['token'], list_options['stdin'])

    def test_telegram_fails_closed_without_explicit_safe_egress(self):
        self.write_password()
        self.write_telegram()
        for cidrs in (None, [], ['10.0.0.1/32'], ['0.0.0.0/0'], ['not-an-ip']):
            with self.subTest(cidrs=cidrs):
                kubectl = FakeKubectl()
                with self.assertRaises(ValueError):
                    k3s_runtime.apply(
                        self.root, PUBLIC_IP, kubectl=kubectl, telegram_egress_cidrs=cidrs,
                    )
                self.assertEqual(kubectl.calls, [])

        for chat_id in ('', '0', 'not-an-int', str(2 ** 63)):
            with self.subTest(chat_id=chat_id):
                self.write_telegram(chat_id=chat_id)
                kubectl = FakeKubectl()
                with self.assertRaises(ValueError):
                    k3s_runtime.apply(
                        self.root, PUBLIC_IP, kubectl=kubectl,
                        telegram_egress_cidrs=TELEGRAM_EGRESS,
                    )
                self.assertEqual(kubectl.calls, [])

        self.write_telegram()
        for present in ('telegram_token', 'telegram_chat_id'):
            other = (
                'telegram_chat_id' if present == 'telegram_token' else 'telegram_token'
            )
            (self.root / 'secrets/monitoring' / other).unlink()
            with self.subTest(only=present):
                kubectl = FakeKubectl()
                with self.assertRaises(ValueError):
                    k3s_runtime.apply(
                        self.root, PUBLIC_IP, kubectl=kubectl,
                        telegram_egress_cidrs=TELEGRAM_EGRESS,
                    )
                self.assertEqual(kubectl.calls, [])
            self.write_telegram()

    def test_missing_or_empty_secret_files_fail_before_any_kubectl_call(self):
        kubectl = FakeKubectl()
        with self.assertRaises(RuntimeError):
            k3s_runtime.apply(self.root, PUBLIC_IP, kubectl=kubectl)
        self.assertEqual(kubectl.calls, [])

        self.write_password()
        self.write_telegram(token=b'   \n')
        kubectl = FakeKubectl()
        with self.assertRaises(RuntimeError):
            k3s_runtime.apply(
                self.root, PUBLIC_IP, kubectl=kubectl,
                telegram_egress_cidrs=TELEGRAM_EGRESS,
            )
        self.assertEqual(kubectl.calls, [])

    def test_valid_telegram_adds_secret_key_and_restricted_egress(self):
        self.write_password()
        self.write_telegram()
        manifest = k3s_runtime.render(
            self.root, PUBLIC_IP, telegram_egress_cidrs=TELEGRAM_EGRESS,
        )
        rendered = json.dumps(manifest)
        self.assertNotIn(PASSWORD.decode().strip(), rendered)
        self.assertNotIn(TOKEN.decode().strip(), rendered)
        alertmanager_map = next(
            item for item in manifest['items']
            if item['kind'] == 'ConfigMap'
            and item['metadata']['name'] == 'vault-monitoring-alertmanager'
        )
        alertmanager = json.loads(alertmanager_map['data']['alertmanager.yml'])
        self.assertEqual(
            alertmanager['receivers'][0]['telegram_configs'][0]['chat_id'],
            CHAT_ID,
        )
        self.assertIn('149.154.167.220/32', rendered)

        kubectl = FakeKubectl()
        k3s_runtime.apply(
            self.root, PUBLIC_IP, kubectl=kubectl, telegram_egress_cidrs=TELEGRAM_EGRESS,
        )
        self.assertEqual(len(kubectl.calls), 4)
        secret_doc = json.loads(kubectl.calls[1][1]['stdin'])
        self.assertEqual(
            base64.b64decode(secret_doc['data']['grafana_admin_password']),
            PASSWORD,
        )
        self.assertEqual(
            base64.b64decode(secret_doc['data']['telegram_token']),
            TOKEN,
        )
        for arguments, options in kubectl.calls:
            joined = ' '.join(str(argument) for argument in arguments)
            self.assertNotIn(TOKEN.decode().strip(), joined)
            self.assertNotIn(PASSWORD.decode().strip(), joined)
            self.assertNotIn(TOKEN.decode().strip(), options.get('stdin', ''))
            self.assertNotIn(PASSWORD.decode().strip(), options.get('stdin', ''))

    def test_kubectl_secret_failure_is_sanitized_and_stops(self):
        self.write_password()
        kubectl = FakeKubectl(
            fail_on=2,
            message=f'kubectl failed with stdin={PASSWORD.decode().strip()}',
        )
        with self.assertRaises(RuntimeError) as caught:
            k3s_runtime.apply(self.root, PUBLIC_IP, kubectl=kubectl)
        self.assertEqual(len(kubectl.calls), 2)
        self.assertNotIn(PASSWORD.decode().strip(), str(caught.exception))
        self.assertNotIn('kubectl failed', str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual(
            str(caught.exception),
            'applying monitoring Secret failed; kubectl error suppressed',
        )

    def test_minio_secret_failure_sanitized_and_prevents_workload(self):
        self.write_password()
        kubectl = FakeKubectl(fail_on=3, message='synthetic confidential token')
        with self.assertRaisesRegex(RuntimeError, 'applying MinIO metrics Secret failed') as err:
            k3s_runtime.apply(self.root, PUBLIC_IP, kubectl=kubectl)
        self.assertEqual(len(kubectl.calls), 3)
        self.assertNotIn('synthetic confidential token', str(err.exception))

    def test_apply_requires_an_explicit_callable(self):
        with self.assertRaises(TypeError):
            k3s_runtime.apply(self.root, PUBLIC_IP, kubectl=None)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'secrets').mkdir()
            (root / 'secrets/grafana_admin_password').write_bytes(PASSWORD)
            with self.assertRaises(TypeError):
                k3s_runtime.apply(root, PUBLIC_IP, kubectl='kubectl')


if __name__ == '__main__':
    unittest.main()
