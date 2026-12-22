"""The Kubernetes demo stand without a cluster (docs/kubernetes.md).

tests/ops/k8s_acceptance.py needs kind and is not part of `xmake ci`; what
would break it, or let it touch a foreign cluster, is checked here.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('k8s_demo', ROOT / 'scripts/k8s_demo.py')
k8s_demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(k8s_demo)

MANIFESTS = {path.relative_to(k8s_demo.MANIFESTS).as_posix(): path.read_text()
             for path in k8s_demo.MANIFESTS.glob('**/*.yaml')}
OURS = {name: text for name, text in MANIFESTS.items() if name.split('/')[0] in ('data', 'jobs', 'app')
        and not name.endswith('kustomization.yaml')}


class ManifestTest(unittest.TestCase):
    def test_generated_secrets_are_those_the_manifests_use(self):
        generated = k8s_demo.generate_secrets()
        self.assertEqual(set(generated), k8s_demo.secret_names())
        text = '\n'.join(OURS.values())
        references = re.findall(r'secretKeyRef: \{name: ([\w-]+), key: ([\w-]+)\}', text)
        mounts = set(re.findall(r'secretName: ([\w-]+)', text))
        self.assertEqual(text.count('secretKeyRef'), len(references))
        for name, key in references:
            self.assertIn(key, generated[name])
        self.assertEqual({name for name, _ in references} | mounts, set(generated))
        # The key that signs service identities stays out of the cluster.
        self.assertFalse(any('ca.key' in keys for keys in generated.values()))
        passwords = [value for keys in generated.values() for key, value in keys.items() if key.endswith('password')]
        self.assertEqual(len(passwords), len(set(passwords)))

    def test_services_do_not_get_owner_or_root_credentials(self):
        for name, text in OURS.items():
            if name.startswith('app/'):
                self.assertNotIn('owner-password', text, name)
                self.assertNotIn('s3-root', text, name)
        signing = [name for name, text in OURS.items() if 'auth-jwt' in text]
        self.assertEqual(signing, ['app/auth.yaml'])

    def test_every_workload_is_restricted_limited_and_covered_by_a_policy(self):
        policies = MANIFESTS['base/network-policies.yaml']
        for name, text in OURS.items():
            workloads = len(re.findall(r'^kind: (?:Deployment|StatefulSet|Job)$', text, re.M))
            self.assertGreater(workloads, 0, name)
            for setting in ('runAsNonRoot: true', 'readOnlyRootFilesystem: true', 'drop: [ALL]',
                            'automountServiceAccountToken: false', 'enableServiceLinks: false'):
                self.assertEqual(text.count(setting), workloads, f'{name}: {setting}')
            self.assertEqual(len(re.findall(r'limits: \{.*memory: ', text)), workloads, name)
            for service in re.findall(r'^kind: Service\nmetadata: \{name: (\S+)\}$', text, re.M):
                self.assertIn(f'podSelector: {{matchLabels: {{app: {service}}}}}\n  ingress:', policies)

    def test_images_are_pinned_or_built_here(self):
        for name, text in OURS.items():
            for image in re.findall(r'^\s+image: (\S+)$', text, re.M):
                self.assertRegex(image, r'@sha256:[0-9a-f]{64}$|^vault-chat/[a-z]+:k8s-demo$', name)
        self.assertRegex(MANIFESTS['kind.yaml'], r'image: kindest/node:\S+@sha256:[0-9a-f]{64}\n')
        components = (k8s_demo.MANIFESTS / 'metrics-server/components.yaml').read_bytes()
        self.assertIn(hashlib.sha256(components).hexdigest(), MANIFESTS['metrics-server/kustomization.yaml'])

    def test_only_the_gateway_is_published_and_only_on_loopback(self):
        self.assertEqual([name for name, text in OURS.items() if 'nodePort' in text], ['app/gateway.yaml'])
        self.assertEqual(MANIFESTS['kind.yaml'].count('containerPort: '), 1)
        self.assertIn('listenAddress: 127.0.0.1\n', MANIFESTS['kind.yaml'])
        self.assertEqual(MANIFESTS['kind.yaml'].count(k8s_demo.PORT_PLACEHOLDER), 1)


class DemoTest(unittest.TestCase):
    def demo(self, directory):
        """A Demo whose commands are recorded instead of run."""
        demo = k8s_demo.Demo('test-cluster', 1234, directory)
        self.commands = []
        demo.run = lambda *command, **_: self.commands.append([str(part) for part in command]) or ''
        return demo

    def test_foreign_clusters_are_out_of_reach(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.dict(os.environ, {'KUBECONFIG': '/home/someone/.kube/config'}):
            demo = self.demo(directory)
            with mock.patch.object(k8s_demo, 'generate_secrets', return_value={}):
                demo.create()
                demo.deploy()
                demo.status()
                demo.down()
            self.assertGreater(len(self.commands), 10)
            for command in self.commands:
                own = ['--kubeconfig', f'{directory}/kubeconfig']
                self.assertTrue(any(command[i:i + 2] == own for i in range(len(command))), command)
                if command[0] == 'kubectl':
                    self.assertEqual(command[3:5], ['--context', 'kind-test-cluster'])
                else:
                    self.assertEqual(command[command.index('--name') + 1], 'test-cluster')

    def test_a_remote_docker_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            demo = self.demo(directory)
            demo.env['DOCKER_HOST'] = 'tcp://203.0.113.10:2375'
            with mock.patch.object(k8s_demo.shutil, 'which', return_value='/usr/bin/tool'), \
                    self.assertRaisesRegex(RuntimeError, 'local Unix Docker'):
                demo.up()
            self.assertEqual(self.commands, [])

    def test_credentials_go_over_stdin_once(self):
        with tempfile.TemporaryDirectory() as directory:
            demo, calls = k8s_demo.Demo('test-cluster', 1234, directory), []
            present = ['']

            def run(*command, stdin=None, **_):
                calls.append(([str(part) for part in command], stdin))
                return present[0]
            demo.run = run
            with mock.patch.object(k8s_demo, 'generate_secrets', return_value={'redis': {'password': b'hunter2'}}):
                demo.secrets()
                self.assertIn('aHVudGVyMg==', calls[-1][1])
                self.assertFalse(any('hunter2' in part or 'aHVudGVyMg==' in part
                                     for command, _ in calls for part in command))
                # A second `up` keeps them; a partial set is not completed.
                calls.clear()
                present[0] = '\n'.join(f'secret/{name}' for name in k8s_demo.secret_names())
                demo.secrets()
                self.assertEqual(len(calls), 1)
                present[0] = 'secret/redis'
                with self.assertRaisesRegex(RuntimeError, 'interrupted'):
                    demo.secrets()


if __name__ == '__main__':
    unittest.main()
