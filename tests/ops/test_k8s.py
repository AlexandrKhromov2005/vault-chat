"""The Kubernetes demo stand without a cluster (docs/kubernetes.md).

tests/ops/k8s_acceptance.py needs kind and is not part of `xmake ci`; what
would break it, or let it touch a foreign cluster, is checked here.
"""
import hashlib
import importlib.util
import json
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
spec = importlib.util.spec_from_file_location('k8s_acceptance', ROOT / 'tests/ops/k8s_acceptance.py')
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)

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


class FakeToolchain:
    """Synthetic kind/Docker/kubectl environment; no external process runs."""

    def __init__(self, demo, endpoint):
        self.demo, self.endpoint = demo, endpoint
        self.context_endpoint = endpoint
        self.node = f'{demo.name}-control-plane'
        self.node_id = 'a' * 64
        self.cluster = False
        self.partial_create = False
        self.during_build = None
        self.commands, self.environments = [], []

    def reset(self):
        self.commands.clear()
        self.environments.clear()

    def __call__(self, *command, stdin=None, capture=False, **options):
        cmd = [str(part) for part in command]
        self.commands.append(cmd)
        self.environments.append(dict(self.demo.env))
        if cmd[:3] == ['docker', 'context', 'inspect']:
            return self.context_endpoint + '\n' if capture else ''
        if cmd[:3] == ['kind', 'get', 'clusters']:
            return self.demo.name + '\n' if self.cluster else ''
        if cmd[:3] == ['kind', 'get', 'nodes']:
            if not self.cluster:
                raise RuntimeError('cluster not found')
            return self.node + '\n'
        if cmd[:2] == ['docker', 'inspect']:
            if not self.cluster:
                raise RuntimeError('no such container')
            return self.node_id + '\n'
        if cmd[:3] == ['kind', 'create', 'cluster']:
            kubeconfig = Path(cmd[cmd.index('--kubeconfig') + 1])
            kubeconfig.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            kubeconfig.write_text('synthetic kubeconfig\n')
            self.cluster = True
            if self.partial_create:
                raise RuntimeError('partial create failure')
            return ''
        if cmd[:3] == ['kind', 'delete', 'cluster']:
            if not self.cluster:
                raise RuntimeError('cluster not found')
            self.cluster = False
            return ''
        if cmd[:3] == ['kind', 'load', 'docker-image']:
            if not self.cluster:
                raise RuntimeError('cluster not found')
            return ''
        if cmd[:2] == ['docker', 'build']:
            if self.during_build is not None:
                self.during_build()
            return ''
        if cmd[0] == 'kubectl':
            return ''
        raise AssertionError(f'unexpected command: {cmd}')


class SegmentationTest(unittest.TestCase):
    """The drill changes a live stand: only its own, and it says what it saw."""

    def drill(self, foreign_from=None, login_when_closed=200):
        """Runs it against a fake stand that stops being ours at the given
        ownership check; returns the log of changes and the error, if any."""
        log, closed = [], [False]

        def ownership(endpoint):
            self.assertEqual(endpoint, 'unix:///fixture.sock')
            log.append('ownership')
            if foreign_from is not None and log.count('ownership') >= foreign_from:
                raise RuntimeError('refusing to touch it')

        def kubectl(*command, **_):
            if command[0] == 'patch':
                closed[0] = json.loads(command[-1])['spec']['ingress'] == []
                log.append('close' if closed[0] else 'restore')
            elif command[:2] == ('exec', 'chat-postgres-0'):
                log.append('terminate')
            elif command[0] == 'exec':
                return '{"invitation_token": "fixture"}'
            elif command[1] == 'networkpolicy':
                return '{"spec": {"ingress": [{"from": []}]}}'
            return '{"items": []}'

        def request(_port, _method, path, *_, **__):
            if path.endswith('/messages'):
                return (503 if closed[0] else 200), b''
            if path.endswith('/login') and closed[0]:
                log.append('login')
                return login_when_closed, b'{"access_token": "new"}'
            return (201 if path.endswith('/register') else 200), \
                b'{"user_id": "u", "room_id": "r", "access_token": "old"}'
        demo = mock.Mock(port=1, endpoint='unix:///fixture.sock', ownership=ownership, kubectl=kubectl)
        with mock.patch.object(acceptance, 'request', request):
            try:
                acceptance.Checks(demo).segmentation()
            except (AssertionError, RuntimeError) as error:
                return log, error
        return log, None

    def test_ownership_is_checked_before_every_change(self):
        log, error = self.drill()
        self.assertIsNone(error)
        self.assertEqual(log, ['ownership', 'close', 'ownership', 'terminate', 'login', 'ownership', 'restore'])

    def test_a_foreign_cluster_is_not_changed(self):
        self.assertEqual(self.drill(foreign_from=1)[0].count('close'), 0)
        for check in (2, 3):  # replaced during the drill
            log, error = self.drill(foreign_from=check)
            self.assertIsInstance(error, RuntimeError)
            self.assertNotIn('restore', log)

    def test_a_refused_sign_in_fails_the_drill_and_the_rule_returns(self):
        log, error = self.drill(login_when_closed=503)
        self.assertIsInstance(error, AssertionError)
        self.assertEqual(log[-2:], ['ownership', 'restore'])

    def test_a_running_stand_must_be_ours_before_any_check(self):
        demo = mock.Mock(port=8088)
        demo.preflight.return_value = 'unix:///fixture.sock'
        demo.ownership.side_effect = RuntimeError('refusing to touch it')
        previous = acceptance.signal.getsignal(acceptance.signal.SIGTERM)
        self.addCleanup(acceptance.signal.signal, acceptance.signal.SIGTERM, previous)
        with mock.patch.object(acceptance.k8s_demo, 'Demo', return_value=demo), \
                mock.patch.object(acceptance.sys, 'argv', ['k8s_acceptance.py', '--running']), \
                mock.patch.object(acceptance.Checks, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'refusing'):
                acceptance.main()
        run.assert_not_called()
        demo.ownership.assert_called_once_with('unix:///fixture.sock')


class DemoTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        which = mock.patch.object(k8s_demo.shutil, 'which', return_value='/usr/bin/tool')
        which.start()
        self.addCleanup(which.stop)

    def make_demo(self, directory=None):
        directory = Path(directory) if directory is not None else self.directory
        demo = k8s_demo.Demo('test-cluster', 1234, directory)
        fake = FakeToolchain(demo, 'unix://' + str(directory / 'docker.sock'))
        demo.run = fake
        demo.ready = lambda: None
        return demo, fake

    def up(self, demo):
        with mock.patch.object(k8s_demo, 'generate_secrets', return_value={}):
            demo.up()

    def own(self, demo, fake, **changes):
        fake.cluster = True
        demo.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        demo.kubeconfig.write_text('synthetic kubeconfig\n')
        marker = {
            'version': 1,
            'name': demo.name,
            'cluster_id': '1' * 32,
            'docker_endpoint': fake.endpoint,
            'node': fake.node,
            'node_id': fake.node_id,
            'kubeconfig_sha256': hashlib.sha256(demo.kubeconfig.read_bytes()).hexdigest(),
        }
        marker.update(changes)
        demo.marker.write_text(json.dumps(marker))
        return marker

    def assert_no_mutation(self, commands):
        for command in commands:
            self.assertNotEqual(command[:3], ['kind', 'create', 'cluster'], command)
            self.assertNotEqual(command[:3], ['kind', 'delete', 'cluster'], command)
            self.assertNotEqual(command[:3], ['kind', 'load', 'docker-image'], command)
            self.assertNotEqual(command[:2], ['docker', 'build'], command)

    def test_docker_context_wins_over_docker_host_and_endpoint_is_pinned(self):
        demo, fake = self.make_demo()
        demo.env['DOCKER_HOST'] = 'tcp://203.0.113.10:2375'
        demo.env['DOCKER_CONTEXT'] = 'local-context'
        demo.env['KIND_EXPERIMENTAL_PROVIDER'] = 'podman'
        self.up(demo)
        self.assertEqual(fake.commands[0][:3], ['docker', 'context', 'inspect'])
        self.assertEqual(fake.environments[0]['DOCKER_HOST'], 'tcp://203.0.113.10:2375')
        self.assertEqual(fake.environments[0]['DOCKER_CONTEXT'], 'local-context')
        self.assertEqual(demo.env['DOCKER_HOST'], fake.endpoint)
        self.assertNotIn('DOCKER_CONTEXT', demo.env)
        self.assertEqual(demo.env['KIND_EXPERIMENTAL_PROVIDER'], 'docker')
        for command, environment in zip(fake.commands[1:], fake.environments[1:]):
            self.assertEqual(environment['DOCKER_HOST'], fake.endpoint)
            self.assertNotIn('DOCKER_CONTEXT', environment)
            if command[0] == 'kind':
                self.assertEqual(environment['KIND_EXPERIMENTAL_PROVIDER'], 'docker')
            if command[:2] == ['docker', 'build']:
                self.assertEqual(command[2], '-q')
            self.assertNotEqual(command[:3], ['docker', 'context', 'use'])

    def test_remote_docker_context_wins_over_local_docker_host_and_is_refused(self):
        demo, fake = self.make_demo()
        demo.env['DOCKER_HOST'] = fake.endpoint
        demo.env['DOCKER_CONTEXT'] = 'remote-context'
        fake.context_endpoint = 'tcp://203.0.113.10:2375'
        with self.assertRaisesRegex(RuntimeError, 'local Unix Docker'):
            demo.up()
        self.assertEqual(fake.environments[0]['DOCKER_CONTEXT'], 'remote-context')
        self.assertEqual(fake.environments[0]['DOCKER_HOST'], fake.endpoint)
        self.assertEqual(fake.commands, [['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}']])
        self.assert_no_mutation(fake.commands)

    def test_remote_or_relative_docker_endpoint_is_refused(self):
        for endpoint in ('tcp://203.0.113.10:2375', 'ssh://user@example.invalid', 'unix://relative.sock'):
            with self.subTest(endpoint=endpoint):
                demo, fake = self.make_demo(self.directory / endpoint.replace('/', '_'))
                fake.context_endpoint = endpoint
                with self.assertRaisesRegex(RuntimeError, 'local Unix Docker'):
                    demo.up()
                self.assertEqual(fake.commands[0][:3], ['docker', 'context', 'inspect'])
                self.assert_no_mutation(fake.commands)

    def test_down_checks_docker_endpoint_before_delete(self):
        demo, fake = self.make_demo()
        self.own(demo, fake)
        fake.context_endpoint = 'tcp://203.0.113.10:2375'
        with self.assertRaisesRegex(RuntimeError, 'local Unix Docker'):
            demo.down()
        self.assertEqual(fake.commands[0][:3], ['docker', 'context', 'inspect'])
        self.assert_no_mutation(fake.commands)
        self.assertTrue(demo.marker.exists())
        self.assertTrue(demo.kubeconfig.exists())

    def test_ownership_lifecycle_and_marker(self):
        demo, fake = self.make_demo()
        self.up(demo)
        marker = json.loads(demo.marker.read_text())
        self.assertEqual(marker['version'], 1)
        self.assertEqual(marker['name'], demo.name)
        self.assertRegex(marker['cluster_id'], r'^[0-9a-f]{32}$')
        self.assertEqual(marker['docker_endpoint'], fake.endpoint)
        self.assertEqual(marker['node'], fake.node)
        self.assertEqual(marker['node_id'], fake.node_id)
        self.assertEqual(marker['kubeconfig_sha256'], hashlib.sha256(demo.kubeconfig.read_bytes()).hexdigest())
        self.assertTrue(demo.kubeconfig.is_file())
        self.assertEqual(sum('set-context' in command for command in fake.commands), 1)
        create = next(command for command in fake.commands if command[:3] == ['kind', 'create', 'cluster'])
        self.assertEqual(create[create.index('--name') + 1], demo.name)
        self.assertEqual(create[create.index('--kubeconfig') + 1], str(demo.kubeconfig))

        fake.reset()
        self.up(demo)
        self.assertFalse(any(command[:3] == ['kind', 'create', 'cluster'] for command in fake.commands))
        self.assertFalse(any('set-context' in command for command in fake.commands))
        build = next(i for i, command in enumerate(fake.commands) if command[:2] == ['docker', 'build'])
        nodes = next(i for i, command in enumerate(fake.commands) if command[:3] == ['kind', 'get', 'nodes'])
        inspect = next(i for i, command in enumerate(fake.commands) if command[:2] == ['docker', 'inspect'])
        self.assertLess(nodes, build)
        self.assertLess(inspect, build)

        fake.reset()
        demo.down()
        self.assertFalse(fake.cluster)
        self.assertTrue(any(command[:3] == ['kind', 'delete', 'cluster'] for command in fake.commands))
        self.assertFalse(demo.kubeconfig.exists())
        self.assertFalse(demo.marker.exists())

    def test_cluster_identity_is_unique_per_installation(self):
        first, _ = self.make_demo(self.directory / 'first')
        second, _ = self.make_demo(self.directory / 'second')
        self.up(first)
        self.up(second)
        first_id = json.loads(first.marker.read_text())['cluster_id']
        second_id = json.loads(second.marker.read_text())['cluster_id']
        self.assertNotEqual(first_id, second_id)

    def test_foreign_clusters_are_out_of_reach(self):
        external = '/home/someone/.kube/config'
        with mock.patch.dict(os.environ, {'KUBECONFIG': external}):
            demo, fake = self.make_demo()
            self.up(demo)
            demo.status()
            demo.down()
        self.assertGreater(len(fake.commands), 10)
        own = ['--kubeconfig', str(demo.kubeconfig)]
        for command in fake.commands:
            self.assertFalse(any(external in part for part in command), command)
            if command[0] == 'kubectl':
                self.assertTrue(any(command[i:i + 2] == own for i in range(len(command))), command)
                self.assertEqual(command[3:5], ['--context', 'kind-test-cluster'])
            elif command[0] == 'kind':
                if command[1:3] == ['create', 'cluster'] or command[1:3] == ['delete', 'cluster']:
                    self.assertTrue(any(command[i:i + 2] == own for i in range(len(command))), command)
                if command[1:3] in (['create', 'cluster'], ['delete', 'cluster'], ['get', 'nodes'],
                                    ['load', 'docker-image']):
                    self.assertEqual(command[command.index('--name') + 1], 'test-cluster')

    def test_same_named_foreign_cluster_is_refused_by_up_and_down(self):
        for action in ('up', 'down'):
            with self.subTest(action=action):
                demo, fake = self.make_demo(self.directory / action)
                fake.cluster = True
                demo.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                demo.kubeconfig.write_text('foreign kubeconfig\n')
                with self.assertRaisesRegex(RuntimeError, 'ownership marker|refusing'):
                    getattr(demo, action)()
                self.assert_no_mutation(fake.commands)
                self.assertTrue(fake.cluster)
                self.assertTrue(demo.kubeconfig.exists())

    def test_existing_cluster_requires_matching_ownership_evidence(self):
        cases = ('missing-kubeconfig', 'missing-marker', 'corrupt-marker', 'wrong-name', 'wrong-endpoint',
                 'wrong-cluster-id', 'wrong-node', 'wrong-node-id', 'short-node-id')
        for case in cases:
            for action in ('up', 'down'):
                with self.subTest(case=case, action=action):
                    demo, fake = self.make_demo(self.directory / case / action)
                    self.own(demo, fake)
                    if case == 'missing-kubeconfig':
                        demo.kubeconfig.unlink()
                    elif case == 'missing-marker':
                        demo.marker.unlink()
                    elif case == 'corrupt-marker':
                        demo.marker.write_text('{not json')
                    else:
                        data = json.loads(demo.marker.read_text())
                        if case == 'wrong-name':
                            data['name'] = 'other-cluster'
                        elif case == 'wrong-endpoint':
                            data['docker_endpoint'] = 'unix:///tmp/other.sock'
                        elif case == 'wrong-cluster-id':
                            data['cluster_id'] = 'not-a-cluster-id'
                        elif case == 'wrong-node':
                            data['node'] = 'other-control-plane'
                        elif case == 'wrong-node-id':
                            data['node_id'] = 'b' * 64
                        elif case == 'short-node-id':
                            data['node_id'] = 'abc'
                        demo.marker.write_text(json.dumps(data))
                    with self.assertRaisesRegex(RuntimeError, 'refus'):
                        getattr(demo, action)()
                    self.assert_no_mutation(fake.commands)
                    self.assertTrue(fake.cluster)

    def test_swapped_kubeconfig_content_is_refused_with_same_context(self):
        for action in ('up', 'down', 'status'):
            with self.subTest(action=action):
                demo, fake = self.make_demo(self.directory / ('swapped-' + action))
                self.own(demo, fake)
                demo.kubeconfig.write_text('foreign kubeconfig with context kind-test-cluster\n')
                with self.assertRaisesRegex(RuntimeError, 'ownership marker|refusing'):
                    getattr(demo, action)()
                self.assert_no_mutation(fake.commands)
                self.assertFalse(any(command[0] == 'kubectl' for command in fake.commands))
                self.assertTrue(fake.cluster)
                self.assertTrue(demo.marker.exists())

    def test_symlinked_kubeconfig_is_refused(self):
        for action in ('up', 'down', 'status'):
            with self.subTest(action=action):
                demo, fake = self.make_demo(self.directory / ('symlink-' + action))
                self.own(demo, fake)
                swapped = demo.directory / 'swapped-kubeconfig'
                swapped.write_text(demo.kubeconfig.read_text())
                demo.kubeconfig.unlink()
                demo.kubeconfig.symlink_to(swapped)
                with self.assertRaisesRegex(RuntimeError, 'not a regular file|refusing'):
                    getattr(demo, action)()
                self.assert_no_mutation(fake.commands)
                self.assertFalse(any(command[0] == 'kubectl' for command in fake.commands))
                self.assertTrue(fake.cluster)
                self.assertTrue(demo.kubeconfig.is_symlink())

    def test_up_revalidates_ownership_after_build_before_load_or_deploy(self):
        demo, fake = self.make_demo()
        self.own(demo, fake)

        def swap():
            fake.during_build = None
            demo.kubeconfig.write_text('swapped during build\n')
        fake.during_build = swap
        with self.assertRaisesRegex(RuntimeError, 'ownership marker|refusing'):
            self.up(demo)
        self.assertTrue(any(command[:2] == ['docker', 'build'] for command in fake.commands))
        self.assertFalse(any(command[:3] == ['kind', 'load', 'docker-image'] for command in fake.commands))
        self.assertFalse(any(command[0] == 'kubectl' for command in fake.commands))
        self.assertTrue(fake.cluster)

    def test_up_rechecks_cluster_and_stale_files_before_create(self):
        for case in ('cluster', 'marker', 'kubeconfig'):
            with self.subTest(case=case):
                demo, fake = self.make_demo(self.directory / ('appeared-' + case))

                def appear():
                    fake.during_build = None
                    demo.directory.mkdir(parents=True, exist_ok=True)
                    if case == 'cluster':
                        fake.cluster = True
                    elif case == 'marker':
                        demo.marker.write_text('stale marker\n')
                    else:
                        demo.kubeconfig.write_text('stale kubeconfig\n')
                fake.during_build = appear
                with self.assertRaisesRegex(RuntimeError, 'refusing|stale'):
                    self.up(demo)
                self.assertFalse(any(command[:3] == ['kind', 'create', 'cluster'] for command in fake.commands))
                self.assertFalse(any(command[:3] == ['kind', 'load', 'docker-image'] for command in fake.commands))
                self.assertFalse(any(command[0] == 'kubectl' for command in fake.commands))

    def test_dangling_ownership_symlink_refused_before_build_or_delete(self):
        for name in ('marker', 'kubeconfig'):
            with self.subTest(name=name):
                demo, fake = self.make_demo(self.directory / ('dangling-' + name))
                demo.directory.mkdir(parents=True, exist_ok=True)
                path = getattr(demo, name)
                path.symlink_to(demo.directory / 'absent-target')
                for action in (demo.up, demo.down):
                    fake.reset()
                    with self.assertRaisesRegex(RuntimeError, 'stale'):
                        action()
                    self.assert_no_mutation(fake.commands)
                self.assertTrue(path.is_symlink())

    def test_status_refuses_when_ownership_is_invalid(self):
        demo, fake = self.make_demo()
        self.own(demo, fake)
        demo.marker.unlink()
        with self.assertRaisesRegex(RuntimeError, 'ownership marker|refusing'):
            demo.status()
        self.assertFalse(any(command[0] == 'kubectl' for command in fake.commands))
        self.assertTrue(fake.cluster)

    def test_partial_failed_create_cannot_be_deleted_by_guess(self):
        demo, fake = self.make_demo()
        fake.partial_create = True
        with self.assertRaisesRegex(RuntimeError, 'partial create failure'):
            self.up(demo)
        self.assertTrue(fake.cluster)
        self.assertFalse(demo.marker.exists())
        self.assertTrue(demo.kubeconfig.exists())
        fake.reset()
        with self.assertRaisesRegex(RuntimeError, 'refus'):
            demo.down()
        self.assert_no_mutation(fake.commands)
        self.assertTrue(fake.cluster)

    def test_stale_ownership_without_cluster_is_not_guessed(self):
        for action in ('up', 'down'):
            with self.subTest(action=action):
                demo, fake = self.make_demo(self.directory / ('stale-' + action))
                self.own(demo, fake)
                fake.cluster = False
                with self.assertRaisesRegex(RuntimeError, 'stale'):
                    getattr(demo, action)()
                self.assert_no_mutation(fake.commands)
                self.assertTrue(demo.marker.exists())
                self.assertTrue(demo.kubeconfig.exists())

    def test_down_without_cluster_or_files_is_a_noop_after_preflight(self):
        demo, fake = self.make_demo()
        demo.down()
        self.assertEqual([command[:3] for command in fake.commands],
                         [['docker', 'context', 'inspect'], ['kind', 'get', 'clusters']])
        self.assert_no_mutation(fake.commands)

    def test_credentials_go_over_stdin_once(self):
        demo, calls = k8s_demo.Demo('test-cluster', 1234, self.directory / 'secrets'), []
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
