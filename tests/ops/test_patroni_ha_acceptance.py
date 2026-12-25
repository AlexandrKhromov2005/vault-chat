import importlib.util
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

MODULE_PATH = Path(__file__).with_name('patroni_ha_acceptance.py')
MODULE_SPEC = importlib.util.spec_from_file_location('patroni_ha_acceptance', MODULE_PATH)
acceptance = importlib.util.module_from_spec(MODULE_SPEC)
sys.modules[MODULE_SPEC.name] = acceptance
MODULE_SPEC.loader.exec_module(acceptance)


class ManifestIsolationTests(unittest.TestCase):
    def test_select_domains_preserves_chat_default_and_runs_all_four(self):
        self.assertEqual(acceptance.select_domains(False), ('chat',))
        self.assertEqual(acceptance.select_domains(True), ('auth', 'chat', 'media', 'calls'))
        chat = acceptance.domain_spec('chat')
        self.assertEqual(chat.namespace, 'vault-ha-lab')
        self.assertEqual(chat.base, 'chat-postgres-ha')
        self.assertEqual(chat.secret_name, 'patroni-chat-auth')

    def test_canonical_chat_manifest_is_unchanged_and_other_domains_are_isolated(self):
        canonical = (acceptance.ROOT / acceptance.MANIFEST).read_text(encoding='utf-8')
        rendered = {}
        for domain in acceptance.DOMAIN_ORDER:
            spec = acceptance.domain_spec(domain)
            text = acceptance.render_domain_manifest(domain)
            rendered[domain] = text
            self.assertIn(f'  namespace: {spec.namespace}\n', text)
            self.assertIn(f'  name: {spec.secret_name}\n', text)
            self.assertIn(f'value: {spec.base}\n', text)
            self.assertIn(f'serviceAccountName: {spec.rbac_name}\n', text)
            self.assertIn(f'cluster-name: {spec.base}', text)
            self.assertIn('podAntiAffinity:', text)
            self.assertIn('requiredDuringSchedulingIgnoredDuringExecution:', text)
            self.assertIn('topologyKey: kubernetes.io/hostname', text)
            self.assertIn('replicas: 3', text)
            for other in acceptance.DOMAIN_ORDER:
                if other == domain:
                    continue
                other_spec = acceptance.domain_spec(other)
                self.assertNotIn(f'  namespace: {other_spec.namespace}\n', text)
                self.assertNotIn(f'  name: {other_spec.namespace}\n', text)
                self.assertNotIn(f'  name: {other_spec.secret_name}\n', text)
                self.assertNotIn(f'value: {other_spec.base}\n', text)
                self.assertNotIn(f'serviceAccountName: {other_spec.rbac_name}\n', text)
        self.assertEqual(rendered['chat'], canonical)
        self.assertEqual(len(set(rendered.values())), 4)

    def test_all_domain_specs_and_rendered_manifests_are_distinct(self):
        specs = acceptance.domain_specs_for(acceptance.DOMAIN_ORDER)
        self.assertEqual(set(specs), set(acceptance.DOMAIN_ORDER))
        self.assertEqual(len({spec.namespace for spec in specs.values()}), 4)
        self.assertEqual(len({spec.base for spec in specs.values()}), 4)
        self.assertEqual(len({spec.rbac_name for spec in specs.values()}), 4)
        self.assertEqual(len({spec.secret_name for spec in specs.values()}), 4)

    def test_invalid_domains_are_rejected(self):
        for invalid in ('', 'Chat', '../chat', 'chat\n', 'mysql', None, ['chat']):
            with self.subTest(invalid=invalid):
                with self.assertRaises(RuntimeError):
                    acceptance.domain_spec(invalid)
                with self.assertRaises(RuntimeError):
                    acceptance.render_domain_manifest(invalid)
        with self.assertRaises(RuntimeError):
            acceptance.domain_specs_for(('chat', 'chat'))
        with self.assertRaises(RuntimeError):
            acceptance.domain_specs_for(('chat', 'nope'))


class RetryableWriteTests(unittest.TestCase):
    def test_write_recovers_after_ambiguous_commit_without_duplicate(self):
        cluster = mock.Mock()
        original = [(1, 'a-1234567890abcdef')]
        row = (6, 'post-failover-1234567890abcdef')
        final = sorted(original + [row])
        cluster.read_rows.side_effect = [acceptance.rows_expected(original),
                                         acceptance.rows_expected(final), acceptance.rows_expected(final)]
        cluster.service_sql.side_effect = acceptance.CommandError('response lost')
        with self.assertRaises(acceptance.CommandError):
            acceptance.DomainCluster.write_and_verify(cluster, 'replica', original, row)
        self.assertEqual(acceptance.DomainCluster.write_and_verify(cluster, 'replica', original, row), final)
        cluster.service_sql.assert_called_once()
        self.assertIn('ON CONFLICT (id) DO NOTHING', cluster.service_sql.call_args.args[1])

    def test_wrong_existing_or_final_rows_are_not_retried_or_overwritten(self):
        cluster = mock.Mock()
        original = [(1, 'a-1234567890abcdef')]
        row = (6, 'post-failover-1234567890abcdef')
        cluster.read_rows.return_value = ['1:corrupted']
        with self.assertRaises(RuntimeError):
            acceptance.DomainCluster.write_and_verify(cluster, 'replica', original, row)
        cluster.service_sql.assert_not_called()


class DNSPlacementTests(unittest.TestCase):
    def test_patch_requires_distinct_owned_control_planes(self):
        lab = mock.Mock()
        lab.ownership_verified = True
        lab.worker_lab = False
        lab.node_ids = {'node1': '1', 'node2': '2', 'node3': '3'}
        lab.wait_for.return_value = ['node1', 'node2']
        acceptance.Lab.spread_dns(lab)
        args = lab.kubectl.call_args_list[0].args
        self.assertEqual(args[:5], ('patch', 'deployment', 'coredns', '-n', 'kube-system'))
        spec = json.loads(args[-1])['spec']
        self.assertEqual(spec['replicas'], 2)
        affinity = spec['template']['spec']['affinity']['podAntiAffinity']
        self.assertEqual(affinity['requiredDuringSchedulingIgnoredDuringExecution'][0]['topologyKey'], 'kubernetes.io/hostname')
        lab.ownership_verified = False
        with self.assertRaises(RuntimeError):
            acceptance.Lab.spread_dns(lab)

    def test_dns_readiness_rejects_colocated_and_unready_pods(self):
        lab = mock.Mock()
        lab.node_ids = {'node1': '1', 'node2': '2', 'node3': '3'}
        def pod(node, ready='True'):
            return {'metadata': {}, 'spec': {'nodeName': node}, 'status': {'phase': 'Running',
                    'conditions': [{'type': 'Ready', 'status': ready}]}}
        for nodes, valid in (([pod('node1'), pod('node1')], False),
                             ([pod('node1'), pod('node2', 'False')], False),
                             ([pod('node1'), pod('node2')], True)):
            lab.kubectl.return_value.stdout = json.dumps({'items': nodes})
            if valid:
                self.assertEqual(acceptance.Lab.dns_ready(lab), ['node1', 'node2'])
            else:
                with self.assertRaises(acceptance.NotReady):
                    acceptance.Lab.dns_ready(lab)


class DiagnosticTests(unittest.TestCase):
    def test_only_fixed_categories_are_emitted(self):
        secret = 'sensitive-test-token'
        self.assertEqual(acceptance.classify_failure('could not translate host name ' + secret), 'dns-resolution')
        self.assertEqual(acceptance.classify_failure('unknown output: ' + secret), 'unclassified')
        self.assertEqual(acceptance.classify_failure('TLS handshake timeout'), 'api-tls-timeout')


class IsolatedVMTests(unittest.TestCase):
    def test_only_disposable_qemu_or_kvm_identity_passes(self):
        import stat
        for virt, allowed in (("qemu", True), ("kvm", True), ("none", False), ("docker", False)):
            with self.subTest(virt=virt):
                lab = mock.Mock()
                lab.docker_host = 'unix:///var/run/docker.sock'
                lab.isolated_vm = True
                lab.cluster = 'vault-ha-test'
                lab.docker.return_value.stdout = '{}'
                lab.run.return_value.stdout = virt
                lab.kind.return_value.stdout = ''
                marker_stat = SimpleNamespace(st_mode=stat.S_IFREG | 0o400, st_uid=0)
                with mock.patch.object(acceptance.Path, 'lstat', return_value=marker_stat), \
                     mock.patch.object(acceptance.os, 'geteuid', return_value=0), \
                     mock.patch.object(acceptance.socket, 'gethostname', return_value='vault-k3s-test'):
                    if allowed:
                        acceptance.Lab.preflight(lab)
                    else:
                        with self.assertRaises(RuntimeError):
                            acceptance.Lab.preflight(lab)


class ResultShapeTests(unittest.TestCase):
    def test_chat_only_result_keeps_legacy_metrics_shape(self):
        chat = {'nodes': 3, 'dcs_control_planes': 3, 'rto_seconds': 1.25,
                'rpo_observed_rows_lost': 0, 'acknowledged_rows': 4,
                'post_failover_rows': 5, 'post_recovery_rows': 6,
                'rejoined_replica': True, 'post_recovery_write': True}
        result = acceptance.acceptance_result({'chat': chat}, ('chat',))
        self.assertEqual(result, chat)
        self.assertNotIn('domains', result)

    def test_all_domains_result_contains_each_domain_metrics(self):
        metrics = {domain: {'nodes': 3, 'rpo_observed_rows_lost': 0,
                            'acknowledged_rows': 4 + index}
                   for index, domain in enumerate(acceptance.DOMAIN_ORDER)}
        result = acceptance.acceptance_result(metrics, acceptance.DOMAIN_ORDER)
        self.assertEqual(result['domain_count'], 4)
        self.assertEqual(tuple(result['domains']), acceptance.DOMAIN_ORDER)
        for domain in acceptance.DOMAIN_ORDER:
            self.assertEqual(result['domains'][domain], metrics[domain])
            self.assertEqual(set(result['domains'][domain]), {'nodes', 'rpo_observed_rows_lost', 'acknowledged_rows'})
        with self.assertRaises(RuntimeError):
            acceptance.acceptance_result({'chat': metrics['chat']}, acceptance.DOMAIN_ORDER)
        with self.assertRaises(RuntimeError):
            acceptance.acceptance_result(metrics, ('chat', 'chat'))


class FakeKubectlLab:
    def __init__(self, worker_lab=False):
        self.worker_lab = worker_lab
        self.calls = []

    def kubectl(self, *arguments, timeout=120, input_text=None):
        self.calls.append((arguments, input_text, timeout))
        return SimpleNamespace(stdout='')


class DeploymentMockTests(unittest.TestCase):
    def test_domain_resources_use_separate_namespaces_manifests_and_credentials(self):
        lab = FakeKubectlLab()
        clusters = [acceptance.DomainCluster(lab, domain) for domain in acceptance.DOMAIN_ORDER]
        for cluster in clusters:
            cluster.create_resources()
        namespaces, secrets, manifests = [], [], []
        for arguments, input_text, _timeout in lab.calls:
            if arguments[:2] == ('create', 'namespace'):
                namespaces.append(arguments[2])
            elif arguments[:2] == ('create', '-f'):
                secrets.append(json.loads(input_text))
            elif arguments[:2] == ('apply', '-f'):
                manifests.append(input_text)
        self.assertEqual(namespaces, [acceptance.domain_spec(d).namespace for d in acceptance.DOMAIN_ORDER])
        self.assertEqual(len(secrets), 4)
        self.assertEqual(len(manifests), 4)
        self.assertEqual(len(set(manifests)), 4)
        passwords = set()
        for domain, secret, manifest in zip(acceptance.DOMAIN_ORDER, secrets, manifests):
            spec = acceptance.domain_spec(domain)
            self.assertEqual(secret['metadata'], {'name': spec.secret_name, 'namespace': spec.namespace})
            self.assertEqual(set(secret['stringData']),
                             {'superuser-password', 'replication-password', 'rewind-password'})
            self.assertTrue(all(isinstance(value, str) and len(value) >= 32
                                for value in secret['stringData'].values()))
            passwords.update(secret['stringData'].values())
            self.assertEqual(manifest, acceptance.render_domain_manifest(domain))
            self.assertIn(f'  namespace: {spec.namespace}\n', manifest)
        self.assertEqual(len(passwords), 12)

    def test_wait_ready_uses_domain_statefulset_scope_and_namespace(self):
        lab = FakeKubectlLab()
        cluster = acceptance.DomainCluster(lab, 'media')
        cluster.wait_ready()
        rollout_args, rollout_input, _ = lab.calls[0]
        wait_args, wait_input, _ = lab.calls[1]
        self.assertIsNone(rollout_input)
        self.assertIsNone(wait_input)
        self.assertIn('statefulset/media-postgres-ha', rollout_args)
        self.assertIn('vault-ha-lab-media', rollout_args)
        self.assertIn('application=patroni,cluster-name=media-postgres-ha', wait_args)
        self.assertIn('vault-ha-lab-media', wait_args)

    def test_verify_recovered_checks_all_domain_pods_without_cluster_commands(self):
        lab = FakeKubectlLab()
        cluster = acceptance.DomainCluster(lab, 'calls')
        expected = ['1:a-0123456789abcdef']
        pods = [{'name': f'calls-{index}', 'node': f'node-{index}', 'ip': f'10.0.0.{index}',
                 'ready': True, 'phase': 'Running'} for index in range(3)]
        with mock.patch.object(cluster, 'check_steady', return_value={'pods': pods}), \
             mock.patch.object(cluster, 'local_sql', return_value='\n'.join(expected) + '\n') as local_sql:
            steadiness = cluster.verify_recovered(expected)
        self.assertEqual(steadiness['pods'], pods)
        self.assertEqual([call.args[0] for call in local_sql.call_args_list],
                         ['calls-0', 'calls-1', 'calls-2'])


if __name__ == '__main__':
    unittest.main()
