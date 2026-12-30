"""Static tests for the opt-in single-node SIEM OpenSearch lab overlay.

These tests read source manifests only. They do not create Secrets, contact a
cluster or execute any workload.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SIEM = ROOT / 'deployments/k8s/siem'
OPENSEARCH = SIEM / 'opensearch.yaml'
OPENSEARCH_IMAGE = (
    'opensearchproject/opensearch:3.10.1@'
    'sha256:e4376b22e50c281676aba06a35eefcb28c6481d956ac751c71f2a4551eb4a108'
)


def documents(path):
    text = path.read_text()
    return [part.strip() for part in re.split(r'(?m)^---\s*$', text) if part.strip()]


def kind(document):
    match = re.search(r'(?m)^kind:\s*(\S+)\s*$', document)
    return match.group(1) if match else None


def metadata(document):
    block = re.search(r'(?m)^metadata:\n((?:[ \t]+.*\n?)*)', document)
    result = {}
    if block:
        for line in block.group(1).splitlines():
            match = re.match(r'^  (name|namespace):[ \t]*(\S+)[ \t]*$', line)
            if match:
                result[match.group(1)] = match.group(2)
    return result


def memory_mib(quantity):
    match = re.fullmatch(r'(\d+)(Mi|Gi)', quantity)
    if not match:
        raise AssertionError(f'unexpected memory quantity: {quantity}')
    value = int(match.group(1))
    return value if match.group(2) == 'Mi' else value * 1024


class OpenSearchLabManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = documents(OPENSEARCH)
        cls.by_kind = {}
        for document in cls.docs:
            cls.by_kind.setdefault(kind(document), []).append(document)
        cls.statefulset = cls.by_kind['StatefulSet'][0]
        cls.service = cls.by_kind['Service'][0]
        cls.network_policy = cls.by_kind['NetworkPolicy'][0]

    def test_kustomization_adds_opt_in_resource_and_opensearch_configmap(self):
        kustomization = (SIEM / 'kustomization.yaml').read_text()
        self.assertIn('- opensearch.yaml\n', kustomization)
        self.assertIn('- ../../siem\n', kustomization)
        config_base = (ROOT / 'deployments/siem/kustomization.yaml').read_text()
        self.assertIn('- name: vault-siem-opensearch-config\n', config_base)
        generator = config_base.split('- name: vault-siem-opensearch-config\n', 1)[1]
        self.assertIn('namespace: vault-siem\n', generator)
        self.assertIn('- opensearch.yml\n', generator)
        self.assertIn('- name: vault-siem-collector-config\n', config_base)
        self.assertIn('- fluent-bit.conf\n', config_base)
        self.assertIn('- normalize.lua\n', config_base)

        for path in (ROOT / 'deployments/k8s').rglob('kustomization.yaml'):
            if path.parent in {SIEM, SIEM.parent / 'siem-single-vps-cnpg-backup',
                               SIEM.parent / 'siem-single-vps-cnpg-backup-preview'}:
                continue
            self.assertNotIn('opensearch', path.read_text().lower(), str(path))

    def test_single_vps_overlay_only_changes_bounded_resources_and_heap(self):
        overlay = SIEM.parent / 'siem-single-vps'
        kustomization = (overlay / 'kustomization.yaml').read_text()
        self.assertIn('- ../siem\n', kustomization)
        self.assertIn('- path: resources-patch.yaml\n', kustomization)
        self.assertNotIn('opensearch', kustomization.lower())

        patch = (overlay / 'resources-patch.yaml').read_text()
        effective = '\n'.join(
            line for line in patch.splitlines()
            if not line.lstrip().startswith('#')
        )
        self.assertRegex(effective, r'(?m)^kind: StatefulSet$')
        self.assertRegex(effective, r'(?m)^  name: opensearch$')
        self.assertRegex(effective, r'(?m)^  namespace: vault-siem$')
        self.assertRegex(
            effective,
            r'(?ms)^        env:\n        - name: OPENSEARCH_JAVA_OPTS\n'
            r'          value: "-Xms384m -Xmx384m"$',
        )
        self.assertRegex(
            effective,
            r'(?ms)^          requests:\n            cpu: 200m\n'
            r'            memory: 768Mi$',
        )
        self.assertRegex(
            effective,
            r'(?ms)^          limits:\n            cpu: "1"\n'
            r'            memory: 1280Mi$',
        )
        for forbidden in (
            'secretKeyRef', 'configMap', 'volumeClaimTemplates', 'storage:',
            'Service', 'NetworkPolicy', 'Namespace', 'Ingress', 'NodePort',
            'LoadBalancer', 'hostPath', 'privileged', 'image:',
        ):
            self.assertNotIn(forbidden, effective)
        self.assertEqual(
            (SIEM / 'kustomization.yaml').read_text(),
            '# Opt-in lab-only overlay. Not included by any production kustomization.\n'
            'apiVersion: kustomize.config.k8s.io/v1beta1\n'
            'kind: Kustomization\n'
            'resources:\n'
            '- collector.yaml\n'
            '- opensearch.yaml\n'
            '- ../../siem\n',
        )

    def test_preview_rbac_optional_without_creating_preview_namespace(self):
        collector = (SIEM / 'collector.yaml').read_text()
        self.assertNotIn('namespace: vault-chat-preview', collector)
        preview = (SIEM / 'preview' / 'rbac.yaml').read_text()
        self.assertEqual(preview.count('namespace: vault-chat-preview'), 2)
        self.assertNotIn('kind: Namespace', preview)
        self.assertNotIn('resources: ["secrets"]', preview)
        self.assertIn('resources: ["pods"]', preview)
        overlay = (SIEM / 'preview' / 'kustomization.yaml').read_text()
        self.assertIn('- ..\n', overlay)
        self.assertIn('- rbac.yaml\n', overlay)

    def test_resources_use_vault_siem_namespace_and_internal_service(self):
        self.assertEqual(sorted(self.by_kind), ['NetworkPolicy', 'Service', 'StatefulSet'])
        for document in self.docs:
            self.assertEqual(metadata(document).get('namespace'), 'vault-siem')
            self.assertNotIn(kind(document), {'Secret', 'Ingress'})

        self.assertEqual(metadata(self.service)['name'], 'opensearch')
        self.assertRegex(self.service, r'(?m)^  type: ClusterIP$')
        self.assertRegex(
            self.service,
            r'(?m)^  selector:\n    app: opensearch$',
        )
        self.assertEqual(re.findall(r'(?m)^    port: (\d+)$', self.service), ['9200'])
        self.assertRegex(
            self.service,
            r'(?m)^  - name: http\n    port: 9200\n    targetPort: 9200\n'
            r'    protocol: TCP$',
        )
        for forbidden in (
            'nodePort', 'LoadBalancer', 'ExternalName', 'externalIPs',
            'loadBalancerIP', 'hostPort', '9300', 'clusterIP: None',
        ):
            self.assertNotIn(forbidden, self.service)

        self.assertEqual(metadata(self.statefulset)['name'], 'opensearch')
        self.assertRegex(self.statefulset, r'(?m)^  serviceName: opensearch$')
        self.assertRegex(self.statefulset, r'(?m)^  replicas: 1$')
        self.assertRegex(
            self.statefulset,
            r'(?m)^  selector:\n    matchLabels:\n      app: opensearch$',
        )
        self.assertRegex(
            self.statefulset,
            r'(?m)^    metadata:\n      labels:\n        app: opensearch$',
        )
        self.assertEqual(
            re.findall(r'(?m)^          containerPort: (\d+)$', self.statefulset),
            ['9200'],
        )
        for forbidden in (
            'nodePort', 'LoadBalancer', 'externalIPs', 'hostNetwork',
            'hostPID', 'hostIPC', 'hostPort', 'hostPath', 'privileged', '9300',
        ):
            self.assertNotIn(forbidden, self.statefulset)

    def test_statefulset_pins_image_and_bounds_heap_without_default_admin(self):
        self.assertIn(f'image: {OPENSEARCH_IMAGE}\n', self.statefulset)
        self.assertRegex(
            self.statefulset,
            r'(?ms)- name: DISABLE_INSTALL_DEMO_CONFIG\n          value: "true"$',
        )
        self.assertRegex(
            self.statefulset,
            r'(?ms)- name: OPENSEARCH_JAVA_OPTS\n          value: "-Xms768m -Xmx768m"$',
        )
        self.assertNotIn('OPENSEARCH_INITIAL_ADMIN_PASSWORD', self.statefulset)
        self.assertNotIn('secretKeyRef', self.statefulset)
        self.assertEqual(self.statefulset.count(f'image: {OPENSEARCH_IMAGE}'), 2)
        self.assertRegex(self.statefulset, r'(?m)^        - name: DISABLE_PERFORMANCE_ANALYZER_AGENT_CLI\n          value: "true"$')
        initializer = self.statefulset.split('      initContainers:\n', 1)[1].split('      containers:\n', 1)[0]
        self.assertIn('name: initialize-config', initializer)
        self.assertIn('cp -R /usr/share/opensearch/config/. /runtime-config/', initializer)
        self.assertIn('readOnlyRootFilesystem: true', initializer)
        self.assertIn('allowPrivilegeEscalation: false', initializer)
        self.assertIn('drop: [ALL]', initializer)
        self.assertNotIn('secret', initializer.lower())
        self.assertIn('mountPath: /runtime-config', initializer)
        self.assertRegex(self.statefulset, r'(?m)^      - name: runtime-config\n        emptyDir:\n          sizeLimit: 64Mi$')
        self.assertRegex(self.statefulset, r'(?m)^        - name: runtime-config\n          mountPath: /usr/share/opensearch/config$')
        self.assertNotIn('password', self.statefulset.lower())
        self.assertNotIn('admin.key', self.statefulset)
        self.assertNotIn('admin.crt', self.statefulset)

    def test_tls_secret_is_node_only_and_configmap_is_opensearch_yml(self):
        self.assertEqual(self.statefulset.count('secretName:'), 1)
        self.assertIn('secretName: vault-siem-opensearch-tls\n', self.statefulset)
        secret_volume = re.search(
            r'(?ms)^      - name: tls\n        secret:\n(.*?)(?=^      - name:|\Z)',
            self.statefulset,
        )
        self.assertIsNotNone(secret_volume)
        self.assertEqual(
            re.findall(r'(?m)^          - key: (\S+)$', secret_volume.group(1)),
            ['ca.crt', 'node.crt', 'node.key'],
        )
        self.assertEqual(
            re.findall(r'(?m)^            path: (\S+)$', secret_volume.group(1)),
            ['ca.crt', 'node.crt', 'node.key'],
        )

        config_volume = re.search(
            r'(?ms)^      - name: config\n        configMap:\n(.*?)(?=^      - name:|\Z)',
            self.statefulset,
        )
        self.assertIsNotNone(config_volume)
        self.assertIn('name: vault-siem-opensearch-config\n', config_volume.group(1))
        self.assertIn('- key: opensearch.yml\n', config_volume.group(1))
        self.assertIn('path: opensearch.yml\n', config_volume.group(1))
        self.assertRegex(
            self.statefulset,
            r'(?m)^        - name: config\n'
            r'          mountPath: /usr/share/opensearch/config/opensearch\.yml\n'
            r'          subPath: opensearch\.yml\n'
            r'          readOnly: true$',
        )
        self.assertRegex(
            self.statefulset,
            r'(?m)^        - name: tls\n'
            r'          mountPath: /usr/share/opensearch/config/certs\n'
            r'          readOnly: true$',
        )

    def test_security_context_read_only_root_and_explicit_writable_mounts(self):
        self.assertRegex(self.statefulset, r'(?m)^      automountServiceAccountToken: false$')
        self.assertRegex(self.statefulset, r'(?m)^      enableServiceLinks: false$')
        self.assertRegex(self.statefulset, r'(?m)^        runAsNonRoot: true$')
        self.assertRegex(self.statefulset, r'(?m)^        runAsUser: 1000$')
        self.assertRegex(self.statefulset, r'(?m)^        runAsGroup: 1000$')
        self.assertRegex(self.statefulset, r'(?m)^        fsGroup: 1000$')
        self.assertRegex(
            self.statefulset,
            r'(?m)^        seccompProfile:\n          type: RuntimeDefault$',
        )
        self.assertRegex(self.statefulset, r'(?m)^          allowPrivilegeEscalation: false$')
        self.assertRegex(self.statefulset, r'(?m)^          capabilities:\n            drop: \[ALL\]$')
        self.assertRegex(self.statefulset, r'(?m)^          readOnlyRootFilesystem: true$')
        self.assertNotIn('add:', self.statefulset)
        self.assertNotIn('tcpSocket', self.statefulset)

        for name, mount_path in (
            ('tmp', '/tmp'),
            ('logs', '/usr/share/opensearch/logs'),
            ('data', '/usr/share/opensearch/data'),
        ):
            mount = re.search(
                rf'(?m)^        - name: {name}\n((?:          [^\n]*\n)*)',
                self.statefulset,
            )
            self.assertIsNotNone(mount, name)
            self.assertIn(f'          mountPath: {mount_path}\n', mount.group(1))
            self.assertNotIn('readOnly', mount.group(1))

    def test_resources_and_pvc_are_explicit_with_default_storage_class(self):
        main_container = self.statefulset.split('      containers:\n', 1)[1]
        requests = re.search(
            r'(?m)^          requests:\n((?:            .*\n?)+)',
            main_container,
        )
        limits = re.search(
            r'(?m)^          limits:\n((?:            .*\n?)+)',
            main_container,
        )
        self.assertIsNotNone(requests)
        self.assertIsNotNone(limits)
        for block in (requests.group(1), limits.group(1)):
            self.assertRegex(block, r'(?m)^            cpu: \S+$')
            self.assertRegex(block, r'(?m)^            memory: \S+$')
        heap_mib = 768
        limit_memory = re.search(r'(?m)^            memory: (\S+)$', limits.group(1)).group(1)
        self.assertGreater(memory_mib(limit_memory), heap_mib)

        pvc = re.search(r'(?ms)^  volumeClaimTemplates:\n(.*)', self.statefulset)
        self.assertIsNotNone(pvc)
        self.assertIn('name: data\n', pvc.group(1))
        self.assertIn('accessModes: [ReadWriteOnce]\n', pvc.group(1))
        self.assertNotIn('storageClassName', pvc.group(1))
        storage = re.search(r'(?m)^          storage: (\d+)Gi$', pvc.group(1))
        self.assertIsNotNone(storage)
        self.assertGreaterEqual(int(storage.group(1)), 10)

    def test_network_policy_default_denies_and_allows_only_collector_9200(self):
        self.assertEqual(metadata(self.network_policy)['name'], 'opensearch')
        self.assertRegex(
            self.network_policy,
            r'(?m)^  podSelector:\n    matchLabels:\n      app: opensearch$',
        )
        self.assertRegex(self.network_policy, r'(?m)^  policyTypes: \[Ingress, Egress\]$')
        self.assertRegex(
            self.network_policy,
            r'(?m)^  ingress:\n  - from:\n    - podSelector:\n'
            r'        matchLabels:\n          app: vault-siem-collector\n'
            r'    ports:\n    - port: 9200\n      protocol: TCP$',
        )
        self.assertRegex(self.network_policy, r'(?m)^  egress: \[\]$')
        self.assertEqual(
            re.findall(r'(?m)^    - port: (\d+)$', self.network_policy),
            ['9200'],
        )
        for forbidden in ('9300', 'ipBlock', 'namespaceSelector', 'egress:\n  -'):
            self.assertNotIn(forbidden, self.network_policy)

    def test_documentation_covers_lab_startup_readiness_and_prerequisites(self):
        doc = (ROOT / 'docs/siem.md').read_text()
        for phrase in (
            'vm.max_map_count',
            '262144',
            'default StorageClass',
            '10Gi',
            'port-forward',
            'securityadmin',
            'unauthenticated',
            'collector',
            'high availability',
        ):
            self.assertIn(phrase, doc)


if __name__ == '__main__':
    unittest.main()
