"""Static tests for the opt-in k3s preview preparation; no cluster or tools."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREVIEW = ROOT / 'deployments/k8s/vps/preview'
CONTAINERD = ROOT / 'deployments/k8s/vps/containerd'
DOC = ROOT / 'docs/preview-k3s-planning.md'


def documents(path):
    text = path.read_text()
    return [part.strip() for part in re.split(r'(?m)^---\s*$', text) if part.strip()]


def scalar(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def kind(document):
    match = re.search(r'(?m)^kind:\s*(\S+)\s*$', document)
    return match.group(1) if match else None


def metadata(document):
    inline = re.search(r'(?m)^metadata:\s*\{([^}]*)\}', document)
    if inline:
        result = {}
        for part in inline.group(1).split(','):
            if ':' in part:
                key, value = part.split(':', 1)
                result[key.strip()] = scalar(value)
        return result
    block = re.search(r'(?m)^metadata:\s*\n((?:[ \t]+.*\n?)*)', document)
    result = {}
    if block:
        for match in re.finditer(r'(?m)^[ \t]+(name|namespace):[ \t]*(\S+)', block.group(1)):
            result[match.group(1)] = scalar(match.group(2))
    return result


def resources_list(kustomization):
    match = re.search(r'(?m)^resources:[ \t]*\n((?:[ \t]*-[ \t]*[^\n]+\n?)+)',
                      kustomization)
    if not match:
        return []
    return re.findall(r'(?m)^[ \t]*-[ \t]*(\S+)[ \t]*$', match.group(1))


def preview_resources():
    files = ('namespace.yaml', 'runtime-class.yaml', 'workers.yaml', 'network-policies.yaml')
    return [document for name in files for document in documents(PREVIEW / name)]


class PreviewManifestTests(unittest.TestCase):
    def test_standalone_kustomization_is_opt_in_and_excludes_media_patch(self):
        self.assertEqual(set(p.name for p in PREVIEW.glob('*.yaml')), {
            'kustomization.yaml', 'namespace.yaml', 'runtime-class.yaml',
            'workers.yaml', 'network-policies.yaml', 'media-preview-patch.yaml',
        })
        kustomization = (PREVIEW / 'kustomization.yaml').read_text()
        self.assertEqual(resources_list(kustomization), [
            'namespace.yaml', 'runtime-class.yaml', 'workers.yaml', 'network-policies.yaml',
        ])
        self.assertNotIn('namespace:', kustomization)
        self.assertNotIn('media-preview-patch.yaml', resources_list(kustomization))
        for overlay in ('base', 'data', 'jobs', 'app', 'push', 'edge'):
            text = (ROOT / 'deployments/k8s/vps' / overlay / 'kustomization.yaml').read_text()
            self.assertNotIn('preview', text, overlay)
            self.assertNotIn('media-preview', text, overlay)

    def test_namespace_is_restricted_and_only_expected_resources_exist(self):
        namespace = documents(PREVIEW / 'namespace.yaml')
        self.assertEqual(len(namespace), 1)
        self.assertEqual(kind(namespace[0]), 'Namespace')
        self.assertEqual(metadata(namespace[0])['name'], 'vault-chat-preview')
        for level in ('enforce', 'audit', 'warn'):
            self.assertIn(f'pod-security.kubernetes.io/{level}: restricted', namespace[0])
        self.assertNotIn('privileged', namespace[0])

        documents_all = preview_resources()
        self.assertEqual(
            [kind(document) for document in documents_all],
            ['Namespace', 'RuntimeClass', 'Service', 'Deployment', 'Service', 'Deployment',
             'NetworkPolicy', 'NetworkPolicy', 'NetworkPolicy', 'NetworkPolicy'],
        )
        for document in documents_all:
            self.assertNotIn(kind(document), {'Secret', 'Ingress'})
            self.assertIsNone(re.search(r'(?m)^(?:data|stringData):', document))
            if kind(document) not in {'Namespace', 'RuntimeClass'}:
                namespace_name = metadata(document)['namespace']
                if metadata(document)['name'] == 'media-to-preview':
                    self.assertEqual(namespace_name, 'vault-chat')
                else:
                    self.assertEqual(namespace_name, 'vault-chat-preview')

    def test_runtime_class_is_explicit_node_api_and_preview_only(self):
        runtime_class = documents(PREVIEW / 'runtime-class.yaml')
        self.assertEqual(len(runtime_class), 1)
        document = runtime_class[0]
        self.assertRegex(document, r'(?m)^apiVersion: node\.k8s\.io/v1$')
        self.assertEqual(kind(document), 'RuntimeClass')
        self.assertEqual(metadata(document), {'name': 'vault-preview'})
        self.assertIn('handler: vault-preview', document)
        self.assertNotIn('namespace:', document)
        self.assertNotIn('runtime-class.yaml', (PREVIEW / 'media-preview-patch.yaml').read_text())
        self.assertIn('runtime-class.yaml',
                      resources_list((PREVIEW / 'kustomization.yaml').read_text()))
        for overlay in ('base', 'data', 'jobs', 'app', 'push', 'edge'):
            text = (ROOT / 'deployments/k8s/vps' / overlay / 'kustomization.yaml').read_text()
            self.assertNotIn('runtime-class', text, overlay)
            self.assertNotIn('RuntimeClass', text, overlay)

    def test_containerd_runtime_template_and_oci_spec(self):
        template = (CONTAINERD / 'config-v3.toml.tmpl').read_text()
        self.assertTrue(template.startswith('{{ template "base" . }}\n'))
        plugin = "[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.'vault-preview']"
        self.assertIn(f'{plugin}\n', template)
        self.assertIn('runtime_type = "io.containerd.runc.v2"', template)
        self.assertIn(
            'base_runtime_spec = "/var/lib/rancher/k3s/agent/etc/containerd/vault-preview-oci.json"',
            template,
        )
        options = "[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.'vault-preview'.options]"
        self.assertIn(f'{options}\n', template)
        self.assertIn('SystemdCgroup = true', template)
        self.assertRegex(template, r'Managed by scripts/vps/cluster-install\.sh')

        spec = json.loads((CONTAINERD / 'vault-preview-oci.json').read_text())
        self.assertEqual(spec['linux']['resources']['pids']['limit'], 16)
        self.assertEqual(spec['linux']['resources']['memory']['swap'], 201326592)

    def test_two_single_replica_workers_and_clusterip_services(self):
        docs = documents(PREVIEW / 'workers.yaml')
        by_kind = {kind(d): [] for d in docs}
        for document in docs:
            by_kind.setdefault(kind(document), []).append(document)
        self.assertEqual(sorted(metadata(d)['name'] for d in by_kind['Service']),
                         ['media-preview-1', 'media-preview-2'])
        self.assertEqual(sorted(metadata(d)['name'] for d in by_kind['Deployment']),
                         ['media-preview-1', 'media-preview-2'])

        for name in ('media-preview-1', 'media-preview-2'):
            service = next(d for d in by_kind['Service'] if metadata(d)['name'] == name)
            deployment = next(d for d in by_kind['Deployment'] if metadata(d)['name'] == name)
            self.assertEqual(metadata(service), {'name': name, 'namespace': 'vault-chat-preview'})
            self.assertEqual(metadata(deployment)['namespace'], 'vault-chat-preview')
            self.assertIn('type: ClusterIP', service)
            self.assertIn(f'selector: {{app: {name}}}', service)
            self.assertIn('ports:\n  - {name: grpc, port: 50054, targetPort: 50054, protocol: TCP}',
                          service)
            for forbidden in ('nodePort', 'externalIPs', 'loadBalancerIP', 'hostPort'):
                self.assertNotIn(forbidden, service)
            self.assertNotIn('clusterIP: None', service)

            self.assertIn('replicas: 1', deployment)
            self.assertIn('strategy: {type: Recreate}', deployment)
            self.assertIn(f'selector: {{matchLabels: {{app: {name}}}}}', deployment)
            self.assertIn(f'template:\n    metadata: {{labels: {{app: {name}}}}}', deployment)
            self.assertIn('runtimeClassName: vault-preview', deployment)
            self.assertIn('terminationGracePeriodSeconds: 15', deployment)
            self.assertIn('automountServiceAccountToken: false', deployment)
            self.assertIn('enableServiceLinks: false', deployment)
            self.assertIn(f'- name: {name}\n        image: vault-chat/preview:PREVIEW_RELEASE',
                          deployment)
            self.assertIn('imagePullPolicy: Never', deployment)
            for forbidden in ('hostNetwork', 'hostPID', 'hostIPC', 'hostPath', 'hostPort',
                              'privileged', 'hostPort'):
                self.assertNotIn(forbidden, deployment)
            self.assertIsNone(re.search(r'(?m)^        (?:command|args):', deployment))

    def test_worker_env_probes_security_and_resource_budgets(self):
        for deployment in documents(PREVIEW / 'workers.yaml'):
            if kind(deployment) != 'Deployment':
                continue
            env = {
                name: scalar(value)
                for name, value in re.findall(
                    r'(?m)^\s*-\s*\{name:\s*([A-Z0-9_]+),\s*value:\s*(.*?)\}\s*$',
                    deployment,
                )
            }
            self.assertEqual(env, {
                'PREVIEW_DECODER_PATH': '/usr/local/bin/preview-decoder',
                'PREVIEW_GRPC_ADDR': ':50054',
                'PREVIEW_METRICS_ADDR': '',
                'RPC_TLS_MODE': 'mtls',
                'RPC_TLS_SERVICE': 'preview',
                'RPC_TLS_DIR': '/run/secrets/rpc',
            })
            self.assertNotIn('valueFrom', deployment)
            self.assertNotIn('secretKeyRef', deployment)
            probe = 'exec: {command: [/usr/local/bin/service, -health, "127.0.0.1:50054"]}'
            self.assertEqual(deployment.count(probe), 2)
            self.assertIn('readinessProbe:', deployment)
            self.assertIn('livenessProbe:', deployment)
            self.assertIn('containerPort: 50054', deployment)
            self.assertIn('requests: {cpu: 100m, memory: 64Mi}', deployment)
            self.assertIn('limits: {cpu: "1", memory: 192Mi}', deployment)

            for required in (
                'runAsNonRoot: true',
                'runAsUser: 65532',
                'runAsGroup: 65532',
                'fsGroup: 65532',
                'seccompProfile: {type: RuntimeDefault}',
                'allowPrivilegeEscalation: false',
                'readOnlyRootFilesystem: true',
                'capabilities: {drop: [ALL]}',
            ):
                self.assertIn(required, deployment)
            self.assertNotIn('capabilities: {drop: [ALL], add:', deployment)

    def test_only_rpc_preview_secret_reference_is_mounted(self):
        for deployment in documents(PREVIEW / 'workers.yaml'):
            if kind(deployment) != 'Deployment':
                continue
            self.assertEqual(
                re.findall(r'(?m)^\s+secretName:\s*(\S+)$', deployment),
                ['rpc-preview'],
            )
            self.assertIn('defaultMode: 0440', deployment)
            self.assertEqual(
                re.findall(r'-\s*\{key:\s*([^,]+),\s*path:\s*([^}]+)\}', deployment),
                [('ca.pem', 'ca.pem'), ('tls.crt', 'tls.crt'), ('tls.key', 'tls.key')],
            )
            self.assertIn('- {name: rpc, mountPath: /run/secrets/rpc, readOnly: true}',
                          deployment)
            volumes = deployment.split('      volumes:\n', 1)[1]
            self.assertEqual(re.findall(r'(?m)^\s*-\s*name:\s*(\S+)\s*$', volumes), ['rpc'])
            for forbidden in ('configMap:', 'emptyDir:', 'persistentVolumeClaim:',
                              'hostPath:', 'imagePullSecrets'):
                self.assertNotIn(forbidden, deployment)

    def test_policies_are_split_direction_and_exact(self):
        policies = {}
        for document in preview_resources():
            if kind(document) == 'NetworkPolicy':
                meta = metadata(document)
                policies[(meta['namespace'], meta['name'])] = document
        self.assertEqual(set(policies), {
            ('vault-chat-preview', 'default-deny-ingress'),
            ('vault-chat-preview', 'default-deny-egress'),
            ('vault-chat-preview', 'preview-from-media'),
            ('vault-chat', 'media-to-preview'),
        })
        item = policies
        ingress_deny = item[('vault-chat-preview', 'default-deny-ingress')]
        self.assertIn('podSelector: {}', ingress_deny)
        self.assertIn('policyTypes: [Ingress]', ingress_deny)
        self.assertIsNone(re.search(r'(?m)^\s*(ingress|egress):', ingress_deny))

        egress_deny = item[('vault-chat-preview', 'default-deny-egress')]
        self.assertIn('podSelector: {}', egress_deny)
        self.assertIn('policyTypes: [Egress]', egress_deny)
        self.assertIsNone(re.search(r'(?m)^\s*(ingress|egress):', egress_deny))

        allow = item[('vault-chat-preview', 'preview-from-media')]
        self.assertIn('policyTypes: [Ingress]', allow)
        self.assertIsNone(re.search(r'(?m)^\s*egress:', allow))
        self.assertIn(
            'matchExpressions:\n    - {key: app, operator: In, values: '
            '[media-preview-1, media-preview-2]}',
            allow,
        )
        self.assertEqual(allow.count('namespaceSelector:'), 1)
        self.assertEqual(allow.count('podSelector:'), 2)
        self.assertIn('namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: vault-chat}}',
                      allow)
        self.assertIn('podSelector: {matchLabels: {app: media}}', allow)
        self.assertIn('ports: [{port: 50054, protocol: TCP}]', allow)
        self.assertEqual(allow.count('ports:'), 1)

        media = item[('vault-chat', 'media-to-preview')]
        self.assertIn('podSelector: {matchLabels: {app: media}}', media)
        self.assertIn('policyTypes: [Egress]', media)
        self.assertIsNone(re.search(r'(?m)^\s*ingress:', media))
        self.assertIn(
            'namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: vault-chat-preview}}',
            media,
        )
        self.assertIn(
            'matchExpressions:\n        - {key: app, operator: In, values: '
            '[media-preview-1, media-preview-2]}',
            media,
        )
        self.assertIn('ports: [{port: 50054, protocol: TCP}]', media)
        self.assertEqual(media.count('ports:'), 1)
        for policy in policies.values():
            self.assertNotIn('0.0.0.0/0', policy)
            self.assertNotIn('policyTypes: [Ingress, Egress]', policy)

    def test_media_patch_uses_only_fqdn_and_is_not_automatic(self):
        patch = (PREVIEW / 'media-preview-patch.yaml').read_text()
        self.assertEqual(kind(patch), 'Deployment')
        self.assertEqual(metadata(patch), {'name': 'media', 'namespace': 'vault-chat'})
        self.assertIn('MEDIA_PREVIEW_GRPC_ADDRS', patch)
        expected = (
            'passthrough:///media-preview-1.vault-chat-preview.svc.cluster.local:50054,'
            'passthrough:///media-preview-2.vault-chat-preview.svc.cluster.local:50054'
        )
        self.assertIn(expected, patch)
        self.assertIsNone(re.search(r'passthrough:///media-preview-[12]:50054', patch))
        self.assertNotIn('media-preview-patch.yaml',
                         resources_list((PREVIEW / 'kustomization.yaml').read_text()))
        for overlay in ('base', 'data', 'jobs', 'app', 'push', 'edge'):
            text = (ROOT / 'deployments/k8s/vps' / overlay / 'kustomization.yaml').read_text()
            self.assertNotIn('media-preview', text, overlay)

    def test_documentation_is_honest_about_opt_in_and_runtime_gates(self):
        flat = ' '.join(DOC.read_text().split())
        for required in (
            'explicit opt-in',
            'PREVIEW_IMAGE_TAG',
            'PREVIEW_MEDIA_ENABLED',
            'vault-chat-preview',
            'PREVIEW_RELEASE',
            'imagePullPolicy: Never',
            'v0.6.1',
            'two healthy',
            'runtimeClassName: vault-preview',
            'pids.max<=16',
            'swap.max=0',
            'pids.max=16',
            'memory.max=201326592',
            'memory.swap.max=0',
            'config-v3.toml.tmpl',
            'io.containerd.cri.v1.runtime',
            'io.containerd.runc.v2',
            'SystemdCgroup = true',
            'linux.resources.pids.limit = 16',
            'linux.resources.memory.swap = 201326592',
            '/usr/local/bin/k3s ctr oci spec',
            'cgroup v2',
            'fail-swap-on=false',
            'NoSwap',
            '512 MiB',
            'isolated Ubuntu K3s v1.36.8 / containerd v3',
            'unmanaged',
            'refuses running preview workers',
            'PID isolation must never be omitted',
            'global kubelet limit',
            'media-preview-1.vault-chat-preview.svc.cluster.local:50054',
            'not applied automatically',
            'Production cutover still requires fresh backup',
        ):
            self.assertIn(required, flat)


if __name__ == '__main__':
    unittest.main()
