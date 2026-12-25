"""Source checks for the unactivated single-VPS NATS HA push overlay."""
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
OVERLAY = ROOT / 'deployments/k8s/vps/push-ha'
spec = importlib.util.spec_from_file_location(
    'nats_route_certs', ROOT / 'scripts/vps/nats_route_certs.py')
certs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(certs)


def documents(text):
    return [doc for doc in re.split(r'(?m)^---\s*$', text) if doc.strip()]


def named(text, kind, name):
    for doc in documents(text):
        if re.search(rf'(?m)^kind: {kind}$', doc) and re.search(
                rf'(?m)^metadata: \{{name: {re.escape(name)}\}}$|'
                rf'^  name: {re.escape(name)}$', doc):
            return doc
    raise AssertionError(f'{kind} {name} not found')


class PushHaOverlay(unittest.TestCase):
    def setUp(self):
        self.kustomization = (OVERLAY / 'kustomization.yaml').read_text()
        self.nats = (OVERLAY / 'nats.yaml').read_text()
        self.policies = (OVERLAY / 'network-policies.yaml').read_text()
        self.config = (OVERLAY / 'nats-ha.conf').read_text()
        self.shared_config = (ROOT / 'deployments/nats/nats.conf').read_text()
        self.all_text = '\n'.join(
            path.read_text() for path in OVERLAY.iterdir() if path.is_file())

    def test_kustomization_reuses_app_push_patches_and_sets_replicas_three(self):
        self.assertIn('namespace: vault-chat', self.kustomization)
        self.assertIn('resources:\n- ../app\n- nats.yaml\n- network-policies.yaml',
                      self.kustomization)
        self.assertIn('files:\n  - nats-ha.conf\n  - ../../../nats/nats.conf',
                      self.kustomization)
        self.assertIn('- path: ../push/auth.yaml', self.kustomization)
        self.assertIn('- path: ../push/chat.yaml', self.kustomization)
        self.assertRegex(self.kustomization,
                         r'value: \{name: AUTH_PUSH_NATS_REPLICAS, value: "3"\}')
        self.assertNotIn('- ../push\n', self.kustomization)
        self.assertNotIn('name: nats\n  files:', self.kustomization)

    def test_shared_config_keeps_client_acl_and_unique_names_override_server_name(self):
        self.assertIn('server_name: vault-nats', self.shared_config)
        self.assertIn('verify_and_map: true', self.shared_config)
        self.assertIn('user: "spiffe://vault-chat/service/chat"', self.shared_config)
        self.assertIn('user: "spiffe://vault-chat/service/auth"', self.shared_config)
        self.assertIn('include "./nats.conf"', self.config)
        self.assertNotRegex(self.config, r'(?m)^\s*server_name\s*:')
        self.assertNotIn('authorization {', self.config)
        self.assertIn('client_advertise: $NATS_CLIENT_ADVERTISE', self.config)
        self.assertIn('advertise: $NATS_ROUTE_ADVERTISE', self.config)
        self.assertIn('pool_size: 1', self.config)
        self.assertIn('cert_file: /run/secrets/routes/tls.crt', self.config)
        self.assertIn('key_file: /run/secrets/routes/tls.key', self.config)
        self.assertIn('ca_file: /run/secrets/routes/ca.pem', self.config)
        self.assertIn('min_version: "1.3"', self.config)
        self.assertIn('verify_cert_and_check_known_urls: true', self.config)
        for broker in certs.BROKERS:
            fqdn = certs.ROUTE_SANS[broker]
            self.assertIn(f'nats-route://{fqdn}:6222', self.config)

    def test_three_distinct_brokers_use_pinned_images_private_dns_and_retain_volumes(self):
        set_names = []
        for broker in certs.BROKERS:
            suffix = broker.rsplit('-', 1)[-1]
            doc = named(self.nats, 'StatefulSet', broker)
            set_names.append(broker)
            self.assertIn('replicas: 1', doc)
            self.assertIn('serviceName: nats-ha-peer', doc)
            self.assertIn(f'matchLabels: {{app: nats, broker: nats-ha, peer: {broker}}}', doc)
            self.assertIn(f'labels: {{app: nats, broker: nats-ha, peer: {broker}}}', doc)
            self.assertEqual(doc.count('image: nats:2.15.3-alpine@sha256:'
                                       '558394a23dd3c36f2d3a64b51865fd09908010e80a542cea5e75c2af543ed62a'), 1)
            self.assertEqual(doc.count('image: natsio/prometheus-nats-exporter:0.20.2@sha256:'
                                       'c623b608e148e31e1c1c878673a197f1828e58ce90de4f01d22f1baa84c8fee9'), 1)
            self.assertIn('args: [-c, /etc/nats/nats-ha.conf, --name, "$(POD_NAME)"]', doc)
            self.assertIn('name: POD_NAME', doc)
            self.assertIn('fieldRef: {fieldPath: metadata.name}', doc)
            self.assertIn(f'value: "$(POD_NAME).nats-ha-peer.vault-chat.svc.cluster.local:4222"', doc)
            self.assertIn(f'value: "$(POD_NAME).nats-ha-peer.vault-chat.svc.cluster.local:6222"', doc)
            self.assertIn('{name: client, containerPort: 4222, protocol: TCP}', doc)
            self.assertIn('{name: route, containerPort: 6222, protocol: TCP}', doc)
            self.assertIn('{name: metrics, containerPort: 7777, protocol: TCP}', doc)
            self.assertIn('{name: rpc, secret: {secretName: rpc-nats, defaultMode: 0440}}', doc)
            self.assertIn(f'{{name: routes, secret: {{secretName: route-{broker}, defaultMode: 0440}}}}', doc)
            self.assertIn('{name: rpc, mountPath: /run/secrets/nats, readOnly: true}', doc)
            self.assertIn('{name: routes, mountPath: /run/secrets/routes, readOnly: true}', doc)
            self.assertIn('{name: config, configMap: {name: nats-ha-config}}', doc)
            self.assertIn('storageClassName: vault-retain', doc)
            self.assertIn('accessModes: [ReadWriteOnce]', doc)
            self.assertIn('resources: {requests: {storage: 1Gi}}', doc)
            self.assertIn('preferredDuringSchedulingIgnoredDuringExecution:', doc)
            self.assertNotIn('requiredDuringSchedulingIgnoredDuringExecution:', doc)
            self.assertEqual(doc.count('automountServiceAccountToken: false'), 1)
            self.assertEqual(doc.count('enableServiceLinks: false'), 1)
            self.assertEqual(doc.count('runAsNonRoot: true'), 1)
            self.assertEqual(doc.count('seccompProfile: {type: RuntimeDefault}'), 1)
            self.assertEqual(doc.count('readOnlyRootFilesystem: true'), 2)
            self.assertEqual(doc.count('allowPrivilegeEscalation: false'), 2)
            self.assertEqual(doc.count('capabilities: {drop: [ALL]}'), 2)
            self.assertEqual(doc.count('mountPath: /data'), 1)
            for name, secret in (('a', 'route-nats-ha-a'), ('b', 'route-nats-ha-b'),
                                 ('c', 'route-nats-ha-c')):
                if name != suffix:
                    self.assertNotIn(f'secretName: {secret}', doc)
            limits = re.findall(r'limits: \{cpu: (\d+)m, memory: (\d+)Mi\}', doc)
            requests = re.findall(r'requests: \{cpu: (\d+)m, memory: (\d+)Mi\}', doc)
            self.assertEqual(len(limits), 2)
            self.assertEqual(len(requests), 2)
        self.assertEqual(set_names, list(certs.BROKERS))
        all_limits = re.findall(r'limits: \{cpu: (\d+)m, memory: (\d+)Mi\}', self.nats)
        self.assertEqual(len(all_limits), 6)
        self.assertLessEqual(sum(int(cpu) for cpu, _ in all_limits), 1200)
        self.assertLessEqual(sum(int(memory) for _, memory in all_limits), 1024)

    def test_private_services_and_least_access_policies(self):
        nats_service = named(self.nats, 'Service', 'nats')
        self.assertIn('type: ClusterIP', nats_service)
        self.assertIn('selector: {app: nats, broker: nats-ha}', nats_service)
        self.assertIn('ports: [{name: client, port: 4222, targetPort: client, protocol: TCP}]',
                      nats_service)
        peer_service = named(self.nats, 'Service', 'nats-ha-peer')
        self.assertIn('clusterIP: None', peer_service)
        self.assertIn('publishNotReadyAddresses: true', peer_service)
        self.assertIn('selector: {app: nats, broker: nats-ha}', peer_service)
        self.assertIn('{name: client, port: 4222, targetPort: client, protocol: TCP}',
                      peer_service)
        self.assertIn('{name: route, port: 6222, targetPort: route, protocol: TCP}',
                      peer_service)
        metrics_service = named(self.nats, 'Service', 'nats-ha-metrics')
        self.assertIn('type: ClusterIP', metrics_service)
        self.assertIn('clusterIP: None', metrics_service)
        self.assertIn('selector: {app: nats, broker: nats-ha}', metrics_service)
        self.assertIn('ports: [{name: metrics, port: 7777, targetPort: metrics, protocol: TCP}]',
                      metrics_service)

        ingress = named(self.policies, 'NetworkPolicy', 'nats-ha-route-ingress')
        self.assertIn('podSelector: {matchLabels: {app: nats, broker: nats-ha}}', ingress)
        self.assertIn('policyTypes: [Ingress]', ingress)
        self.assertNotIn('egress:', ingress)
        self.assertIn('from: [{podSelector: {matchLabels: {app: nats, broker: nats-ha}}}]', ingress)
        self.assertIn('ports: [{port: 6222, protocol: TCP}]', ingress)

        egress = named(self.policies, 'NetworkPolicy', 'nats-ha-route-egress')
        self.assertIn('podSelector: {matchLabels: {app: nats, broker: nats-ha}}', egress)
        self.assertIn('policyTypes: [Egress]', egress)
        self.assertNotIn('ingress:', egress)
        self.assertIn('to: [{podSelector: {matchLabels: {app: nats, broker: nats-ha}}}]', egress)
        self.assertIn('ports: [{port: 6222, protocol: TCP}]', egress)

        metrics = named(self.policies, 'NetworkPolicy', 'nats-ha-metrics')
        self.assertIn('podSelector: {matchLabels: {app: nats, broker: nats-ha}}', metrics)
        self.assertIn('policyTypes: [Ingress]', metrics)
        self.assertNotIn('egress:', metrics)
        self.assertIn('namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: '
                      'vault-chat-monitoring}}', metrics)
        self.assertIn('podSelector: {matchLabels: {app: monitoring}}', metrics)
        self.assertIn('ports: [{port: 7777}]', metrics)

        for forbidden in ('nodePort', 'NodePort', 'LoadBalancer', 'externalIPs',
                          'hostPort', 'hostNetwork', 'hostPath', 'privileged: true'):
            self.assertNotIn(forbidden, self.all_text)

    def test_route_helper_names_match_overlay_and_docs_guard_activation(self):
        self.assertEqual(certs.NAMESPACE, 'vault-chat')
        self.assertEqual(certs.BROKERS, ('nats-ha-a', 'nats-ha-b', 'nats-ha-c'))
        for broker in certs.BROKERS:
            fqdn = f'{broker}-0.nats-ha-peer.vault-chat.svc.cluster.local'
            self.assertEqual(certs.ROUTE_SANS[broker], fqdn)
            self.assertIn(fqdn, self.config)
            self.assertIn(f'secretName: route-{broker}', self.nats)
        docs = (ROOT / 'docs/nats-ha-vps.md').read_text().lower()
        for phrase in ('unactivated', 'not physical ha', 'activation guard',
                       'pending push signals', 'rollback', 'existing standalone pvc',
                       'combined cpu, memory, disk', 'kubernetes acceptance',
                       'not be treated as production-ready'):
            self.assertIn(phrase, docs)


if __name__ == '__main__':
    unittest.main()
