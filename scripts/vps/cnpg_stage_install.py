"""Install ONLY a fresh, staged CloudNativePG profile beside the serving stack.

The caller supplies the exact reviewed official operator bytes, an explicit
stage-only profile, the authenticated kubectl callable, and a DataMigration
whose original serving topology was observed under the operation lock.
No action occurs on import. Do not retry a partially staged installation or
delete resources automatically. No legacy database or application is stopped
here; no marker is written, and NATS/SIEM remain unchanged.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from scripts.vps import (
    cnpg_activation as activation, cnpg_activation_data as data,
    cnpg_active_profile as active, cnpg_four_profile as profiles,
    cnpg_metrics as metrics, cnpg_network_profile as network, cnpg_runtime as runtime,
)

OPERATOR_YAML_SHA256 = '8c21ba315125dc9b32f7c7e91dd25afd417b13865d5d4b1fd924b3387a404520'
OPERATOR_YAML_BYTES = 1341200
OPERATOR_TAG = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0'
OPERATOR_IMAGE = OPERATOR_TAG + '@sha256:4bdeaa816d16a2f762505ed08420ce4d91c63cf1f8713c487661d7be58c757b6'
POSTGRES_IMAGE = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:4a5bc5881c0209e5c005a94947eb0e5c47f9850a9082cfd0290d71414486d38e'
NAMESPACE = profiles.APP_NAMESPACE
DOMAINS = profiles.domain_profiles()


class StageInstallError(RuntimeError):
    """Sanitized stage failure; never exposes Secret values."""


def fail(message):
    raise StageInstallError(message)


def pinned_operator_yaml(raw: bytes, profile: active.CnpgActiveProfile) -> str:
    if (not isinstance(profile, active.CnpgActiveProfile) or not profile.stage_only
            or profile.operator_image != OPERATOR_IMAGE or profile.postgres_image != POSTGRES_IMAGE):
        fail('profile differs from the accepted exact CNPG image references')
    if not isinstance(raw, bytes) or len(raw) != OPERATOR_YAML_BYTES or hashlib.sha256(raw).hexdigest() != OPERATOR_YAML_SHA256:
        fail('operator manifest differs from the verified official artifact')
    try:
        text = raw.decode('utf-8')
    except UnicodeError:
        fail('operator artifact must be UTF-8')
    if text.count(OPERATOR_TAG) != 2 or text.count('image: ' + OPERATOR_TAG) != 1 or text.count('value: ' + OPERATOR_TAG) != 1:
        fail('operator image references are not the reviewed two locations')
    # The reviewed upstream manifest uses Always, which needs registry access
    # even with the locally verified immutable digest. IfNotPresent permits
    # air-gapped recovery and still pulls the exact digest when absent.
    old_line = 'image: ' + OPERATOR_TAG + '\n        imagePullPolicy: Always'
    new_line = 'image: ' + OPERATOR_IMAGE + '\n        imagePullPolicy: IfNotPresent'
    if text.count(old_line) != 1:
        fail('operator pull policy is not the reviewed manifest location')
    return text.replace(old_line, new_line).replace('value: ' + OPERATOR_TAG, 'value: ' + OPERATOR_IMAGE)


def domain_secret_objects(domain, old):
    """Copy the exact existing DB owner/runtime password fields; no disk/logs."""
    try:
        meta = old['metadata']; values = old['data']
        if (old.get('kind') != 'Secret' or meta['namespace'] != NAMESPACE
                or meta['name'] != domain.domain + '-db'):
            fail('old database Secret identity differs')
        encoded = [values['owner-password'], values['runtime-password']]
        decoded = [base64.b64decode(value, validate=True) for value in encoded]
        if any(len(value) < 16 or len(value) > 1024 for value in decoded) or decoded[0] == decoded[1]:
            fail('database owner/runtime credentials are unsuitable or identical')
    except (KeyError, ValueError, TypeError, AttributeError):
        fail('old database Secret is missing required password fields')
    result = []
    for name, role, password in zip((domain.owner_secret_name, domain.runtime_secret_name),
                                   (domain.owner, domain.runtime), encoded, strict=True):
        result.append({'apiVersion': 'v1', 'kind': 'Secret',
            'metadata': {'name': name, 'namespace': domain.namespace,
                         'labels': {'cnpg.io/reload': 'true'}},
            'type': 'kubernetes.io/basic-auth',
            'data': {'username': base64.b64encode(role.encode()).decode(), 'password': password}})
    return result


class StageInstaller:
    def __init__(self, *, profile, operator_yaml, migration: data.DataMigration, kubectl):
        self.profile = profile
        self.operator_yaml = pinned_operator_yaml(operator_yaml, profile)
        if not isinstance(migration, data.DataMigration) or migration.profile != profile:
            fail('stage must be tied to the captured old topology')
        self.migration, self.kubectl = migration, kubectl

    def k(self, *args, namespace=None, **kw):
        try:
            return self.kubectl(*args, namespace=namespace, capture=True, **kw)
        except Exception:
            # In particular, never repeat kubectl stderr for Secret input.
            fail('staged CNPG Kubernetes operation failed')

    def get(self, *args, namespace=None):
        try:
            obj = json.loads(self.k('get', *args, '-o', 'json', namespace=namespace))
        except (ValueError, TypeError):
            fail('invalid Kubernetes observation')
        if not isinstance(obj, dict):
            fail('invalid Kubernetes object')
        return obj

    def create(self, obj):
        self.k('create', '-f', '-', stdin=json.dumps(obj, separators=(',', ':')), timeout=120)

    def preflight(self):
        self.migration.wait_ready_sources()
        return self._preflight_common()

    def _preflight_common(self):
        namespaces = {item['metadata']['name'] for item in self.get('namespaces')['items']}
        if (network.OPERATOR_NAMESPACE in namespaces or any(n.startswith('vault-cnpg-') or n.startswith('vault-patroni-') for n in namespaces)):
            fail('CNPG or Patroni staging already exists; no automatic replay')
        crds = self.get('crd')['items']
        if any(x['metadata']['name'].endswith('.postgresql.cnpg.io') for x in crds):
            fail('CNPG CRDs already exist; refuse implicit adoption')
        # Existing runtime helper checks standalone NATS and no SIEM.
        runtime._validate_nats_and_siem(self.kubectl)
        plan = network.build_manifests_from_cluster_observations(
            nodes=self.get('nodes'),
            service=self.get('service', 'kubernetes', namespace='default'),
            endpoints=self.get('endpoints', 'kubernetes', namespace='default'),
            endpoint_slices=self.get('endpointslices', '-l', 'kubernetes.io/service-name=kubernetes', namespace='default'),
        )
        return plan

    def _sql(self, d, pod, query):
        return self.k('exec', pod, '-c', 'postgres', '--', 'psql', '-XAt',
            '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', d.database,
            '-c', query, namespace=d.namespace, timeout=60).strip()

    def _primary_ready(self, d):
        obj = self.get('cluster', d.base, namespace=d.namespace)
        if obj['status'].get('readyInstances') != 3:
            return None
        name = obj['status'].get('currentPrimary')
        if not isinstance(name, str) or not name.startswith(d.base + '-'):
            return None
        query = """SELECT (NOT pg_is_in_recovery()) AND
            (SELECT count(*) FROM pg_stat_replication WHERE state='streaming')=2 AND
            (SELECT count(*) FROM pg_stat_replication WHERE sync_state IN ('sync','quorum'))>=1 AND
            (SELECT count(*) FROM pg_stat_replication r JOIN pg_stat_ssl s USING(pid) WHERE r.state='streaming' AND s.ssl)=2;"""
        return name if self._sql(d, name, query) == 't' else None

    def _copy_ca(self, d):
        # jsonpath returns only the public certificate, not the Secret private key.
        encoded = self.k('get', 'secret', d.base + '-ca',
                         '-o', r'jsonpath={.data.ca\.crt}', namespace=d.namespace).strip()
        try:
            pem = base64.b64decode(encoded, validate=True).decode('ascii')
        except (ValueError, UnicodeError):
            fail('operator public CA certificate is invalid')
        name = d.domain + runtime.CA_CONFIGMAP_SUFFIX
        obj = {'apiVersion': 'v1', 'kind': 'ConfigMap',
               'metadata': {'name': name, 'namespace': NAMESPACE},
               'data': {'ca.crt': pem}}
        runtime._validated_verified_ca_configmap(obj, name, 'staged public CA')
        self.create(obj)

    def stage(self, *, operation_id, profile):
        if profile != self.profile or operation_id != self.migration.operation_id:
            fail('different staging operation or profile')
        network_plan = self.preflight()
        self._install(network_plan)
        self.migration.wait_ready_sources()
        return activation.OperatorReceipt(operation_id=operation_id,
            postgres_image=self.profile.postgres_image, operator_image=self.profile.operator_image,
            serving_app='untouched', strict_sync='verified', instances=3)

    def _install(self, network_plan):
        # Pins are substituted before the initial server-side apply. No unpinned
        # operator is started, no force-conflicts and no adoption of old CRDs.
        self.k('apply', '--server-side', '-f', '-', stdin=self.operator_yaml, timeout=300)
        self.k('wait', '--for=condition=Established', 'crd/clusters.postgresql.cnpg.io',
               '--timeout=180s', timeout=200)
        self.k('rollout', 'status', 'deployment/cnpg-controller-manager',
               '--timeout=300s', namespace=network.OPERATOR_NAMESPACE, timeout=320)
        runtime._validate_operator(self.get('deployment', 'cnpg-controller-manager',
                                            namespace=network.OPERATOR_NAMESPACE), self.profile)
        plan = metrics.build_monitored_manifests(profiles.build_manifests(self.profile.postgres_image))
        for obj in plan['items']:
            if obj['kind'] == 'Namespace':
                self.create(obj)
        for d in DOMAINS:
            old = self.get('secret', d.domain + '-db', namespace=NAMESPACE)
            for credential in domain_secret_objects(d, old):
                self.create(credential)
            del old, credential
        for obj in plan['items']:
            if obj['kind'] in ('Service', 'ConfigMap'):
                self.create(obj)
        for obj in [network_plan, network.build_app_egress(), network.build_monitor_egress()]:
            self.create(obj)
        for obj in plan['items']:
            if obj['kind'] == 'Cluster':
                self.create(obj)
        # Admission and bootstrap can be slow on two CPUs. Bounded wait only;
        # never re-create a partially initialized Cluster or retry an apply.
        expected = runtime._expected_cluster_sources(self.profile.postgres_image)
        for d in DOMAINS:
            def ready_primary():
                try:
                    return self._primary_ready(d)
                except StageInstallError:
                    return None
            lead = data.wait_until(ready_primary, d.domain + ' strict-sync primary', timeout=480)
            if self._sql(d, lead, """SELECT count(*) FROM information_schema.tables WHERE table_type='BASE TABLE' AND table_schema NOT IN ('pg_catalog','information_schema');""") != '0':
                fail('CNPG target is not fresh')
            # Roles are fixed literals from the reviewed per-domain mapping.
            query = f"""SELECT count(*) FROM pg_roles WHERE rolname IN ('{d.owner}','{d.runtime}') AND rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole;"""
            if self._sql(d, lead, query) != '2':
                fail('domain owner/runtime roles are not the reviewed identities')
            self._copy_ca(d)
            runtime._validate_domain_runtime(d, self.profile,
                self.get('cluster', d.base, namespace=d.namespace), expected[d.base], kubectl=self.kubectl)


class FreshRestoreStageInstaller(StageInstaller):
    """Separate fresh-host route: no old deployment exists to adopt or stop."""

    def __init__(self, *, profile, operator_yaml, kubectl):
        self.profile = profile
        self.operator_yaml = pinned_operator_yaml(operator_yaml, profile)
        self.kubectl = kubectl

    def preflight(self):
        # The caller performs full fresh-host validation BEFORE restoring
        # configuration. Only base namespace and Secret objects may exist now.
        for kind in ('deployments', 'statefulsets', 'pods', 'pvc'):
            if self.get(kind, namespace=NAMESPACE)['items']:
                fail('fresh recovery target already has application workload or storage')
        if self.get('pv')['items']:
            fail('fresh recovery target already has persistent volumes')
        return self._preflight_common()

    def stage(self):
        plan = self.preflight()
        # The monitor egress policy is namespaced. On a genuinely fresh host
        # only base/app namespaces exist; create its namespace explicitly
        # before installing the policy. No monitor Deployment or PV is started.
        if self.k('get', 'namespace', network.MONITOR_NAMESPACE, '--ignore-not-found', '-o', 'name').strip():
            fail('fresh recovery monitoring namespace already exists')
        self.create({'apiVersion':'v1','kind':'Namespace','metadata':{'name':network.MONITOR_NAMESPACE}})
        self._install(plan)
        return {'fresh_cnpg_clusters': 4, 'members': 12, 'strict_sync': True}
