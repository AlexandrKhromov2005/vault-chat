"""Source-only unactivated CloudNativePG application/database TLS adapter.

This pure module reads no files, environment variables, credentials or
certificates, performs no I/O, invokes no cluster or network API and renders no
Secrets or private keys.  It accepts only the exact reviewed four-domain
application Deployments and migration Jobs, then returns narrow staged
StrategicMerge patches, preprovisioned migration Job copies, pending public-CA
ConfigMap metadata and the separate application egress from
``scripts/vps/cnpg_network_profile.py``.  Existing standalone resources and the
Patroni fallback are not changed, and nothing is applied or activated here.

The database URL is fixed to the exact CNPG primary FQDN with
``sslmode=verify-full&sslrootcert=/etc/vault-db-ca/ca.crt``; there is
no downgrade, extra query parameter or extra trust bundle.  Each workload
mounts only the domain public CA ConfigMap ``<domain>-cnpg-db-ca`` key
``ca.crt`` read-only at ``/etc/vault-db-ca``.  The ConfigMap contents are not
rendered or copied by this module: copying the verified public domain CA,
validating it and the CNPG server certificate chain/hostname, lifecycle and
rotation, and installation remain explicit pending operator work.  No private
key, Secret data or activation is produced.  Live OTP/epgsql and PGX TLS
acceptance (correct CA, wrong CA, wrong hostname, plaintext refusal) remains
pending separate evidence.
"""
from __future__ import annotations

import copy
from collections.abc import Sequence
import re
from typing import Any

from scripts.vps import cnpg_four_profile as profiles
from scripts.vps import cnpg_network_profile as network

CA_CONFIGMAP_SUFFIX = '-cnpg-db-ca'
CA_KEY = 'ca.crt'
CA_MOUNT_PATH = '/etc/vault-db-ca'
CA_CERT_PATH = '/etc/vault-db-ca/ca.crt'
CA_VOLUME_NAME = 'vault-db-ca'
TLS_QUERY = 'sslmode=verify-full&sslrootcert=/etc/vault-db-ca/ca.crt'
DRAFT_STATUS = 'source-only unactivated CNPG application TLS draft; not safe to deploy standalone'
ACTIVATION_PERFORMED = False
PENDING_ACCEPTANCE = (
    'CA public certificate copy into per-domain ConfigMap',
    'CA certificate validation against CNPG server chain and hostname',
    'CA lifecycle and rotation review',
    'ConfigMap and staged workload installation',
    'actual CNPG TLS runtime acceptance',
)
CA_LIFECYCLE = (
    'copy the verified domain public CA certificate into <domain>-cnpg-db-ca key ca.crt only in a reviewed operator step',
    'validate CA validity/constraints and the CNPG server certificate chain and exact primary_fqdn before installation',
    'rotate the CA ConfigMap and CNPG server certificate together in a reviewed rotation lifecycle without trusting an extra bundle or downgrading sslmode',
    'install ConfigMaps and apply these staged workload patches/jobs only separately; this module performs no activation',
)

_CA_LIKE_NAME = re.compile(
    r'(^|[-_.])(ca|cert|certs|certificate|rootcert|trust|truststore)([-_.]|$)',
    re.IGNORECASE,
)
_CREDENTIAL_ENV_NAMES = frozenset({
    'OWNER_PASSWORD',
    'RUNTIME_DB_PASSWORD',
    'MIGRATION_RUNTIME_PASSWORD',
    'CALLS_RUNTIME_DB_PASSWORD',
    'DB_PASSWORD',
    'DATABASE_PASSWORD',
})


class CnpgAppProfileError(ValueError):
    """Explicit input or fixed domain mapping is invalid; never echoes secrets."""


CNPGAppProfileError = CnpgAppProfileError


def _lookup(items: Any, kind: str, name: str) -> dict:
    if isinstance(items, (str, bytes, bytearray)) or not isinstance(items, Sequence) or len(items) > 128:
        raise CnpgAppProfileError('bounded reviewed manifest sequence required')
    if any(not isinstance(item, dict) for item in items):
        raise CnpgAppProfileError('invalid manifest object')
    if any(not isinstance(item.get('metadata'), dict) for item in items):
        raise CnpgAppProfileError('invalid manifest object')
    matches = [item for item in items if item.get('kind') == kind and item['metadata'].get('name') == name]
    if len(matches) != 1:
        raise CnpgAppProfileError(f'expected exactly one {kind}/{name}')
    obj = matches[0]
    version = 'apps/v1' if kind == 'Deployment' else 'batch/v1'
    if obj.get('apiVersion') != version or obj['metadata'].get('namespace') != profiles.APP_NAMESPACE:
        raise CnpgAppProfileError('workload kind or namespace mismatch')
    return obj


def _container(item: dict, expected: str) -> dict:
    try:
        template = item['spec']['template']
        spec = template['spec']
        container, = spec['containers']
        if (template['metadata']['labels']['app'] != expected or container['name'] != expected
                or spec.get('automountServiceAccountToken') is not False
                or 'envFrom' in container or 'initContainers' in spec):
            raise ValueError
        env = container['env']
        if (not isinstance(env, list) or len(env) > 128
                or any(not isinstance(x, dict) or not isinstance(x.get('name'), str) for x in env)):
            raise ValueError
        if len({x['name'] for x in env}) != len(env):
            raise ValueError
    except (TypeError, KeyError, ValueError):
        raise CnpgAppProfileError('unexpected workload template identity or environment') from None
    return container


def _env(container: dict, name: str) -> dict:
    matches = [x for x in container['env'] if x['name'] == name]
    if len(matches) != 1:
        raise CnpgAppProfileError('missing or duplicate expected environment variable')
    return matches[0]


def _secret_ref(container: dict, name: str, domain: str, key: str) -> None:
    if _env(container, name) != {'name': name, 'valueFrom': {'secretKeyRef': {'name': domain + '-db', 'key': key}}}:
        raise CnpgAppProfileError('database secret reference differs from reviewed source')


def _is_ca_like_name(name: str) -> bool:
    return name.startswith('PG') or _CA_LIKE_NAME.search(name) is not None


def _secret_ref_of(env: dict) -> dict | None:
    value_from = env.get('valueFrom')
    if isinstance(value_from, dict):
        ref = value_from.get('secretKeyRef')
        if isinstance(ref, dict):
            return ref
    return None


def _is_db_secret_name(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    if name.endswith('-db') or re.fullmatch(r'.+-postgres-ha-(?:owner|runtime)', name):
        return True
    for profile in profiles.domain_profiles():
        if name in (profile.domain + '-db', profile.owner_secret_name, profile.runtime_secret_name):
            return True
    return False


def _references_ca(node: Any, configmap_name: str) -> bool:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ('name', 'secretName', 'configMap', 'secret') and isinstance(value, str):
                if (value == configmap_name or value.endswith(CA_CONFIGMAP_SUFFIX)
                        or value == CA_VOLUME_NAME or _CA_LIKE_NAME.search(value)):
                    return True
            if key in ('key', 'path') and value == CA_KEY:
                return True
            if _references_ca(value, configmap_name):
                return True
    elif isinstance(node, list):
        return any(_references_ca(item, configmap_name) for item in node)
    elif isinstance(node, str):
        lowered = node.lower()
        return (CA_MOUNT_PATH in node or 'sslrootcert=' in lowered
                or 'sslmode=verify-full' in lowered)
    return False


def _validate_ca_conflicts(container: dict, pod_spec: dict, domain: str) -> None:
    configmap_name = domain + CA_CONFIGMAP_SUFFIX
    for env in container['env']:
        if _is_ca_like_name(env['name']):
            raise CnpgAppProfileError('conflicting existing CA environment variable')
        if _references_ca(env, configmap_name):
            raise CnpgAppProfileError('conflicting existing CA environment variable')

    volumes = pod_spec.get('volumes')
    if volumes is not None or 'volumes' in pod_spec:
        if not isinstance(volumes, list) or len(volumes) > 128:
            raise CnpgAppProfileError('conflicting existing CA volume')
        seen_volumes = set()
        for volume in volumes:
            if not isinstance(volume, dict) or not isinstance(volume.get('name'), str) or not volume['name']:
                raise CnpgAppProfileError('conflicting existing CA volume')
            name = volume['name']
            if name in seen_volumes:
                raise CnpgAppProfileError('conflicting existing CA volume')
            seen_volumes.add(name)
            if (name == CA_VOLUME_NAME or name == configmap_name
                    or _is_ca_like_name(name) or _references_ca(volume, configmap_name)):
                raise CnpgAppProfileError('conflicting existing CA volume')

    mounts = container.get('volumeMounts')
    if mounts is not None or 'volumeMounts' in container:
        if not isinstance(mounts, list) or len(mounts) > 128:
            raise CnpgAppProfileError('conflicting existing CA mount')
        seen_paths = set()
        for mount in mounts:
            if (not isinstance(mount, dict) or not isinstance(mount.get('name'), str)
                    or not mount['name'] or not isinstance(mount.get('mountPath'), str)
                    or not mount['mountPath'].startswith('/')):
                raise CnpgAppProfileError('conflicting existing CA mount')
            name = mount['name']
            path = mount['mountPath']
            normalized = path.rstrip('/') or '/'
            if normalized in seen_paths:
                raise CnpgAppProfileError('conflicting existing CA mount')
            seen_paths.add(normalized)
            if (normalized == CA_MOUNT_PATH or normalized.startswith(CA_MOUNT_PATH + '/')
                    or normalized == '/' or CA_MOUNT_PATH.startswith(normalized + '/')):
                raise CnpgAppProfileError('conflicting existing CA mount')
            if name == CA_VOLUME_NAME or name == configmap_name or _is_ca_like_name(name):
                raise CnpgAppProfileError('conflicting existing CA mount')


def _validate_db_credentials(container: dict, expected_envs: set[str]) -> None:
    for env in container['env']:
        name = env['name']
        if name in expected_envs:
            continue
        if (name in _CREDENTIAL_ENV_NAMES or name.endswith('_DATABASE_URL')
                or name == 'DATABASE_URL' or name.endswith('_DB_PASSWORD')):
            raise CnpgAppProfileError('unexpected database credential')
        ref = _secret_ref_of(env)
        if ref is not None and (_is_db_secret_name(ref.get('name'))
                                or ref.get('key') in ('owner-password', 'runtime-password')):
            raise CnpgAppProfileError('unexpected database credential')


def _url(container: dict, name: str, profile: profiles.DomainProfile, *, owner: bool) -> str:
    role = profile.owner if owner else profile.runtime
    variable = 'OWNER_PASSWORD' if owner else 'RUNTIME_DB_PASSWORD'
    old = f'postgres://{role}:$({variable})@{profile.domain}-postgres:5432/{profile.database}?sslmode=disable'
    if _env(container, name) != {'name': name, 'value': old}:
        raise CnpgAppProfileError('database URL is not the fixed standalone role and endpoint')
    return f'postgres://{role}:$({variable})@{profile.primary_fqdn}:5432/{profile.database}?{TLS_QUERY}'


def _ca_volume(profile: profiles.DomainProfile) -> dict[str, Any]:
    return {
        'name': CA_VOLUME_NAME,
        'configMap': {
            'name': profile.domain + CA_CONFIGMAP_SUFFIX,
            'defaultMode': 0o444,
            'items': [{'key': CA_KEY, 'path': CA_KEY}],
        },
    }


def _ca_volume_mount() -> dict[str, Any]:
    return {'name': CA_VOLUME_NAME, 'mountPath': CA_MOUNT_PATH, 'readOnly': True}


def _ca_configmap(profile: profiles.DomainProfile) -> dict[str, Any]:
    return {
        'apiVersion': 'v1',
        'kind': 'ConfigMap',
        'metadata': {
            'name': profile.domain + CA_CONFIGMAP_SUFFIX,
            'namespace': profiles.APP_NAMESPACE,
            'annotations': {
                'vault-chat/ca-status': 'pending-operator-public-ca-copy-validation-rotation',
            },
        },
    }


def _append_ca(pod_spec: dict, container: dict, profile: profiles.DomainProfile) -> None:
    volumes = pod_spec.get('volumes')
    if volumes is None:
        pod_spec['volumes'] = []
    elif not isinstance(volumes, list) or len(volumes) >= 128:
        raise CnpgAppProfileError('conflicting existing CA volume')
    pod_spec['volumes'].append(_ca_volume(profile))
    mounts = container.get('volumeMounts')
    if mounts is None:
        container['volumeMounts'] = []
    elif not isinstance(mounts, list) or len(mounts) >= 128:
        raise CnpgAppProfileError('conflicting existing CA mount')
    container['volumeMounts'].append(_ca_volume_mount())


def build_cutover_plan(app_objects: Any, job_objects: Any) -> dict[str, Any]:
    """Build staged DB TLS patches/jobs; never applies or activates anything.

    The exact four fixed CNPG profiles provide ``primary_fqdn``, database and
    owner/runtime identities.  Only the reviewed Deployments and migration Jobs
    are accepted, with unchanged owner/runtime Secret references and the
    migration runtime password removed in preprovisioned mode.  The returned
    ConfigMaps contain only pending metadata; the operator must copy and
    validate the domain public CA certificate key ``ca.crt`` before any separate
    installation.  No private key, Secret data, downgrade, extra trust bundle
    or activation is produced.
    """
    try:
        fixed = profiles.domain_profiles()
    except profiles.CnpgProfileError as exc:
        raise CnpgAppProfileError('fixed CNPG domain mapping is invalid') from exc
    if len(fixed) != 4 or tuple(profile.domain for profile in fixed) != profiles.DOMAINS:
        raise CnpgAppProfileError('fixed CNPG domain mapping must contain exactly four domains')

    app_patches: list[dict[str, Any]] = []
    jobs: list[dict[str, Any]] = []
    configmaps: list[dict[str, Any]] = []
    for profile in fixed:
        domain = profile.domain
        deployment = _lookup(app_objects, 'Deployment', domain)
        container = _container(deployment, domain)
        pod_spec = deployment['spec']['template']['spec']
        _validate_ca_conflicts(container, pod_spec, domain)
        _secret_ref(container, 'RUNTIME_DB_PASSWORD', domain, 'runtime-password')
        url_name = domain.upper() + '_DATABASE_URL'
        _validate_db_credentials(container, {'RUNTIME_DB_PASSWORD', url_name})
        new_url = _url(container, url_name, profile, owner=False)
        app_patches.append({
            'name': domain,
            'namespace': profiles.APP_NAMESPACE,
            'strategic_merge_patch': {
                'spec': {
                    'template': {
                        'spec': {
                            'containers': [{
                                'name': domain,
                                'env': [{'name': url_name, 'value': new_url}],
                                'volumeMounts': [_ca_volume_mount()],
                            }],
                            'volumes': [_ca_volume(profile)],
                        },
                    },
                },
            },
        })

        job = copy.deepcopy(_lookup(job_objects, 'Job', domain + '-migrate'))
        c = _container(job, domain + '-migrate')
        job_spec = job['spec']['template']['spec']
        _validate_ca_conflicts(c, job_spec, domain)
        _secret_ref(c, 'OWNER_PASSWORD', domain, 'owner-password')
        if domain == 'calls':
            command = '/usr/local/bin/calls-migrate'
            job_url = 'CALLS_DATABASE_URL'
            mode = 'CALLS_RUNTIME_ROLE_MODE'
            runtime_password = 'CALLS_RUNTIME_DB_PASSWORD'
        else:
            command = '/usr/local/bin/migrate'
            job_url = 'MIGRATION_DATABASE_URL'
            mode = 'MIGRATION_RUNTIME_MODE'
            runtime_password = 'MIGRATION_RUNTIME_PASSWORD'
            if _env(c, 'MIGRATION_SERVICE') != {'name': 'MIGRATION_SERVICE', 'value': domain}:
                raise CnpgAppProfileError('migration service identity mismatch')
        if c.get('command') != [command] or c.get('args') or any(e['name'] == mode for e in c['env']):
            raise CnpgAppProfileError('migration command or mode differs from reviewed source')
        _secret_ref(c, runtime_password, domain, 'runtime-password')
        _validate_db_credentials(c, {'OWNER_PASSWORD', runtime_password, job_url})
        new_job_url = _url(c, job_url, profile, owner=True)
        _env(c, job_url)['value'] = new_job_url
        c['env'] = [e for e in c['env'] if e['name'] != runtime_password]
        c['env'].append({'name': mode, 'value': 'preprovisioned'})
        _append_ca(job_spec, c, profile)
        jobs.append(job)
        configmaps.append(_ca_configmap(profile))

    return {
        'status': DRAFT_STATUS,
        'activation': ACTIVATION_PERFORMED,
        'pending_ca_lifecycle': list(CA_LIFECYCLE),
        'deployments': app_patches,
        'migration_jobs': jobs,
        'configmaps': configmaps,
        'app_egress': network.build_app_egress(),
    }


build_plan = build_cutover_plan
build_app_plan = build_cutover_plan


__all__ = [
    'ACTIVATION_PERFORMED',
    'CA_CERT_PATH',
    'CA_CONFIGMAP_SUFFIX',
    'CA_KEY',
    'CA_LIFECYCLE',
    'CA_MOUNT_PATH',
    'CA_VOLUME_NAME',
    'CNPGAppProfileError',
    'CnpgAppProfileError',
    'DRAFT_STATUS',
    'PENDING_ACCEPTANCE',
    'TLS_QUERY',
    'build_app_plan',
    'build_cutover_plan',
    'build_plan',
]
