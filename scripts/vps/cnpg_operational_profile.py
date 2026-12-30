"""Source-only unactivated CNPG operational manifest composition helper.

This module is deliberately pure and isolated: it reads no files, environment
variables, Secrets, certificates or cluster state, performs no network or
Kubernetes API call, starts no child process, writes nothing and returns no
Secret data.  Every call returns new objects and never mutates caller-supplied
manifests.

The helper accepts only a validated active or explicit stage-only CNPG profile
from ``cnpg_active_profile.py`` plus the exact rendered data, application and
job resource objects from the existing single-VPS layers.  It returns complete
deterministic resource objects rather than strategic-merge patches:

* the four fixed namespaces and CloudNativePG 1.31 x3 strict-sync clusters from
  ``cnpg_four_profile.py`` using the profile PostgreSQL 16 image;
* data resources with only the exact four legacy singleton database
  StatefulSets/Services and their singleton PostgreSQL metrics objects removed,
  preserving Redis, Redis metrics, profile cache, MinIO, unrelated objects and
  all Secret references;
* application resources with only the exact four application Deployments
  replaced by complete adapted objects using the existing
  ``cnpg_app_profile.py`` verify-full URL/CA adapter, the reviewed CA ConfigMap
  metadata (no certificate bytes or Secret data), and the exact application
  egress NetworkPolicies from ``cnpg_network_profile.py``;
* job resources with only the exact four migration Jobs replaced by the
  adapter's complete preprovisioned Jobs, retaining the non-database bucket job.

Unknown database references, wrong namespaces, duplicate identities, Secrets
or raw Secret data, NATS HA resources and SIEM resources fail closed.  NATS
remains standalone and SIEM remains unchanged and outside this helper.

Nothing here installs the operator, applies manifests, runs migrations or
activates anything.  Public CA certificate copy, validation, lifecycle and
rotation; external CNPG cluster/certificate verification; main CNPG network
policy CIDR data; monitoring, backup/restore, live TLS, replication, failover
and rollback acceptance; and later ``cluster.py`` integration remain explicit
pending operator work.  Nothing here is safe to deploy standalone or ready for
production.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
import json
import re
from typing import Any

from scripts.vps import cnpg_active_profile as active
from scripts.vps import cnpg_app_profile as app_profile
from scripts.vps import cnpg_four_profile as profiles
from scripts.vps import cnpg_network_profile as network

APP_NAMESPACE = profiles.APP_NAMESPACE
DOMAINS = profiles.DOMAINS
ACTIVATION_PERFORMED = False
OPERATOR_INSTALLED = False
CLUSTER_MUTATED = False
MAX_OBJECTS = 256
DRAFT_STATUS = (
    'source-only unactivated CNPG operational profile draft; '
    'not safe to deploy standalone'
)
PENDING_INTEGRATION = (
    'cluster.py layer composition and apply sequencing',
    'monitoring and alert integration',
    'backup and restore integration',
    'CNPG operator installation and separate reviewed activation',
    'public CA certificate copy, validation, lifecycle and rotation',
    'main CNPG NetworkPolicy List from verified Pod and API CIDRs',
    'live CNPG verify-full TLS, synchronous replication, failover and rollback acceptance',
    'SIEM remains unchanged and outside this helper',
)

LEGACY_DB_NAMES = tuple(f'{domain}-postgres' for domain in DOMAINS)
LEGACY_METRICS_NAMES = tuple(f'{domain}-postgres-metrics' for domain in DOMAINS)
LEGACY_PROBE_NAMES = tuple(f'{domain}-postgres-probe' for domain in DOMAINS)
LEGACY_DB_TOKEN_RE = re.compile(
    r'(?<![A-Za-z0-9-])(?:'
    + '|'.join(re.escape(domain) for domain in DOMAINS)
    + r')-postgres(?!-ha)'
)
FORBIDDEN_LEGACY_TEXT = (
    'sslmode=disable',
    'postgres-exporter',
    'postgres-metrics',
    'POSTGRES_PASSWORD',
    'POSTGRES_USER',
    'POSTGRES_DB',
    'PGDATA',
)


class CnpgOperationalProfileError(ValueError):
    """Explicit input, profile or rendered manifest set is invalid."""


CNPGOperationalProfileError = CnpgOperationalProfileError


def _mapping(value: Any, message: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CnpgOperationalProfileError(message)
    return value


def _json_text(item: Mapping[str, Any], label: str) -> str:
    try:
        return json.dumps(item, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        raise CnpgOperationalProfileError(
            f'{label} resource objects must be JSON-compatible mappings'
        ) from None


def _walk_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, nested in value.items():
            if isinstance(key, str):
                yield key
            yield from _walk_strings(nested)
    elif isinstance(value, list):
        for nested in value:
            yield from _walk_strings(nested)


def _validate_profile(profile: Any) -> active.CnpgActiveProfile:
    if not isinstance(profile, active.CnpgActiveProfile):
        raise CnpgOperationalProfileError(
            'validated CNPG active or explicit stage-only profile is required'
        )
    try:
        validated = active.CnpgActiveProfile(
            version=profile.version,
            postgres_image=profile.postgres_image,
            operator_image=profile.operator_image,
            storage_profile=profile.storage_profile,
            nats_profile=profile.nats_profile,
            domains=profile.domains,
            active_marker=profile.active_marker,
            source=profile.source,
        )
        fixed = profiles.domain_profiles()
    except (
        active.CnpgActiveProfileError,
        profiles.CnpgProfileError,
        AttributeError,
        TypeError,
        ValueError,
    ):
        raise CnpgOperationalProfileError(
            'CNPG active or stage-only profile is invalid'
        ) from None
    if (
        len(fixed) != 4
        or tuple(item.domain for item in fixed) != DOMAINS
        or validated.domains != DOMAINS
        or validated.version != active.SCHEMA_VERSION
        or validated.storage_profile != active.STORAGE_PROFILE
        or validated.nats_profile != active.NATS_PROFILE
    ):
        raise CnpgOperationalProfileError(
            'CNPG operational profile requires the exact fixed four-domain mapping'
        )
    return validated


def _reject_forbidden_runtime(item: Mapping[str, Any], label: str) -> None:
    metadata = item.get('metadata')
    name = metadata.get('name') if isinstance(metadata, Mapping) else ''
    namespace = metadata.get('namespace') if isinstance(metadata, Mapping) else ''
    text = _json_text(item, label).lower()
    if (
        (isinstance(namespace, str) and namespace.startswith('vault-siem'))
        or (isinstance(name, str) and (
            name.startswith('vault-siem') or name == 'opensearch'
        ))
        or 'vault-siem' in text
        or 'opensearch' in text
    ):
        raise CnpgOperationalProfileError(
            'SIEM resources must stay unchanged and are rejected from this composition'
        )
    if 'nats-ha' in text or (
        isinstance(name, str) and name.startswith('nats-ha')
    ):
        raise CnpgOperationalProfileError(
            'NATS HA resources are rejected; only standalone NATS is preserved'
        )


def _validate_standalone_nats(item: Mapping[str, Any]) -> None:
    if item.get('kind') != 'StatefulSet':
        return
    metadata = item.get('metadata')
    if not isinstance(metadata, Mapping) or metadata.get('name') != 'nats':
        return
    spec = item.get('spec')
    if not isinstance(spec, Mapping) or spec.get('replicas') != 1:
        raise CnpgOperationalProfileError(
            'standalone NATS StatefulSet must have exactly one replica'
        )


def _source_items(source: Any, label: str) -> list[dict[str, Any]]:
    if isinstance(source, Mapping):
        raw: Any = source.get('items')
        if (
            source.get('apiVersion') != 'v1'
            or source.get('kind') != 'List'
            or not isinstance(raw, (list, tuple))
        ):
            raise CnpgOperationalProfileError(
                f'{label} resources must be a v1 List or bounded sequence'
            )
    elif isinstance(source, Sequence) and not isinstance(
        source, (str, bytes, bytearray),
    ):
        raw = source
    else:
        raise CnpgOperationalProfileError(
            f'{label} resources must be a v1 List or bounded sequence'
        )
    if len(raw) > MAX_OBJECTS:
        raise CnpgOperationalProfileError(
            f'{label} resource list exceeds bound'
        )
    if any(not isinstance(item, Mapping) for item in raw):
        raise CnpgOperationalProfileError(f'invalid {label} resource object')

    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for raw_item in raw:
        item = copy.deepcopy(dict(raw_item))
        metadata = item.get('metadata')
        if not isinstance(metadata, dict):
            raise CnpgOperationalProfileError(
                f'invalid {label} resource metadata'
            )
        api_version = item.get('apiVersion')
        kind = item.get('kind')
        name = metadata.get('name')
        namespace = metadata.get('namespace')
        if (
            not isinstance(api_version, str)
            or not api_version
            or not isinstance(kind, str)
            or not kind
            or not isinstance(name, str)
            or not name
        ):
            raise CnpgOperationalProfileError(
                f'invalid {label} resource identity'
            )
        if kind == 'List':
            raise CnpgOperationalProfileError(
                f'nested List resources are not accepted in {label}'
            )
        _reject_forbidden_runtime(item, label)
        if kind == 'Secret':
            raise CnpgOperationalProfileError(
                'Secret resources and Secret data are not accepted'
            )
        if namespace != APP_NAMESPACE:
            raise CnpgOperationalProfileError(
                f'{label} resource {kind}/{name} has an incorrect namespace'
            )
        _validate_standalone_nats(item)
        key = (kind, name, namespace)
        if key in seen:
            raise CnpgOperationalProfileError(
                f'duplicate {label} resource identity {kind}/{name}'
            )
        seen.add(key)
        items.append(item)
    return items


def _ensure_unique_identities(items: Sequence[Mapping[str, Any]], label: str) -> None:
    seen: set[tuple[Any, Any, Any]] = set()
    for item in items:
        metadata = item['metadata']
        key = (item['kind'], metadata['name'], metadata['namespace'])
        if key in seen:
            raise CnpgOperationalProfileError(
                f'duplicate {label} resource identity {key[0]}/{key[1]}'
            )
        seen.add(key)


def _validate_legacy_db_service(item: Mapping[str, Any], name: str) -> None:
    spec = _mapping(item.get('spec'), 'unexpected legacy DB Service shape')
    if (
        item.get('apiVersion') != 'v1'
        or item.get('kind') != 'Service'
        or spec.get('selector') != {'app': name}
        or spec.get('ports') != [{'port': 5432}]
    ):
        raise CnpgOperationalProfileError('unexpected legacy DB Service shape')


def _validate_legacy_db_statefulset(item: Mapping[str, Any], name: str) -> None:
    spec = _mapping(item.get('spec'), 'unexpected legacy DB StatefulSet shape')
    template = _mapping(
        spec.get('template'), 'unexpected legacy DB StatefulSet shape',
    )
    template_metadata = _mapping(
        template.get('metadata'), 'unexpected legacy DB StatefulSet shape',
    )
    pod_spec = _mapping(
        template.get('spec'), 'unexpected legacy DB StatefulSet shape',
    )
    containers = pod_spec.get('containers')
    if (
        item.get('apiVersion') != 'apps/v1'
        or item.get('kind') != 'StatefulSet'
        or spec.get('serviceName') != name
        or spec.get('replicas') != 1
        or spec.get('selector') != {'matchLabels': {'app': name}}
        or template_metadata.get('labels') != {'app': name}
        or not isinstance(containers, list)
        or not containers
        or any(not isinstance(item, Mapping) for item in containers)
        or not any(item.get('name') == 'postgres' for item in containers)
    ):
        raise CnpgOperationalProfileError(
            'unexpected legacy DB StatefulSet shape'
        )


def _validate_legacy_metrics_service(item: Mapping[str, Any], name: str) -> None:
    database_name = name.removesuffix('-postgres-metrics') + '-postgres'
    spec = _mapping(
        item.get('spec'), 'unexpected legacy PostgreSQL metrics Service shape',
    )
    if (
        item.get('apiVersion') != 'v1'
        or item.get('kind') != 'Service'
        or spec.get('type') != 'ClusterIP'
        or spec.get('selector') != {'app': database_name}
        or spec.get('ports') != [{'port': 9187}]
    ):
        raise CnpgOperationalProfileError(
            'unexpected legacy PostgreSQL metrics Service shape'
        )


def _validate_legacy_metrics_policy(item: Mapping[str, Any], name: str) -> None:
    database_name = name.removesuffix('-postgres-metrics') + '-postgres'
    spec = _mapping(
        item.get('spec'), 'unexpected legacy PostgreSQL metrics NetworkPolicy shape',
    )
    ingress = spec.get('ingress')
    if (
        item.get('apiVersion') != 'networking.k8s.io/v1'
        or item.get('kind') != 'NetworkPolicy'
        or spec.get('podSelector') != {'matchLabels': {'app': database_name}}
        or spec.get('policyTypes') != ['Ingress']
        or not isinstance(ingress, list)
        or len(ingress) != 1
        or not isinstance(ingress[0], Mapping)
        or ingress[0].get('ports') != [{'port': 9187}]
    ):
        raise CnpgOperationalProfileError(
            'unexpected legacy PostgreSQL metrics NetworkPolicy shape'
        )


def _validate_legacy_probe_policy(item: Mapping[str, Any], name: str) -> None:
    database_name = name.removesuffix('-postgres-probe') + '-postgres'
    spec = _mapping(
        item.get('spec'), 'unexpected legacy PostgreSQL probe NetworkPolicy shape',
    )
    ingress = spec.get('ingress')
    if (
        item.get('apiVersion') != 'networking.k8s.io/v1'
        or item.get('kind') != 'NetworkPolicy'
        or spec.get('podSelector') != {'matchLabels': {'app': database_name}}
        or spec.get('policyTypes') != ['Ingress']
        or not isinstance(ingress, list)
        or len(ingress) != 1
        or not isinstance(ingress[0], Mapping)
        or ingress[0].get('ports') != [{'port': 5432}]
    ):
        raise CnpgOperationalProfileError(
            'unexpected legacy PostgreSQL probe NetworkPolicy shape'
        )


def _strip_legacy_data(items: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    kept: list[dict[str, Any]] = []
    for item in items:
        kind = item['kind']
        name = item['metadata']['name']
        if name in LEGACY_DB_NAMES:
            if kind == 'Service':
                _validate_legacy_db_service(item, name)
            elif kind == 'StatefulSet':
                _validate_legacy_db_statefulset(item, name)
            else:
                raise CnpgOperationalProfileError(
                    'unexpected resource kind with a legacy database name'
                )
            continue
        if name in LEGACY_METRICS_NAMES:
            if kind == 'Service':
                _validate_legacy_metrics_service(item, name)
            elif kind == 'NetworkPolicy':
                _validate_legacy_metrics_policy(item, name)
            else:
                raise CnpgOperationalProfileError(
                    'unexpected resource kind with a legacy metrics name'
                )
            continue
        kept.append(item)
    return kept


def _strip_legacy_app(items: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    kept: list[dict[str, Any]] = []
    for item in items:
        kind = item['kind']
        name = item['metadata']['name']
        if name in LEGACY_PROBE_NAMES:
            if kind != 'NetworkPolicy':
                raise CnpgOperationalProfileError(
                    'unexpected resource kind with a legacy probe name'
                )
            _validate_legacy_probe_policy(item, name)
            continue
        kept.append(item)
    return kept


def _ca_volume(profile: profiles.DomainProfile) -> dict[str, Any]:
    return {
        'name': app_profile.CA_VOLUME_NAME,
        'configMap': {
            'name': profile.domain + app_profile.CA_CONFIGMAP_SUFFIX,
            'defaultMode': 0o444,
            'items': [{
                'key': app_profile.CA_KEY,
                'path': app_profile.CA_KEY,
            }],
        },
    }


def _ca_mount() -> dict[str, Any]:
    return {
        'name': app_profile.CA_VOLUME_NAME,
        'mountPath': app_profile.CA_MOUNT_PATH,
        'readOnly': True,
    }


def _adapt_complete_deployment(
    original: Mapping[str, Any],
    patch: Any,
    profile: profiles.DomainProfile,
) -> dict[str, Any]:
    expected_url = (
        f'postgres://{profile.runtime}:$(RUNTIME_DB_PASSWORD)@'
        f'{profile.primary_fqdn}:5432/{profile.database}?'
        f'{app_profile.TLS_QUERY}'
    )
    if (
        not isinstance(patch, Mapping)
        or set(patch) != {'name', 'namespace', 'strategic_merge_patch'}
        or patch.get('name') != profile.domain
        or patch.get('namespace') != APP_NAMESPACE
    ):
        raise CnpgOperationalProfileError(
            'unexpected CNPG application Deployment patch identity'
        )
    merge = patch.get('strategic_merge_patch')
    if not isinstance(merge, Mapping) or set(merge) != {'spec'}:
        raise CnpgOperationalProfileError(
            'unexpected CNPG application Deployment patch shape'
        )
    merge_spec = merge.get('spec')
    if not isinstance(merge_spec, Mapping) or set(merge_spec) != {'template'}:
        raise CnpgOperationalProfileError(
            'unexpected CNPG application Deployment patch shape'
        )
    template = merge_spec.get('template')
    if not isinstance(template, Mapping) or set(template) != {'spec'}:
        raise CnpgOperationalProfileError(
            'unexpected CNPG application Deployment patch shape'
        )
    merge_pod = template.get('spec')
    if (
        not isinstance(merge_pod, Mapping)
        or set(merge_pod) != {'containers', 'volumes'}
    ):
        raise CnpgOperationalProfileError(
            'unexpected CNPG application Deployment patch shape'
        )
    patch_containers = merge_pod.get('containers')
    if not isinstance(patch_containers, list) or len(patch_containers) != 1:
        raise CnpgOperationalProfileError(
            'unexpected CNPG application Deployment patch shape'
        )
    patch_container = patch_containers[0]
    url_name = profile.domain.upper() + '_DATABASE_URL'
    if (
        not isinstance(patch_container, Mapping)
        or set(patch_container) != {'name', 'env', 'volumeMounts'}
        or patch_container.get('name') != profile.domain
        or patch_container.get('env') != [{
            'name': url_name,
            'value': expected_url,
        }]
        or patch_container.get('volumeMounts') != [_ca_mount()]
        or merge_pod.get('volumes') != [_ca_volume(profile)]
    ):
        raise CnpgOperationalProfileError(
            'unexpected CNPG application Deployment patch contents'
        )

    result = copy.deepcopy(dict(original))
    try:
        pod_spec = result['spec']['template']['spec']
        containers = pod_spec['containers']
        if not isinstance(containers, list) or len(containers) != 1:
            raise ValueError
        container = containers[0]
        if (
            not isinstance(container, dict)
            or container.get('name') != profile.domain
        ):
            raise ValueError
        env = container.get('env')
        if not isinstance(env, list):
            raise ValueError
        matches = [
            item for item in env
            if isinstance(item, dict) and item.get('name') == url_name
        ]
        if len(matches) != 1:
            raise ValueError
        matches[0]['value'] = expected_url
        mounts = container.get('volumeMounts')
        if mounts is None:
            container['volumeMounts'] = [_ca_mount()]
        elif isinstance(mounts, list):
            mounts.append(_ca_mount())
        else:
            raise ValueError
        volumes = pod_spec.get('volumes')
        if volumes is None:
            pod_spec['volumes'] = [_ca_volume(profile)]
        elif isinstance(volumes, list):
            volumes.append(_ca_volume(profile))
        else:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise CnpgOperationalProfileError(
            'unexpected application Deployment shape for CNPG completion'
        ) from None
    return result


def _validated_adapted_jobs(
    jobs: Any,
    fixed: tuple[profiles.DomainProfile, ...],
) -> dict[str, dict[str, Any]]:
    expected_names = {f'{profile.domain}-migrate' for profile in fixed}
    if not isinstance(jobs, list) or len(jobs) != 4:
        raise CnpgOperationalProfileError(
            'unexpected CNPG application adapter migration Jobs'
        )
    by_name: dict[str, dict[str, Any]] = {}
    for job in jobs:
        if not isinstance(job, dict):
            raise CnpgOperationalProfileError(
                'unexpected CNPG application adapter migration Job'
            )
        metadata = job.get('metadata')
        name = metadata.get('name') if isinstance(metadata, Mapping) else None
        if (
            job.get('apiVersion') != 'batch/v1'
            or job.get('kind') != 'Job'
            or not isinstance(metadata, Mapping)
            or metadata.get('namespace') != APP_NAMESPACE
            or name not in expected_names
            or name in by_name
        ):
            raise CnpgOperationalProfileError(
                'unexpected CNPG application adapter migration Job identity'
            )
        by_name[name] = job
    if set(by_name) != expected_names:
        raise CnpgOperationalProfileError(
            'missing CNPG application adapter migration Job'
        )
    return by_name


def _validated_ca_configmaps(
    configmaps: Any,
    fixed: tuple[profiles.DomainProfile, ...],
) -> list[dict[str, Any]]:
    expected_names = {
        profile.domain + app_profile.CA_CONFIGMAP_SUFFIX for profile in fixed
    }
    if not isinstance(configmaps, list) or len(configmaps) != 4:
        raise CnpgOperationalProfileError(
            'unexpected CNPG application adapter CA ConfigMaps'
        )
    by_name: dict[str, dict[str, Any]] = {}
    for configmap in configmaps:
        if not isinstance(configmap, dict):
            raise CnpgOperationalProfileError(
                'unexpected CNPG application adapter CA ConfigMap'
            )
        metadata = configmap.get('metadata')
        name = metadata.get('name') if isinstance(metadata, Mapping) else None
        if (
            configmap.get('apiVersion') != 'v1'
            or configmap.get('kind') != 'ConfigMap'
            or not isinstance(metadata, Mapping)
            or metadata.get('namespace') != APP_NAMESPACE
            or name not in expected_names
            or name in by_name
        ):
            raise CnpgOperationalProfileError(
                'unexpected CNPG application adapter CA ConfigMap identity'
            )
        if any(
            key in configmap
            for key in ('data', 'binaryData', 'stringData', 'secret')
        ):
            raise CnpgOperationalProfileError(
                'CA ConfigMaps must not contain secret or certificate data'
            )
        by_name[name] = configmap
    if set(by_name) != expected_names:
        raise CnpgOperationalProfileError(
            'missing CNPG application adapter CA ConfigMap'
        )
    return [
        by_name[profile.domain + app_profile.CA_CONFIGMAP_SUFFIX]
        for profile in fixed
    ]


def _validated_app_egress(egress: Any) -> list[dict[str, Any]]:
    try:
        expected = network.build_app_egress()
    except network.CnpgNetworkProfileError:
        raise CnpgOperationalProfileError(
            'fixed CNPG application egress mapping is invalid'
        ) from None
    if egress != expected:
        raise CnpgOperationalProfileError(
            'application egress differs from reviewed CNPG source'
        )
    if (
        not isinstance(expected, Mapping)
        or expected.get('apiVersion') != 'v1'
        or expected.get('kind') != 'List'
        or not isinstance(expected.get('items'), list)
        or len(expected['items']) != 4
    ):
        raise CnpgOperationalProfileError(
            'reviewed CNPG application egress is malformed'
        )
    result: list[dict[str, Any]] = []
    for policy in expected['items']:
        if (
            not isinstance(policy, Mapping)
            or policy.get('apiVersion') != 'networking.k8s.io/v1'
            or policy.get('kind') != 'NetworkPolicy'
        ):
            raise CnpgOperationalProfileError(
                'reviewed CNPG application egress is malformed'
            )
        metadata = policy.get('metadata')
        if (
            not isinstance(metadata, Mapping)
            or metadata.get('namespace') != APP_NAMESPACE
            or not isinstance(metadata.get('name'), str)
            or not metadata.get('name')
        ):
            raise CnpgOperationalProfileError(
                'reviewed CNPG application egress is malformed'
            )
        result.append(copy.deepcopy(dict(policy)))
    return result


def _validated_cnpg_manifests(profile: active.CnpgActiveProfile) -> dict[str, Any]:
    try:
        result = profiles.build_manifests(profile.postgres_image)
    except profiles.CnpgProfileError:
        raise CnpgOperationalProfileError(
            'fixed CNPG four-cluster profile rejected the validated image'
        ) from None
    if (
        not isinstance(result, Mapping)
        or result.get('apiVersion') != 'v1'
        or result.get('kind') != 'List'
        or not isinstance(result.get('items'), list)
        or len(result['items']) != 8
    ):
        raise CnpgOperationalProfileError(
            'fixed CNPG four-cluster manifest set is malformed'
        )
    return copy.deepcopy(dict(result))


def _validate_no_legacy_reference(
    item: Mapping[str, Any],
    label: str,
    fixed: tuple[profiles.DomainProfile, ...],
) -> None:
    allowed_urls = {
        (
            f'postgres://{profile.runtime}:$(RUNTIME_DB_PASSWORD)@'
            f'{profile.primary_fqdn}:5432/{profile.database}?'
            f'{app_profile.TLS_QUERY}'
        )
        for profile in fixed
    } | {
        (
            f'postgres://{profile.owner}:$(OWNER_PASSWORD)@'
            f'{profile.primary_fqdn}:5432/{profile.database}?'
            f'{app_profile.TLS_QUERY}'
        )
        for profile in fixed
    }
    for text in _walk_strings(item):
        if LEGACY_DB_TOKEN_RE.search(text):
            raise CnpgOperationalProfileError(
                f'unknown or stale legacy PostgreSQL reference in {label}'
            )
        if any(forbidden in text for forbidden in FORBIDDEN_LEGACY_TEXT):
            raise CnpgOperationalProfileError(
                f'unknown or stale legacy PostgreSQL metrics or credential reference in {label}'
            )
        if 'postgres://' in text and text not in allowed_urls:
            raise CnpgOperationalProfileError(
                f'unexpected or downgraded PostgreSQL database URL in {label}'
            )


def _list_object(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        'apiVersion': 'v1',
        'kind': 'List',
        'items': items,
    }


def build_operational_plan(
    profile: Any,
    data_objects: Any,
    app_objects: Any,
    job_objects: Any,
) -> dict[str, Any]:
    """Compose complete CNPG operational resource objects without activation.

    ``profile`` must be a validated ``CnpgActiveProfile`` (active marker or
    explicit stage-only).  ``data_objects``, ``app_objects`` and ``job_objects``
    are the exact rendered resource objects (a v1 ``List`` or bounded sequence)
    and never raw secret values.  The result contains complete deterministic
    Kubernetes objects for CNPG clusters, filtered data, adapted application
    resources and preprovisioned migration jobs.  It performs no I/O, no Secret
    rendering, no operator installation, no cluster mutation and no activation.
    """
    validated = _validate_profile(profile)
    fixed = profiles.domain_profiles()
    data_items = _source_items(data_objects, 'data')
    app_items = _source_items(app_objects, 'application')
    job_items = _source_items(job_objects, 'job')
    _ensure_unique_identities(
        [*data_items, *app_items, *job_items], 'combined input',
    )

    data_result = _strip_legacy_data(data_items)
    app_items = _strip_legacy_app(app_items)

    try:
        adapter_plan = app_profile.build_cutover_plan(app_items, job_items)
    except (
        app_profile.CnpgAppProfileError,
        profiles.CnpgProfileError,
        TypeError,
        KeyError,
        ValueError,
    ):
        raise CnpgOperationalProfileError(
            'CNPG application adapter rejected rendered resources'
        ) from None
    if (
        not isinstance(adapter_plan, Mapping)
        or adapter_plan.get('activation') is not False
        or adapter_plan.get('status') != app_profile.DRAFT_STATUS
        or adapter_plan.get('pending_ca_lifecycle')
        != list(app_profile.CA_LIFECYCLE)
    ):
        raise CnpgOperationalProfileError(
            'unexpected CNPG application adapter plan status'
        )
    patches = adapter_plan.get('deployments')
    if not isinstance(patches, list) or len(patches) != 4:
        raise CnpgOperationalProfileError(
            'unexpected CNPG application adapter Deployment patches'
        )
    patch_by_name: dict[str, Any] = {}
    for patch in patches:
        name = patch.get('name') if isinstance(patch, Mapping) else None
        if name not in DOMAINS or name in patch_by_name:
            raise CnpgOperationalProfileError(
                'unexpected CNPG application adapter Deployment patch identity'
            )
        patch_by_name[name] = patch
    if set(patch_by_name) != set(DOMAINS):
        raise CnpgOperationalProfileError(
            'missing CNPG application adapter Deployment patch'
        )
    fixed_by_domain = {item.domain: item for item in fixed}
    adapted_jobs = _validated_adapted_jobs(
        adapter_plan.get('migration_jobs'), fixed,
    )
    ca_configmaps = _validated_ca_configmaps(
        adapter_plan.get('configmaps'), fixed,
    )
    egress_items = _validated_app_egress(adapter_plan.get('app_egress'))

    app_result: list[dict[str, Any]] = []
    for item in app_items:
        if item['kind'] == 'Deployment' and item['metadata']['name'] in DOMAINS:
            domain = item['metadata']['name']
            app_result.append(_adapt_complete_deployment(
                item,
                patch_by_name[domain],
                fixed_by_domain[domain],
            ))
        else:
            app_result.append(item)

    job_result: list[dict[str, Any]] = []
    for item in job_items:
        name = item['metadata']['name']
        if item['kind'] == 'Job' and name in adapted_jobs:
            job_result.append(copy.deepcopy(adapted_jobs[name]))
        else:
            job_result.append(item)

    used_identities = {
        (item['kind'], item['metadata']['name'], item['metadata']['namespace'])
        for item in [*data_result, *app_result, *job_result]
    }
    for generated in [*ca_configmaps, *egress_items]:
        metadata = generated['metadata']
        identity = (
            generated['kind'],
            metadata['name'],
            metadata['namespace'],
        )
        if identity in used_identities:
            raise CnpgOperationalProfileError(
                'conflicting existing CNPG application resource identity'
            )
        used_identities.add(identity)
    app_result.extend(copy.deepcopy(item) for item in ca_configmaps)
    app_result.extend(copy.deepcopy(item) for item in egress_items)

    for label, items in (
        ('data', data_result),
        ('application', app_result),
        ('job', job_result),
    ):
        for item in items:
            _validate_no_legacy_reference(item, label, fixed)

    cnpg_manifests = _validated_cnpg_manifests(validated)
    return {
        'status': DRAFT_STATUS,
        'activation': ACTIVATION_PERFORMED,
        'operator_installed': OPERATOR_INSTALLED,
        'cluster_mutated': CLUSTER_MUTATED,
        'pending_integration': list(PENDING_INTEGRATION),
        'profile': validated.as_dict(),
        'profile_source': validated.source,
        'active_marker': validated.active_marker,
        'stage_only': validated.stage_only,
        'cnpg': cnpg_manifests,
        'data': _list_object(data_result),
        'app': _list_object(app_result),
        'jobs': _list_object(job_result),
    }


build_operational_profile = build_operational_plan
compose_operational_profile = build_operational_plan
compose_operational_manifests = build_operational_plan
build_plan = build_operational_plan


__all__ = [
    'ACTIVATION_PERFORMED',
    'APP_NAMESPACE',
    'CLUSTER_MUTATED',
    'CNPGOperationalProfileError',
    'CnpgOperationalProfileError',
    'DOMAINS',
    'DRAFT_STATUS',
    'FORBIDDEN_LEGACY_TEXT',
    'LEGACY_DB_NAMES',
    'LEGACY_DB_TOKEN_RE',
    'LEGACY_METRICS_NAMES',
    'LEGACY_PROBE_NAMES',
    'MAX_OBJECTS',
    'OPERATOR_INSTALLED',
    'PENDING_INTEGRATION',
    'build_operational_plan',
    'build_operational_profile',
    'build_plan',
    'compose_operational_manifests',
    'compose_operational_profile',
]
