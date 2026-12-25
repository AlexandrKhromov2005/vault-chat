"""Source-only unactivated CNPG primary backup/restore client profile.

The executor must generate a fresh per-run Pod name from a bounded ``run_id``,
verify non-existence, create the exact reviewed Pod manifest, observe its UID
and Ready process, verify the same primary before and after each operation, and
clean up on all exit paths.  No dump payload, Secret value, CA private key or
live Kubernetes credential enters this API.

The short-lived client Pod runs in ``vault-chat`` with only its own domain
migration label, no ServiceAccount token, a non-root read-only root filesystem,
a bounded lifetime, and a readiness probe that never succeeds so it is never a
published ready Service endpoint.  It uses the accepted digest-pinned official
CloudNativePG PostgreSQL 16.x image, authenticates as the exact domain owner
through the exact ``<domain>-db`` ``owner-password`` Secret reference, and
mounts only the reviewed public CA ConfigMap at ``/etc/vault-db-ca/ca.crt``
with ``PGSSLMODE=verify-full``.  There is no TLS downgrade or extra trust
bundle.

The caller must quiesce all writes, stream an authenticated encrypted backup,
compare database fingerprints, track original pre-cutover PVCs, and roll back
after new writes only through a separately verified reverse transfer.  Restore
is only for a separately verified fresh empty target; ``pg_restore`` uses
``--no-owner``, ``--no-acl`` and ``--exit-on-error`` with no destructive DDL,
drop or clean option and no partial-restore recovery here.  No automatic
migration executor, cutover, activation or production claim is implemented;
the existing profiles and Patroni fallback remain unchanged.  NATS remains
standalone and SIEM is not activated.
"""
from __future__ import annotations

import re
from typing import Any

from scripts.vps import cnpg_app_profile as app
from scripts.vps import cnpg_backup_preflight as preflight
from scripts.vps import cnpg_four_profile as profiles

POSTGRES_IMAGE_REPOSITORY = profiles.POSTGRES_IMAGE_REPOSITORY
POSTGRES_IMAGE_TAG = profiles.CANDIDATE_POSTGRES_TAG
MAX_CLIENT_LIFETIME = 1800
CLIENT_UID = 26
CA_CONFIGMAP_SUFFIX = app.CA_CONFIGMAP_SUFFIX
CA_KEY = app.CA_KEY
CA_MOUNT_PATH = app.CA_MOUNT_PATH
CA_CERT_PATH = app.CA_CERT_PATH
CA_VOLUME_NAME = app.CA_VOLUME_NAME
OWNER_SECRET_KEY = 'owner-password'
ACTIVATION_PERFORMED = False
CALLER_REQUIREMENTS = (
    'explicitly quiesce all writes before the logical backup/restore window',
    'produce an authenticated encrypted backup stream with no plaintext at rest',
    'compare database fingerprints before and after restoration',
    'track original pre-cutover PVCs and never silently reuse changed storage',
    'rollback after new writes only through a separately verified reverse transfer',
    'restore only into a separately verified fresh empty target with no partial restore handling',
    'never use destructive DDL, drop, clean or unverified target options',
)

_RUN_ID_RE = re.compile(r'[a-f0-9]{16}\Z')
_POD_NAME_RE = re.compile(r'[a-z0-9](?:[-a-z0-9]*[a-z0-9])?\Z')
_PG_IMAGE_RE = re.compile(
    re.escape(POSTGRES_IMAGE_REPOSITORY)
    + r':16\.(?:0|[1-9][0-9]*)-system-trixie@sha256:[0-9a-f]{64}\Z'
)


def validate_image(image: Any) -> str:
    """Accept only the exact official digest-pinned CNPG PostgreSQL 16.x ref."""
    if not isinstance(image, str) or not image or len(image) > 256:
        raise ValueError('image must be an explicitly supplied digest-pinned CNPG PostgreSQL 16.x reference')
    if not _PG_IMAGE_RE.fullmatch(image):
        raise ValueError(
            'image must be ghcr.io/cloudnative-pg/postgresql:16.<x>-system-trixie'
            '@sha256:<64 lowercase hex>'
        )
    return image


def _domain(domain: Any) -> profiles.DomainProfile:
    if not isinstance(domain, str) or domain not in profiles.DOMAINS:
        raise ValueError('unknown CNPG backup domain')
    try:
        fixed = profiles.domain_profiles()
    except profiles.CnpgProfileError as error:
        raise ValueError('fixed CNPG domain mapping is invalid') from error
    profile = profiles.DOMAIN_PROFILES.get(domain)
    if (
        profile is None
        or len(fixed) != 4
        or tuple(item.domain for item in fixed) != profiles.DOMAINS
        or profile not in fixed
        or profile.primary_fqdn != (
            f'{profile.base}-rw.{profile.namespace}.svc.cluster.local'
        )
    ):
        raise ValueError('fixed CNPG domain mapping is invalid')
    return profile


def _name(profile: profiles.DomainProfile, run_id: Any) -> str:
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise ValueError('backup client needs a fresh bounded run ID')
    name = f'cnpg-backup-{profile.domain}-{run_id}'
    if len(name) > 63 or not _POD_NAME_RE.fullmatch(name):
        raise ValueError('backup client name is not a bounded DNS label')
    return name


def build_client(
    domain: str,
    run_id: str,
    image: str,
    lifetime: int = 900,
) -> dict[str, Any]:
    """Return the exact bounded source-only backup client Pod manifest."""
    profile = _domain(domain)
    name = _name(profile, run_id)
    validated_image = validate_image(image)
    if type(lifetime) is not int or not 30 <= lifetime <= MAX_CLIENT_LIFETIME:
        raise ValueError('backup client lifetime must be bounded')
    return {
        'apiVersion': 'v1',
        'kind': 'Pod',
        'metadata': {
            'name': name,
            'namespace': profiles.APP_NAMESPACE,
            'labels': {
                'app': profile.domain + '-migrate',
                'vault-backup-run': run_id,
            },
        },
        'spec': {
            'restartPolicy': 'Never',
            'activeDeadlineSeconds': lifetime,
            'terminationGracePeriodSeconds': 5,
            'automountServiceAccountToken': False,
            'enableServiceLinks': False,
            'securityContext': {
                'runAsNonRoot': True,
                'runAsUser': CLIENT_UID,
                'runAsGroup': CLIENT_UID,
                'seccompProfile': {'type': 'RuntimeDefault'},
            },
            'containers': [{
                'name': 'postgres-client',
                'image': validated_image,
                'imagePullPolicy': 'IfNotPresent',
                'command': ['sleep', str(lifetime)],
                'env': [
                    {
                        'name': 'PGPASSWORD',
                        'valueFrom': {
                            'secretKeyRef': {
                                'name': profile.domain + '-db',
                                'key': OWNER_SECRET_KEY,
                            },
                        },
                    },
                    {'name': 'PGCONNECT_TIMEOUT', 'value': '5'},
                    {'name': 'PGSSLMODE', 'value': 'verify-full'},
                    {'name': 'PGSSLROOTCERT', 'value': CA_CERT_PATH},
                ],
                'securityContext': {
                    'allowPrivilegeEscalation': False,
                    'readOnlyRootFilesystem': True,
                    'capabilities': {'drop': ['ALL']},
                },
                'resources': {
                    'requests': {'cpu': '10m', 'memory': '16Mi'},
                    'limits': {'cpu': '250m', 'memory': '128Mi'},
                },
                'volumeMounts': [{
                    'name': CA_VOLUME_NAME,
                    'mountPath': CA_MOUNT_PATH,
                    'readOnly': True,
                }],
                # Do not publish this client as a ready Service endpoint.
                'readinessProbe': {
                    'exec': {'command': ['false']},
                    'periodSeconds': 5,
                },
            }],
            'volumes': [{
                'name': CA_VOLUME_NAME,
                'configMap': {
                    'name': profile.domain + CA_CONFIGMAP_SUFFIX,
                    'defaultMode': 0o444,
                    'items': [{'key': CA_KEY, 'path': CA_KEY}],
                },
            }],
        },
    }


def _connection(profile: profiles.DomainProfile) -> list[str]:
    return [
        '-h', profile.primary_fqdn,
        '-p', str(preflight.PRIMARY_PORT),
        '-U', profile.owner,
        '-d', profile.database,
    ]


SQL_OBSERVATION = (
    "SELECT json_build_object("
    "'database',current_database(),"
    "'authenticated_role',session_user,"
    "'pg_is_in_recovery',pg_is_in_recovery(),"
    "'server_ip',host(inet_server_addr()),"
    "'server_port',inet_server_port(),"
    "'ssl',(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())"
    ") WHERE current_user=session_user;"
)


def observe_argv(domain: str, run_id: str) -> list[str]:
    """Return argv for the narrow authenticated SQL identity observation."""
    profile = _domain(domain)
    return [
        '-n', profiles.APP_NAMESPACE,
        'exec', _name(profile, run_id),
        '-c', 'postgres-client',
        '--',
        'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
        *_connection(profile),
        '-c', SQL_OBSERVATION,
    ]


def transfer_argv(
    plan: preflight.BackupRestorePlan,
    run_id: str,
    *,
    restore: bool = False,
) -> list[str]:
    """Return argv only; no command execution or secret value is produced.

    The plan must match the fixed domain CNPG ``-rw`` Service, owner role,
    database and bounds.  The returned restore command is only for a separately
    verified fresh empty target; it preserves ownership by authenticating as
    the exact domain owner, rejects any error, and imports no historical
    cross-cluster ACLs.  No destructive DDL, drop, clean or partial restore
    handling is included; the caller must quiesce writes and recheck the same
    primary before and after each operation.
    """
    if not isinstance(plan, preflight.BackupRestorePlan) or type(restore) is not bool:
        raise ValueError('verified typed preflight and explicit operation required')
    profile = _domain(plan.domain)
    if (
        plan.namespace != profile.namespace
        or plan.service_name != profile.base + preflight.SERVICE_SUFFIX
        or plan.service_address != profile.primary_fqdn
        or plan.database != profile.database
        or plan.role != profile.owner
        or plan.port != preflight.PRIMARY_PORT
        or plan.source_only is not True
        or plan.recheck_before_and_after is not True
    ):
        raise ValueError('primary preflight does not match domain backup client')
    prefix = ['-n', profiles.APP_NAMESPACE, 'exec']
    if restore:
        prefix.append('-i')
    prefix += [_name(profile, run_id), '-c', 'postgres-client', '--']
    if restore:
        return prefix + [
            'pg_restore', '--no-owner', '--no-acl', '--exit-on-error', '--single-transaction',
            *_connection(profile),
        ]
    return prefix + ['pg_dump', '--format=custom', *_connection(profile)]


__all__ = [
    'ACTIVATION_PERFORMED',
    'CA_CERT_PATH',
    'CA_CONFIGMAP_SUFFIX',
    'CA_KEY',
    'CA_MOUNT_PATH',
    'CA_VOLUME_NAME',
    'CALLER_REQUIREMENTS',
    'CLIENT_UID',
    'MAX_CLIENT_LIFETIME',
    'OWNER_SECRET_KEY',
    'POSTGRES_IMAGE_REPOSITORY',
    'POSTGRES_IMAGE_TAG',
    'SQL_OBSERVATION',
    'build_client',
    'observe_argv',
    'transfer_argv',
    'validate_image',
]
