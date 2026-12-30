"""Source-only fresh-target CNPG logical restore executor.

This unactivated executor performs one logical ``pg_restore`` into one fixed
CloudNativePG domain only when the caller explicitly supplies an authorized,
caller-owned fresh-target plan and a binary plaintext stream previously
verified from the authenticated encrypted backup pipeline.  It never reads an
archive path, decrypts, authenticates an archive itself, connects to the
network directly, writes or activates the ``.env.cnpg`` marker, starts the
application, changes NATS or SIEM, falls back to another topology, or retries
an ambiguous restore.

The caller must already hold the operation lock and quiesce/freeze all writers
and runtime clients.  The executor:

* accepts only an exact active-marker or stage-only CNPG profile and one fixed
  domain, and requires an explicit ``BackupRestorePlan`` whose domain, owner,
  database and fixed ``-rw`` Service identity match the live primary both
  before and after restore;
* reuses the reviewed backup executor internals for client Pod absence,
  manifest creation, UID checks, readiness, primary Service/EndpointSlice/Pod
  and authenticated TLS owner identity observation, and exact-UID cleanup via
  real DeleteOptions UID preconditions;
* before restore checks through authenticated catalog SQL in the newly
  created owner client that only the expected ``public`` schema exists beyond
  PostgreSQL system schemas and extension-owned objects, that no non-extension
  user relations, sequences, functions or types exist in user schemas, and
  that no other runtime client backend is active on the exact database;
* streams the caller's binary input stream directly into ``pg_restore`` with
  ``--no-owner``, ``--no-acl``, ``--exit-on-error`` and
  ``--single-transaction`` as produced by ``backup_client.transfer_argv``,
  rejects destructive options, bounds execution with a timeout, discards child
  stderr and never exposes credentials;
* after restore confirms the same primary identity and verifies that user
  tables exist, leaving the application stopped.  Any failed, timed-out or
  ambiguous restore requires the operator to discard the fresh target or
  explicitly verify recovery; the executor never retries onto a partially
  restored or valid target; and
* attempts bounded cleanup on every path after creation using the exact Pod
  UID so a same-name foreign replacement is never deleted.

Live wiring, marker activation, application start, cutover, rollback and
actual acceptance of a restore/whole-stack deployment remain pending separate
reviewed work.  No automatic fallback, retry, activation or application start
is implemented here.  No live execution is performed by this source module.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.vps import cnpg_active_profile as active_profile  # noqa: E402
from scripts.vps import cnpg_backup_client as backup_client  # noqa: E402
from scripts.vps import cnpg_backup_executor as backup_executor  # noqa: E402
from scripts.vps import cnpg_backup_preflight as preflight  # noqa: E402

KUBECTL = backup_executor.KUBECTL
APP_NAMESPACE = backup_executor.APP_NAMESPACE
DEFAULT_CLIENT_LIFETIME = backup_executor.DEFAULT_CLIENT_LIFETIME
MIN_CLIENT_LIFETIME = backup_executor.MIN_CLIENT_LIFETIME
MAX_CLIENT_LIFETIME = backup_executor.MAX_CLIENT_LIFETIME
READY_ATTEMPTS = backup_executor.READY_ATTEMPTS
MAX_READY_ATTEMPTS = backup_executor.MAX_READY_ATTEMPTS
READY_RETRY_SECONDS = backup_executor.READY_RETRY_SECONDS
SQL_ATTEMPTS = backup_executor.SQL_ATTEMPTS
MAX_SQL_ATTEMPTS = backup_executor.MAX_SQL_ATTEMPTS
OBSERVE_TIMEOUT = backup_executor.OBSERVE_TIMEOUT
MAX_MANIFEST_CHARS = backup_executor.MAX_MANIFEST_CHARS
MAX_SQL_CHARS = backup_executor.MAX_SQL_CHARS
MAX_CAPTURE_CHARS = backup_executor.MAX_CAPTURE_CHARS
ACTIVATION_PERFORMED = False
MARKER_WRITTEN = False
WIRING_IMPLEMENTED = False

_SQL_IDENTITY_KEYS = (
    'database',
    'authenticated_role',
    'pg_is_in_recovery',
    'server_ip',
    'server_port',
    'ssl',
)
_FRESH_COUNT_KEYS = (
    'user_relations',
    'user_sequences',
    'user_functions',
    'user_types',
    'non_public_schemas',
    'client_backends',
)
_FRESH_KEYS = frozenset((
    *_SQL_IDENTITY_KEYS,
    *_FRESH_COUNT_KEYS,
    'public_schemas',
))
_POST_KEYS = frozenset((*_SQL_IDENTITY_KEYS, 'user_tables'))

FRESH_TARGET_SQL = (
    "SELECT json_build_object("
    "'database', current_database(),"
    "'authenticated_role', session_user,"
    "'pg_is_in_recovery', pg_is_in_recovery(),"
    "'server_ip', host(inet_server_addr()),"
    "'server_port', inet_server_port(),"
    "'ssl', (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),"
    "'client_backends', (SELECT count(*) FROM pg_stat_activity "
    "WHERE datname=current_database() AND pid<>pg_backend_pid() "
    "AND backend_type='client backend'),"
    "'non_public_schemas', (SELECT count(*) FROM pg_namespace n "
    "WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast','public') "
    "AND n.nspname NOT LIKE 'pg_temp_%' "
    "AND n.nspname NOT LIKE 'pg_toast_temp_%' "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE "
    "d.classid='pg_namespace'::regclass AND d.objid=n.oid AND d.deptype='e')),"
    "'public_schemas', (SELECT count(*) FROM pg_namespace n "
    "WHERE n.nspname='public' "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE "
    "d.classid='pg_namespace'::regclass AND d.objid=n.oid AND d.deptype='e')),"
    "'user_relations', (SELECT count(*) FROM pg_class c "
    "JOIN pg_namespace n ON n.oid=c.relnamespace "
    "WHERE c.relkind<>'S' "
    "AND n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') "
    "AND n.nspname NOT LIKE 'pg_temp_%' "
    "AND n.nspname NOT LIKE 'pg_toast_temp_%' "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE "
    "d.classid='pg_class'::regclass AND d.objid=c.oid AND d.deptype='e')),"
    "'user_sequences', (SELECT count(*) FROM pg_class c "
    "JOIN pg_namespace n ON n.oid=c.relnamespace "
    "WHERE c.relkind='S' "
    "AND n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') "
    "AND n.nspname NOT LIKE 'pg_temp_%' "
    "AND n.nspname NOT LIKE 'pg_toast_temp_%' "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE "
    "d.classid='pg_class'::regclass AND d.objid=c.oid AND d.deptype='e')),"
    "'user_functions', (SELECT count(*) FROM pg_proc p "
    "JOIN pg_namespace n ON n.oid=p.pronamespace "
    "WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') "
    "AND n.nspname NOT LIKE 'pg_temp_%' "
    "AND n.nspname NOT LIKE 'pg_toast_temp_%' "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE "
    "d.classid='pg_proc'::regclass AND d.objid=p.oid AND d.deptype='e')),"
    "'user_types', (SELECT count(*) FROM pg_type t "
    "JOIN pg_namespace n ON n.oid=t.typnamespace "
    "WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') "
    "AND n.nspname NOT LIKE 'pg_temp_%' "
    "AND n.nspname NOT LIKE 'pg_toast_temp_%' "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE "
    "d.classid='pg_type'::regclass AND d.objid=t.oid AND d.deptype='e'))"
    ") WHERE current_user=session_user"
)

POST_RESTORE_SQL = (
    "SELECT json_build_object("
    "'database', current_database(),"
    "'authenticated_role', session_user,"
    "'pg_is_in_recovery', pg_is_in_recovery(),"
    "'server_ip', host(inet_server_addr()),"
    "'server_port', inet_server_port(),"
    "'ssl', (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),"
    "'user_tables', (SELECT count(*) FROM pg_class c "
    "JOIN pg_namespace n ON n.oid=c.relnamespace "
    "WHERE c.relkind IN ('r','p') "
    "AND n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') "
    "AND n.nspname NOT LIKE 'pg_temp_%' "
    "AND n.nspname NOT LIKE 'pg_toast_temp_%' "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE "
    "d.classid='pg_class'::regclass AND d.objid=c.oid AND d.deptype='e'))"
    ") WHERE current_user=session_user"
)


class CnpgRestoreExecutorError(RuntimeError):
    """A sanitized restore executor failure; never includes secret material."""


CNPGRestoreExecutorError = CnpgRestoreExecutorError


def _fail(message: str) -> None:
    raise CnpgRestoreExecutorError(message)


@dataclass(frozen=True)
class RestoreExecution:
    """Sanitized report of one successful restore; contains no credentials."""

    domain: str
    run_id: str
    pod_name: str
    pod_uid: str
    profile_active_marker: bool
    profile_source: str
    stage_only: bool
    before_plan: preflight.BackupRestorePlan
    after_plan: preflight.BackupRestorePlan
    activation_performed: bool = False
    marker_written: bool = False
    restore_performed: bool = True

    @property
    def active_marker(self) -> bool:
        return self.profile_active_marker

    def as_dict(self) -> dict[str, Any]:
        return {
            'domain': self.domain,
            'run_id': self.run_id,
            'pod_name': self.pod_name,
            'pod_uid': self.pod_uid,
            'profile_active_marker': self.profile_active_marker,
            'profile_source': self.profile_source,
            'stage_only': self.stage_only,
            'before_plan': self.before_plan.as_dict(),
            'after_plan': self.after_plan.as_dict(),
            'activation_performed': self.activation_performed,
            'marker_written': self.marker_written,
            'restore_performed': self.restore_performed,
        }


def _validate_input_stream(stream: Any) -> Any:
    if stream is None or isinstance(stream, (str, bytes, bytearray, memoryview)):
        _fail('CNPG restore input must be a readable binary stream')
    if isinstance(stream, io.TextIOBase):
        _fail('CNPG restore input must be a binary stream')
    read = getattr(stream, 'read', None)
    if not callable(read):
        _fail('CNPG restore input must be a readable binary stream')
    if getattr(stream, 'closed', False):
        _fail('CNPG restore input stream is closed')
    readable = getattr(stream, 'readable', None)
    if callable(readable):
        try:
            if not readable():
                _fail('CNPG restore input must be a readable binary stream')
        except CnpgRestoreExecutorError:
            raise
        except Exception:
            _fail('CNPG restore input stream could not be inspected')
    return stream


def _validate_restore_timeout(value: Any) -> Any:
    try:
        return backup_executor._validate_dump_timeout(value)
    except backup_executor.CnpgBackupExecutorError:
        _fail('restore timeout must be positive and bounded')


def _restore_argv(
    domain: str,
    plan: preflight.BackupRestorePlan,
    run_id: str,
) -> list[str]:
    domain_profile = backup_executor._domain_profile(domain)
    if not isinstance(plan, preflight.BackupRestorePlan):
        _fail('restore requires an explicit caller-owned fresh-target plan')
    if plan.domain != domain_profile.domain:
        _fail('restore plan is for a different CNPG domain')
    try:
        transfer = backup_client.transfer_argv(plan, run_id, restore=True)
    except ValueError as error:
        _fail(f'CNPG restore command validation failed: {error}')
    if '--' not in transfer:
        _fail('CNPG restore command is malformed')
    after = transfer[transfer.index('--') + 1:]
    if not after or after[0] != 'pg_restore':
        _fail('CNPG restore command must launch pg_restore')
    required = {
        'pg_restore',
        '--no-owner',
        '--no-acl',
        '--exit-on-error',
        '--single-transaction',
    }
    if not required.issubset(set(after)) or '-i' not in transfer:
        _fail('CNPG restore command is missing required safe options')
    if 'pg_dump' in after:
        _fail('CNPG restore command unexpectedly contains pg_dump')
    forbidden = {
        '-c',
        '-C',
        '--clean',
        '--create',
        '--drop',
        '--if-exists',
        '--truncate',
    }
    if any(token in forbidden for token in after):
        _fail('CNPG restore command contains a forbidden destructive option')
    return [*KUBECTL, *transfer]


def _default_popen(command: list[str], *, stdin: Any):
    return subprocess.Popen(
        [str(part) for part in command],
        stdin=stdin,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
    )


def _stream_restore(
    command: list[str],
    *,
    input_stream: Any,
    popen: Callable[..., Any],
    timeout: Any,
) -> None:
    try:
        process = popen(command, stdin=input_stream)
    except (OSError, ValueError, subprocess.SubprocessError):
        _fail(
            'CNPG restore process could not start; the fresh target must be '
            'discarded by the operator or explicitly verified for recovery, '
            'and never retried'
        )
    try:
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            backup_executor._terminate_process(process)
        except backup_executor.CnpgBackupExecutorError:
            _fail(
                'CNPG restore timed out and could not be stopped; target state '
                'is ambiguous and requires operator discard or explicit '
                'verified recovery, never retry'
            )
        _fail(
            'CNPG restore timed out; target state is ambiguous and requires '
            'operator discard or explicit verified recovery, never retry'
        )
    except OSError:
        try:
            backup_executor._terminate_process(process)
        except backup_executor.CnpgBackupExecutorError:
            _fail(
                'CNPG restore failed and could not be stopped; target state is '
                'ambiguous and requires operator discard or explicit verified '
                'recovery, never retry'
            )
        _fail(
            'CNPG restore process failed; target state is ambiguous and '
            'requires operator discard or explicit verified recovery, never retry'
        )
    except BaseException as error:
        try:
            backup_executor._terminate_process(process)
        except backup_executor.CnpgBackupExecutorError:
            pass
        if isinstance(error, (KeyboardInterrupt, SystemExit)):
            raise
        _fail(
            'CNPG restore process could not be observed safely; target state '
            'is ambiguous and requires operator discard or explicit verified '
            'recovery, never retry'
        )
    if type(code) is not int:
        _fail(
            'CNPG restore process returned malformed status; target state is '
            'ambiguous and requires operator discard or explicit verified '
            'recovery, never retry'
        )
    if code != 0:
        _fail(
            f'CNPG restore failed with status {code}; the target must be '
            'discarded by the operator or explicitly verified for recovery, '
            'and must never be retried'
        )


def _sql_command(
    domain: str,
    run_id: str,
    query: str,
) -> list[str]:
    domain_profile = backup_executor._domain_profile(domain)
    return [
        *KUBECTL,
        '-n',
        APP_NAMESPACE,
        'exec',
        backup_client._name(domain_profile, run_id),
        '-c',
        'postgres-client',
        '--',
        'psql',
        '-X',
        '-A',
        '-t',
        '-v',
        'ON_ERROR_STOP=1',
        *backup_client._connection(domain_profile),
        '-c',
        query,
    ]


def _query_sql_json(
    domain: str,
    run_id: str,
    query: str,
    *,
    label: str,
    run: Callable[..., Any],
    attempts: int,
    retry_delay: Any,
    sleep: Callable[[Any], Any],
) -> dict[str, Any]:
    command = _sql_command(domain, run_id, query)
    for attempt in range(attempts):
        try:
            code, stdout = backup_executor._capture(
                run,
                command,
                label=label,
                timeout=OBSERVE_TIMEOUT,
                max_chars=MAX_SQL_CHARS,
            )
            if code != 0:
                _fail(f'{label} command failed')
            return backup_executor._parse_json_object(stdout, label)
        except (
            CnpgRestoreExecutorError,
            backup_executor.CnpgBackupExecutorError,
            ValueError,
            TypeError,
            KeyError,
        ):
            if attempt + 1 < attempts and retry_delay:
                try:
                    sleep(retry_delay)
                except Exception:
                    _fail(f'{label} retry was interrupted')
    _fail(f'{label} failed within bounded retries')


def _verify_sql_identity(
    domain: str,
    plan: preflight.BackupRestorePlan,
    observation: Mapping[str, Any],
    label: str,
) -> None:
    identity = {key: observation.get(key) for key in _SQL_IDENTITY_KEYS}
    try:
        sql_observation = preflight.verify_sql_observation(domain, identity)
    except preflight.CnpgBackupPreflightError as error:
        _fail(f'{label} identity check failed: {error}')
    if sql_observation.server_ip != plan.pod_ip or sql_observation.server_port != plan.port:
        _fail(f'{label} reached a different primary than the authorized plan')


def _validated_count(observation: Mapping[str, Any], key: str) -> int:
    value = observation.get(key)
    if type(value) is not int or value < 0:
        _fail('CNPG restore SQL observation count is malformed')
    return value


def _verify_fresh_observation(
    domain: str,
    plan: preflight.BackupRestorePlan,
    observation: dict[str, Any],
) -> None:
    if set(observation) != _FRESH_KEYS:
        _fail('CNPG restore fresh-target SQL observation has unexpected fields')
    _verify_sql_identity(domain, plan, observation, 'fresh-target SQL')
    found = [
        key for key in _FRESH_COUNT_KEYS
        if _validated_count(observation, key) != 0
    ]
    if 'client_backends' in found:
        _fail('CNPG restore target has active runtime clients')
    if found:
        _fail(
            'CNPG restore target is not fresh and empty: '
            + ', '.join(found)
        )
    if _validated_count(observation, 'public_schemas') != 1:
        _fail('CNPG restore target must contain exactly the expected public schema')


def _verify_post_observation(
    domain: str,
    plan: preflight.BackupRestorePlan,
    observation: dict[str, Any],
) -> None:
    if set(observation) != _POST_KEYS:
        _fail('CNPG restore post-check SQL observation has unexpected fields')
    _verify_sql_identity(domain, plan, observation, 'post-restore SQL')
    if _validated_count(observation, 'user_tables') <= 0:
        _fail('CNPG restore post-check found no user tables')


def _verify_fresh_target(
    domain: str,
    run_id: str,
    plan: preflight.BackupRestorePlan,
    *,
    run: Callable[..., Any],
    attempts: int,
    retry_delay: Any,
    sleep: Callable[[Any], Any],
) -> None:
    observation = _query_sql_json(
        domain,
        run_id,
        FRESH_TARGET_SQL,
        label='fresh-target SQL check',
        run=run,
        attempts=attempts,
        retry_delay=retry_delay,
        sleep=sleep,
    )
    _verify_fresh_observation(domain, plan, observation)


def _verify_restored_tables(
    domain: str,
    run_id: str,
    plan: preflight.BackupRestorePlan,
    *,
    run: Callable[..., Any],
    attempts: int,
    retry_delay: Any,
    sleep: Callable[[Any], Any],
) -> None:
    observation = _query_sql_json(
        domain,
        run_id,
        POST_RESTORE_SQL,
        label='post-restore SQL check',
        run=run,
        attempts=attempts,
        retry_delay=retry_delay,
        sleep=sleep,
    )
    _verify_post_observation(domain, plan, observation)


def _recheck_restored_plan(
    domain: str,
    plan: preflight.BackupRestorePlan,
    observations: Mapping[str, Any],
) -> preflight.BackupRestorePlan:
    try:
        after_plan = preflight.recheck_restore_plan(plan, **observations)
    except preflight.CnpgBackupPreflightError as error:
        _fail(f'CNPG primary post-restore check failed: {error}')
    if after_plan.domain != domain:
        _fail('CNPG post-restore primary plan changed domain')
    return after_plan


def _execute_restore(
    domain: str,
    profile: active_profile.CnpgActiveProfile,
    plan: preflight.BackupRestorePlan,
    input_stream: Any,
    *,
    run_id: str | None,
    lifetime: int,
    run: Callable[..., Any] | None,
    popen: Callable[..., Any] | None,
    sleep: Callable[[Any], Any] | None,
    ready_attempts: int,
    sql_attempts: int,
    retry_delay: Any,
    restore_timeout: Any,
) -> RestoreExecution:
    domain_profile = backup_executor._domain_profile(domain)
    validated_profile = backup_executor._validated_profile(profile)
    validated_lifetime = backup_executor._validate_lifetime(lifetime)
    validated_ready_attempts = backup_executor._validate_attempts(
        ready_attempts, 'ready attempts', MAX_READY_ATTEMPTS,
    )
    validated_sql_attempts = backup_executor._validate_attempts(
        sql_attempts, 'SQL attempts', MAX_SQL_ATTEMPTS,
    )
    validated_restore_timeout = _validate_restore_timeout(restore_timeout)
    stream = _validate_input_stream(input_stream)
    if run_id is None:
        run_id = secrets.token_hex(8)
    if not isinstance(run_id, str):
        _fail('restore run ID must be a bounded fresh identifier')
    restore_command = _restore_argv(domain, plan, run_id)

    runner = backup_executor._default_run if run is None else run
    stream_popen = _default_popen if popen is None else popen
    sleeper = time.sleep if sleep is None else sleep

    try:
        manifest = backup_client.build_client(
            domain, run_id, validated_profile.postgres_image, validated_lifetime,
        )
    except ValueError as error:
        _fail(f'CNPG restore client manifest invalid: {error}')
    manifest_json = json.dumps(manifest, separators=(',', ':'), sort_keys=True)
    if len(manifest_json) > MAX_MANIFEST_CHARS:
        _fail('restore client manifest exceeds the bounded size')
    metadata = manifest.get('metadata', {})
    pod_name = metadata.get('name')
    if not isinstance(pod_name, str) or not pod_name:
        _fail('restore client manifest has no Pod name')

    backup_executor._check_client_absent(runner, pod_name)
    created_uid = backup_executor._create_client_pod(
        runner, domain, run_id, pod_name, manifest_json,
    )

    primary_error: BaseException | None = None
    execution: RestoreExecution | None = None
    try:
        backup_executor._wait_client_running(
            runner,
            domain,
            run_id,
            pod_name,
            created_uid,
            attempts=validated_ready_attempts,
            retry_delay=retry_delay,
            sleep=sleeper,
        )
        backup_executor._verify_client_uid(
            runner,
            domain,
            run_id,
            pod_name,
            created_uid,
            label='restore client Pod pre-observation verification',
        )
        before_observations = backup_executor._gather_observations(
            domain,
            run_id,
            run=runner,
            attempts=validated_sql_attempts,
            retry_delay=retry_delay,
            sleep=sleeper,
        )
        before_plan = backup_executor._build_plan(domain, before_observations)
        if before_plan != plan:
            _fail('observed primary plan does not match the authorized fresh-target plan')
        backup_executor._verify_client_uid(
            runner,
            domain,
            run_id,
            pod_name,
            created_uid,
            label='restore client Pod pre-freshness verification',
        )
        _verify_fresh_target(
            domain,
            run_id,
            plan,
            run=runner,
            attempts=validated_sql_attempts,
            retry_delay=retry_delay,
            sleep=sleeper,
        )
        backup_executor._verify_client_uid(
            runner,
            domain,
            run_id,
            pod_name,
            created_uid,
            label='restore client Pod pre-restore verification',
        )
        _stream_restore(
            restore_command,
            input_stream=stream,
            popen=stream_popen,
            timeout=(
                validated_lifetime + 30
                if validated_restore_timeout is None
                else validated_restore_timeout
            ),
        )
        try:
            backup_executor._verify_client_uid(
                runner,
                domain,
                run_id,
                pod_name,
                created_uid,
                label='restore client Pod post-restore verification',
            )
            after_observations = backup_executor._gather_observations(
                domain,
                run_id,
                run=runner,
                attempts=validated_sql_attempts,
                retry_delay=retry_delay,
                sleep=sleeper,
            )
            after_plan = _recheck_restored_plan(domain, plan, after_observations)
            backup_executor._verify_client_uid(
                runner,
                domain,
                run_id,
                pod_name,
                created_uid,
                label='restore client Pod post-check verification',
            )
            _verify_restored_tables(
                domain,
                run_id,
                plan,
                run=runner,
                attempts=validated_sql_attempts,
                retry_delay=retry_delay,
                sleep=sleeper,
            )
        except (
            CnpgRestoreExecutorError,
            backup_executor.CnpgBackupExecutorError,
        ) as error:
            _fail(
                f'CNPG restore post-check failed: {error}; the restored target '
                'is ambiguous and must be discarded by the operator or '
                'explicitly verified for recovery; never retry'
            )
        execution = RestoreExecution(
            domain=domain_profile.domain,
            run_id=run_id,
            pod_name=pod_name,
            pod_uid=created_uid,
            profile_active_marker=validated_profile.active_marker,
            profile_source=validated_profile.source,
            stage_only=validated_profile.stage_only,
            before_plan=before_plan,
            after_plan=after_plan,
            activation_performed=False,
            marker_written=False,
            restore_performed=True,
        )
    except BaseException as error:
        primary_error = error

    cleanup_error: CnpgRestoreExecutorError | None = None
    try:
        backup_executor._cleanup_client_pod(
            runner, domain, run_id, pod_name, created_uid,
        )
    except backup_executor.CnpgBackupExecutorError as error:
        cleanup_error = CnpgRestoreExecutorError(str(error))
    except CnpgRestoreExecutorError as error:
        cleanup_error = error
    except BaseException:
        cleanup_error = CnpgRestoreExecutorError('restore client Pod cleanup failed')

    if primary_error is not None:
        if isinstance(primary_error, (KeyboardInterrupt, SystemExit)):
            if cleanup_error is not None:
                raise primary_error from None
            raise primary_error
        if isinstance(
            primary_error,
            (
                CnpgRestoreExecutorError,
                backup_executor.CnpgBackupExecutorError,
            ),
        ):
            message = str(primary_error)
        else:
            message = 'CNPG restore execution failed'
        if cleanup_error is not None:
            raise CnpgRestoreExecutorError(f'{message}; {cleanup_error}') from None
        if isinstance(primary_error, CnpgRestoreExecutorError):
            raise primary_error
        raise CnpgRestoreExecutorError(message) from None
    if cleanup_error is not None:
        raise cleanup_error
    if execution is None:
        _fail('CNPG restore execution did not complete')
    return execution


def execute_restore(
    domain: str,
    profile: active_profile.CnpgActiveProfile,
    plan: preflight.BackupRestorePlan,
    input_stream: Any,
    *,
    run_id: str | None = None,
    lifetime: int = DEFAULT_CLIENT_LIFETIME,
    run: Callable[..., Any] | None = None,
    popen: Callable[..., Any] | None = None,
    sleep: Callable[[Any], Any] | None = None,
    ready_attempts: int = READY_ATTEMPTS,
    sql_attempts: int = SQL_ATTEMPTS,
    retry_delay: Any = READY_RETRY_SECONDS,
    restore_timeout: Any = None,
) -> RestoreExecution:
    """Restore one verified binary stream into an explicit fresh CNPG target.

    ``plan`` must be the caller-owned preflight plan for the exact fixed domain
    primary and must match the live Service UID, owned EndpointSlice target,
    primary Pod and authenticated TLS owner identity before and after restore.
    ``input_stream`` must already be an authenticated, decrypted binary stream
    from the caller's encrypted backup pipeline; the caller must hold the
    operation lock and quiesce/freeze all writers and runtime clients.  The
    executor creates its own bounded client Pod, verifies the fresh empty target
    and resulting tables, cleans up by exact UID on all paths, and never writes
    the active marker, starts the application, falls back, or retries an
    ambiguous restore.
    """
    try:
        return _execute_restore(
            domain,
            profile,
            plan,
            input_stream,
            run_id=run_id,
            lifetime=lifetime,
            run=run,
            popen=popen,
            sleep=sleep,
            ready_attempts=ready_attempts,
            sql_attempts=sql_attempts,
            retry_delay=retry_delay,
            restore_timeout=restore_timeout,
        )
    except CnpgRestoreExecutorError:
        raise
    except backup_executor.CnpgBackupExecutorError as error:
        raise CnpgRestoreExecutorError(str(error)) from None


__all__ = [
    'ACTIVATION_PERFORMED',
    'APP_NAMESPACE',
    'CNPGRestoreExecutorError',
    'CnpgRestoreExecutorError',
    'DEFAULT_CLIENT_LIFETIME',
    'FRESH_TARGET_SQL',
    'KUBECTL',
    'MARKER_WRITTEN',
    'MAX_CLIENT_LIFETIME',
    'MAX_SQL_ATTEMPTS',
    'MAX_READY_ATTEMPTS',
    'MAX_CAPTURE_CHARS',
    'MAX_MANIFEST_CHARS',
    'MAX_SQL_CHARS',
    'MIN_CLIENT_LIFETIME',
    'OBSERVE_TIMEOUT',
    'POST_RESTORE_SQL',
    'READY_ATTEMPTS',
    'READY_RETRY_SECONDS',
    'SQL_ATTEMPTS',
    'RestoreExecution',
    'WIRING_IMPLEMENTED',
    'execute_restore',
]
