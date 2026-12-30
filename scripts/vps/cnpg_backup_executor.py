"""Source-only primary-aware CNPG binary logical dump executor.

This is an unactivated executor for one fixed CNPG domain.  It writes only a
custom-format PostgreSQL dump to its binary standard output so the caller can
pipe that stream into ``scripts/vps/encrypted_backup.py``.  It never writes or
activates the ``.env.cnpg`` marker, never restores, never performs cutover or
rollback, and never changes the standalone NATS or inactive SIEM profile.

The caller must already hold the VPS operation lock and quiesce/freeze all
writers around this command.  The executor:

* resolves only an explicit active marker profile or a clearly marked
  stage-only profile built for synthetic tests;
* refuses to reuse an existing client Pod by checking exact absence through
  ``kubectl get pod NAME --ignore-not-found -o json`` and distinguishing a
  successful absent result from every command/API failure;
* builds the reviewed client Pod manifest with
  ``cnpg_backup_client.build_client`` and creates it through JSON stdin;
* records the exact created Pod UID and waits, with bounded retries, for the
  Pod phase and ``postgres-client`` container to be running (the intentional
  false readiness probe is never required to pass);
* gathers the exact fixed primary ``-rw`` Service, its owned EndpointSlice
  list and its own cluster-labeled Pod list as JSON, independently observes
  authenticated SQL identity through ``cnpg_backup_client.observe_argv`` and
  validates the combined preflight plan before the dump;
* rechecks the same client Pod UID and repeats the full primary/SQL preflight
  after the dump, refusing any primary, Service, EndpointSlice or identity
  change;
* streams the binary stdout of ``pg_dump`` directly to the supplied output
  stream without capturing, logging or storing plaintext, prints no URL or
  Secret value and returns nonzero on every failure so ``encrypted_backup.py``
  deletes incomplete output; and
* attempts bounded cleanup on both success and failure paths using the exact
  Pod UID as an API DeleteOptions UID precondition so a foreign replacement with
  the same name is not deleted.  An observed UID mismatch fails closed.

Limit that remains pending: the helper is source-only and is not wired into
``backup.sh`` or ``cluster.py``.  Existing backup configuration/restore code
must later call this executor only when a valid active marker exists, include
the marker-defined operator and PostgreSQL image refs in backup configuration,
and ensure restore never targets the old singleton Service.  No automatic restore,
cutover or activation is implemented here.
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.vps import cnpg_active_profile as active_profile  # noqa: E402
from scripts.vps import cnpg_backup_client as backup_client  # noqa: E402
from scripts.vps import cnpg_backup_preflight as preflight  # noqa: E402
from scripts.vps import cnpg_four_profile as profiles  # noqa: E402

KUBECTL = ('k3s', 'kubectl')
APP_NAMESPACE = profiles.APP_NAMESPACE
DEFAULT_CLIENT_LIFETIME = 900
MIN_CLIENT_LIFETIME = 30
MAX_CLIENT_LIFETIME = backup_client.MAX_CLIENT_LIFETIME
READY_ATTEMPTS = 30
MAX_READY_ATTEMPTS = 120
READY_RETRY_SECONDS = 2.0
SQL_ATTEMPTS = 30
MAX_SQL_ATTEMPTS = 120
SQL_RETRY_SECONDS = 2.0
GET_TIMEOUT = 30
CREATE_TIMEOUT = 30
OBSERVE_TIMEOUT = 30
DELETE_KUBECTL_TIMEOUT = 60
DELETE_RUN_TIMEOUT = 75
TERMINATION_TIMEOUT = 5
MAX_CAPTURE_CHARS = 2 * 1024 * 1024
MAX_SQL_CHARS = 16 * 1024
MAX_MANIFEST_CHARS = 64 * 1024
MAX_UID_CHARS = 128
ACTIVATION_PERFORMED = False
RESTORE_IMPLEMENTED = False
MARKER_WRITTEN = False


class CnpgBackupExecutorError(RuntimeError):
    """A sanitized backup executor failure; never includes secret material."""


CNPGBackupExecutorError = CnpgBackupExecutorError


def _fail(message: str) -> None:
    raise CnpgBackupExecutorError(message)


@dataclass(frozen=True)
class BackupExecution:
    """Sanitized report of one dump attempt; contains no dump or credentials."""

    domain: str
    run_id: str
    pod_name: str
    pod_uid: str
    profile_active_marker: bool
    profile_source: str
    stage_only: bool
    activation_performed: bool = False
    marker_written: bool = False
    restore_performed: bool = False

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
            'activation_performed': self.activation_performed,
            'marker_written': self.marker_written,
            'restore_performed': self.restore_performed,
        }


def _domain_profile(domain: Any) -> profiles.DomainProfile:
    if not isinstance(domain, str) or domain not in profiles.DOMAINS:
        _fail('domain must be one fixed CNPG domain')
    try:
        fixed = profiles.domain_profiles()
    except profiles.CnpgProfileError:
        _fail('fixed CNPG domain mapping is invalid')
    profile = profiles.DOMAIN_PROFILES.get(domain)
    if (
        profile is None
        or len(fixed) != 4
        or tuple(item.domain for item in fixed) != profiles.DOMAINS
        or profile not in fixed
        or profile.primary_fqdn != f'{profile.base}-rw.{profile.namespace}.svc.cluster.local'
    ):
        _fail('fixed CNPG domain mapping is invalid')
    return profile


def _validated_profile(profile: Any) -> active_profile.CnpgActiveProfile:
    if not isinstance(profile, active_profile.CnpgActiveProfile):
        _fail('verified CNPG active or stage-only profile required')
    try:
        backup_client.validate_image(profile.postgres_image)
    except ValueError:
        _fail('CNPG profile postgres image is invalid')
    if profile.domains != profiles.DOMAINS or len(profile.domains) != 4:
        _fail('CNPG profile must cover all four fixed domains')
    return profile


def _bounded_uid(value: Any, label: str = 'backup client Pod UID') -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_UID_CHARS
        or value != value.strip()
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        _fail(f'{label} is malformed')
    return value


def _default_run(command: list[str], *, input_text: str | None = None, timeout: Any = None):
    return subprocess.run(
        [str(part) for part in command],
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def _default_popen(command: list[str], *, stdout: Any):
    return subprocess.Popen(
        [str(part) for part in command],
        stdin=subprocess.DEVNULL,
        stdout=stdout,
        stderr=subprocess.DEVNULL,
        close_fds=True,
    )


def _output_text(result: Any, label: str, max_chars: int) -> str:
    stdout = getattr(result, 'stdout', '')
    if stdout is None:
        return ''
    if isinstance(stdout, bytes):
        try:
            text = stdout.decode('utf-8')
        except UnicodeDecodeError:
            _fail(f'{label} output is not valid UTF-8')
    elif isinstance(stdout, str):
        text = stdout
    else:
        _fail(f'{label} output is malformed')
    if len(text) > max_chars:
        _fail(f'{label} output exceeds the bounded size')
    return text


def _capture(
    run: Callable[..., Any],
    command: list[str],
    *,
    label: str,
    input_text: str | None = None,
    timeout: Any = None,
    max_chars: int = MAX_CAPTURE_CHARS,
) -> tuple[int, str]:
    try:
        result = run([str(part) for part in command], input_text=input_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        _fail(f'{label} timed out')
    except CnpgBackupExecutorError:
        raise
    except (OSError, subprocess.SubprocessError):
        _fail(f'{label} could not run')
    code = getattr(result, 'returncode', None)
    if type(code) is not int:
        _fail(f'{label} returned malformed status')
    return code, _output_text(result, label, max_chars)


def _reject_constant(_value: str) -> None:
    _fail('JSON observation contains a non-finite number')


def _without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail('JSON observation contains a duplicate key')
        result[key] = value
    return result


def _parse_json_object(raw: str, label: str) -> dict[str, Any]:
    if not raw.strip():
        _fail(f'{label} is empty')
    if '\x00' in raw:
        _fail(f'{label} contains a NUL byte')
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_without_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except CnpgBackupExecutorError:
        raise
    except (json.JSONDecodeError, RecursionError, UnicodeError):
        _fail(f'{label} is not valid JSON')
    if not isinstance(parsed, Mapping):
        _fail(f'{label} must be a JSON object')
    return dict(parsed)


def _parse_client_pod(
    raw: str,
    pod_name: str,
    domain: str,
    run_id: str,
    *,
    expected_uid: str | None = None,
    label: str = 'backup client Pod',
    allow_terminating: bool = False,
) -> tuple[dict[str, Any], str]:
    obj = _parse_json_object(raw, label)
    if obj.get('apiVersion') != 'v1' or obj.get('kind') != 'Pod':
        _fail(f'{label} must be a core/v1 Pod')
    metadata = obj.get('metadata')
    if not isinstance(metadata, Mapping):
        _fail(f'{label} metadata is malformed')
    if metadata.get('name') != pod_name or metadata.get('namespace') != APP_NAMESPACE:
        _fail(f'{label} identity does not match the owned client Pod')
    if metadata.get('deletionTimestamp') is not None and not allow_terminating:
        _fail(f'{label} is being deleted')
    labels = metadata.get('labels')
    if (
        not isinstance(labels, Mapping)
        or labels.get('app') != f'{domain}-migrate'
        or labels.get('vault-backup-run') != run_id
    ):
        _fail(f'{label} labels do not match the owned backup run')
    uid = _bounded_uid(metadata.get('uid'), f'{label} UID')
    if expected_uid is not None and uid != expected_uid:
        _fail('backup client Pod UID changed')
    return obj, uid


def _client_running(obj: Mapping[str, Any]) -> bool:
    status = obj.get('status')
    if not isinstance(status, Mapping):
        _fail('backup client Pod status is malformed')
    phase = status.get('phase')
    if phase in ('Failed', 'Succeeded', 'Unknown'):
        _fail(f'backup client Pod entered terminal phase {phase}')
    if phase != 'Running':
        return False
    statuses = status.get('containerStatuses')
    if not isinstance(statuses, list) or len(statuses) > 16:
        _fail('backup client Pod container statuses are malformed')
    matches = []
    for entry in statuses:
        if not isinstance(entry, Mapping) or not isinstance(entry.get('name'), str):
            _fail('backup client Pod container statuses are malformed')
        if entry.get('name') == 'postgres-client':
            matches.append(entry)
    if len(matches) > 1:
        _fail('backup client Pod has duplicate postgres-client statuses')
    if not matches:
        return False
    state = matches[0].get('state')
    if not isinstance(state, Mapping):
        _fail('backup client container state is malformed')
    if 'terminated' in state:
        _fail('backup client container terminated')
    if 'running' in state:
        if not isinstance(state.get('running'), Mapping):
            _fail('backup client container running state is malformed')
        return True
    if 'waiting' in state:
        if not isinstance(state.get('waiting'), Mapping):
            _fail('backup client container waiting state is malformed')
        return False
    return False


def _get_pod(
    run: Callable[..., Any],
    domain: str,
    run_id: str,
    pod_name: str,
    *,
    expected_uid: str | None = None,
    ignore_not_found: bool = False,
    label: str = 'backup client Pod lookup',
    allow_terminating: bool = False,
) -> tuple[dict[str, Any], str] | None:
    command = [
        *KUBECTL, '-n', APP_NAMESPACE, 'get', 'pod', pod_name,
    ]
    if ignore_not_found:
        command.append('--ignore-not-found')
    command += ['-o', 'json']
    code, stdout = _capture(run, command, label=label, timeout=GET_TIMEOUT)
    if code != 0:
        _fail(f'{label} failed')
    if not stdout.strip():
        if ignore_not_found:
            return None
        _fail('backup client Pod is missing')
    return _parse_client_pod(
        stdout, pod_name, domain, run_id,
        expected_uid=expected_uid, label=label, allow_terminating=allow_terminating,
    )


def _check_client_absent(run: Callable[..., Any], pod_name: str) -> None:
    command = [
        *KUBECTL, '-n', APP_NAMESPACE, 'get', 'pod', pod_name,
        '--ignore-not-found', '-o', 'json',
    ]
    code, stdout = _capture(
        run, command, label='backup client Pod absence check', timeout=GET_TIMEOUT,
    )
    if code != 0:
        _fail('could not verify backup client Pod absence')
    if stdout.strip():
        _fail('backup client Pod already exists; refusing to reuse or replace it')


def _create_client_pod(
    run: Callable[..., Any],
    domain: str,
    run_id: str,
    pod_name: str,
    manifest_json: str,
) -> str:
    command = [
        *KUBECTL, '-n', APP_NAMESPACE, 'create', '-f', '-', '-o', 'json',
    ]
    code, stdout = _capture(
        run, command, label='backup client Pod creation',
        input_text=manifest_json, timeout=CREATE_TIMEOUT,
    )
    if code != 0:
        _fail('failed to create backup client Pod')
    _, uid = _parse_client_pod(
        stdout, pod_name, domain, run_id, label='created backup client Pod',
    )
    return uid


def _wait_client_running(
    run: Callable[..., Any],
    domain: str,
    run_id: str,
    pod_name: str,
    uid: str,
    *,
    attempts: int,
    retry_delay: Any,
    sleep: Callable[[Any], Any],
) -> None:
    for attempt in range(attempts):
        if attempt and retry_delay:
            try:
                sleep(retry_delay)
            except Exception:
                _fail('backup client Pod wait was interrupted')
        current = _get_pod(
            run, domain, run_id, pod_name,
            expected_uid=uid, ignore_not_found=True,
            label='backup client Pod status',
        )
        if current is None:
            _fail('backup client Pod disappeared before becoming running')
        if _client_running(current[0]):
            return
    _fail('backup client container did not become running within bounded retries')


def _verify_client_uid(
    run: Callable[..., Any],
    domain: str,
    run_id: str,
    pod_name: str,
    uid: str,
    *,
    label: str,
) -> None:
    current = _get_pod(
        run, domain, run_id, pod_name,
        expected_uid=uid, ignore_not_found=True, label=label,
    )
    if current is None:
        _fail('backup client Pod disappeared during backup')


def _observe_sql(
    domain: str,
    run_id: str,
    *,
    run: Callable[..., Any],
    attempts: int,
    retry_delay: Any,
    sleep: Callable[[Any], Any],
) -> preflight.SqlObservation:
    command = [*KUBECTL, *backup_client.observe_argv(domain, run_id)]
    for attempt in range(attempts):
        try:
            code, stdout = _capture(
                run, command, label='SQL primary observation',
                timeout=OBSERVE_TIMEOUT, max_chars=MAX_SQL_CHARS,
            )
            if code != 0:
                _fail('SQL primary observation command failed')
            observation = _parse_json_object(stdout, 'SQL primary observation')
            return preflight.verify_sql_observation(domain, observation)
        except (CnpgBackupExecutorError, ValueError, TypeError, KeyError):
            if attempt + 1 < attempts and retry_delay:
                try:
                    sleep(retry_delay)
                except Exception:
                    _fail('SQL primary observation retry was interrupted')
    _fail('could not observe authenticated SQL primary identity within bounded retries')


def _get_json(
    run: Callable[..., Any],
    command: list[str],
    label: str,
) -> dict[str, Any]:
    code, stdout = _capture(
        run, command, label=label, timeout=OBSERVE_TIMEOUT,
    )
    if code != 0:
        _fail(f'{label} failed')
    return _parse_json_object(stdout, label)


def _gather_observations(
    domain: str,
    run_id: str,
    *,
    run: Callable[..., Any],
    attempts: int,
    retry_delay: Any,
    sleep: Callable[[Any], Any],
) -> dict[str, Any]:
    domain_profile = _domain_profile(domain)
    service_name = domain_profile.base + preflight.SERVICE_SUFFIX
    service = _get_json(
        run,
        [
            *KUBECTL, '-n', domain_profile.namespace,
            'get', 'service', service_name, '-o', 'json',
        ],
        'primary Service observation',
    )
    endpoint_slices = _get_json(
        run,
        [
            *KUBECTL, '-n', domain_profile.namespace,
            'get', 'endpointslices',
            '-l', f'{preflight.SERVICE_NAME_LABEL}={service_name}',
            '-o', 'json',
        ],
        'primary EndpointSlice observation',
    )
    pods = _get_json(
        run,
        [
            *KUBECTL, '-n', domain_profile.namespace,
            'get', 'pods',
            '-l', f'{preflight.CLUSTER_LABEL}={domain_profile.base}',
            '-o', 'json',
        ],
        'primary Pod observations',
    )
    sql_observation = _observe_sql(
        domain, run_id, run=run, attempts=attempts,
        retry_delay=retry_delay, sleep=sleep,
    )
    return {
        'service': service,
        'pods': pods,
        'sql_observation': sql_observation,
        'endpoint_slices': endpoint_slices,
    }


def _build_plan(domain: str, observations: Mapping[str, Any]) -> preflight.BackupRestorePlan:
    try:
        return preflight.build_backup_plan(domain, **observations)
    except preflight.CnpgBackupPreflightError as error:
        _fail(f'CNPG primary preflight failed: {error}')


def _recheck_plan(
    plan: preflight.BackupRestorePlan,
    observations: Mapping[str, Any],
) -> None:
    try:
        preflight.recheck_backup_plan(plan, **observations)
    except preflight.CnpgBackupPreflightError as error:
        _fail(f'CNPG primary post-dump check failed: {error}')


def _dump_argv(
    domain: str,
    plan: preflight.BackupRestorePlan,
    run_id: str,
) -> list[str]:
    try:
        transfer = backup_client.transfer_argv(plan, run_id, restore=False)
    except ValueError as error:
        _fail(f'CNPG dump command validation failed: {error}')
    if 'pg_restore' in transfer or '--clean' in transfer or '--drop' in transfer:
        _fail('CNPG executor refused a non-dump transfer command')
    return [*KUBECTL, *transfer]


def _terminate_process(process: Any) -> None:
    try:
        process.terminate()
    except OSError:
        pass
    try:
        process.wait(timeout=TERMINATION_TIMEOUT)
        return
    except subprocess.TimeoutExpired:
        pass
    except OSError:
        _fail('logical dump process could not be stopped')
    try:
        process.kill()
    except OSError:
        pass
    try:
        process.wait(timeout=TERMINATION_TIMEOUT)
    except (subprocess.TimeoutExpired, OSError):
        _fail('logical dump process could not be stopped')


def _stream_dump(
    command: list[str],
    *,
    output: Any,
    popen: Callable[..., Any],
    timeout: Any,
) -> None:
    try:
        process = popen(command, stdout=output)
    except (OSError, subprocess.SubprocessError):
        _fail('logical dump process could not start')
    try:
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            _terminate_process(process)
        except CnpgBackupExecutorError:
            _fail('logical dump timed out and could not be stopped')
        _fail('logical dump timed out')
    except OSError:
        try:
            _terminate_process(process)
        except CnpgBackupExecutorError:
            _fail('logical dump failed and could not be stopped')
        _fail('logical dump process failed')
    if type(code) is not int:
        _fail('logical dump process returned malformed status')
    if code != 0:
        _fail(f'logical dump failed with status {code}')
    flush = getattr(output, 'flush', None)
    if callable(flush):
        try:
            flush()
        except (OSError, ValueError):
            _fail('logical dump output could not be flushed')


def _cleanup_client_pod(
    run: Callable[..., Any],
    domain: str,
    run_id: str,
    pod_name: str,
    uid: str,
) -> None:
    current = _get_pod(
        run, domain, run_id, pod_name,
        ignore_not_found=True, label='backup client Pod cleanup lookup',
    )
    if current is None:
        return
    _, current_uid = current
    if current_uid != uid:
        _fail('refusing to delete a replacement backup client Pod with a different UID')
    # Send real DeleteOptions to the API. A Pod manifest's metadata.uid
    # is NOT forwarded as a deletion precondition by ordinary kubectl delete.
    delete_options = json.dumps({
        'apiVersion': 'v1',
        'kind': 'DeleteOptions',
        'preconditions': {'uid': uid},
    }, separators=(',', ':'), sort_keys=True)
    command = [
        *KUBECTL, '-n', APP_NAMESPACE, 'delete',
        '--raw', f'/api/v1/namespaces/{APP_NAMESPACE}/pods/{pod_name}',
        '-f', '-', f'--request-timeout={DELETE_KUBECTL_TIMEOUT}s',
    ]
    code, _ = _capture(
        run, command, label='backup client Pod cleanup delete',
        input_text=delete_options, timeout=DELETE_RUN_TIMEOUT,
    )
    if code != 0:
        _fail('backup client Pod cleanup failed')
    deadline = time.monotonic() + DELETE_KUBECTL_TIMEOUT
    while True:
        current = _get_pod(run, domain, run_id, pod_name,
                           ignore_not_found=True, label='backup client Pod cleanup confirmation',
                           allow_terminating=True)
        if current is None:
            return
        if current[1] != uid:
            _fail('replacement backup client Pod observed after cleanup')
        if time.monotonic() >= deadline:
            _fail('backup client Pod cleanup confirmation timed out')
        time.sleep(1)


def _validate_lifetime(lifetime: Any) -> int:
    if type(lifetime) is not int or not MIN_CLIENT_LIFETIME <= lifetime <= MAX_CLIENT_LIFETIME:
        _fail('backup client lifetime must be bounded')
    return lifetime


def _validate_attempts(attempts: Any, label: str, maximum: int) -> int:
    if type(attempts) is not int or not 1 <= attempts <= maximum:
        _fail(f'{label} must be bounded')
    return attempts


def _validate_dump_timeout(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
        _fail('dump timeout must be positive and bounded')
    if value > MAX_CLIENT_LIFETIME + 30:
        _fail('dump timeout must be positive and bounded')
    return value


def execute_dump(
    domain: str,
    profile: active_profile.CnpgActiveProfile,
    *,
    run_id: str | None = None,
    output: Any = None,
    lifetime: int = DEFAULT_CLIENT_LIFETIME,
    run: Callable[..., Any] | None = None,
    popen: Callable[..., Any] | None = None,
    sleep: Callable[[Any], Any] | None = None,
    ready_attempts: int = READY_ATTEMPTS,
    sql_attempts: int = SQL_ATTEMPTS,
    retry_delay: Any = READY_RETRY_SECONDS,
    dump_timeout: Any = None,
) -> BackupExecution:
    """Stream one verified primary-aware binary dump to ``output``.

    ``profile`` must be a validated ``CnpgActiveProfile`` from the optional
    active marker or an explicit stage-only synthetic profile; the report
    preserves which one was used.  All external commands and waits are
    injectable for mock tests.  A nonzero failure raises
    ``CnpgBackupExecutorError`` after bounded cleanup is attempted.
    """
    validated_profile = _validated_profile(profile)
    domain_profile = _domain_profile(domain)
    validated_lifetime = _validate_lifetime(lifetime)
    validated_ready_attempts = _validate_attempts(
        ready_attempts, 'ready attempts', MAX_READY_ATTEMPTS,
    )
    validated_sql_attempts = _validate_attempts(
        sql_attempts, 'SQL attempts', MAX_SQL_ATTEMPTS,
    )
    validated_dump_timeout = _validate_dump_timeout(dump_timeout)
    if run_id is None:
        run_id = secrets.token_hex(8)
    if not isinstance(run_id, str):
        _fail('backup run ID must be a bounded fresh identifier')

    runner = _default_run if run is None else run
    stream_popen = _default_popen if popen is None else popen
    sleeper = time.sleep if sleep is None else sleep
    stream = getattr(sys.stdout, 'buffer', sys.stdout) if output is None else output

    try:
        manifest = backup_client.build_client(
            domain, run_id, validated_profile.postgres_image, validated_lifetime,
        )
    except ValueError as error:
        _fail(f'CNPG backup client manifest invalid: {error}')
    manifest_json = json.dumps(manifest, separators=(',', ':'), sort_keys=True)
    if len(manifest_json) > MAX_MANIFEST_CHARS:
        _fail('backup client manifest exceeds the bounded size')
    metadata = manifest.get('metadata', {})
    pod_name = metadata.get('name')
    if not isinstance(pod_name, str) or not pod_name:
        _fail('backup client manifest has no Pod name')

    _check_client_absent(runner, pod_name)
    created_uid = _create_client_pod(
        runner, domain, run_id, pod_name, manifest_json,
    )

    primary_error: BaseException | None = None
    execution: BackupExecution | None = None
    try:
        _wait_client_running(
            runner, domain, run_id, pod_name, created_uid,
            attempts=validated_ready_attempts,
            retry_delay=retry_delay, sleep=sleeper,
        )
        before = _gather_observations(
            domain, run_id, run=runner,
            attempts=validated_sql_attempts,
            retry_delay=retry_delay, sleep=sleeper,
        )
        plan = _build_plan(domain, before)
        dump_command = _dump_argv(domain, plan, run_id)

        _verify_client_uid(
            runner, domain, run_id, pod_name, created_uid,
            label='backup client Pod pre-dump verification',
        )
        _stream_dump(
            dump_command, output=stream, popen=stream_popen,
            timeout=(
                validated_lifetime + 30
                if validated_dump_timeout is None
                else validated_dump_timeout
            ),
        )
        _verify_client_uid(
            runner, domain, run_id, pod_name, created_uid,
            label='backup client Pod post-dump verification',
        )
        after = _gather_observations(
            domain, run_id, run=runner,
            attempts=validated_sql_attempts,
            retry_delay=retry_delay, sleep=sleeper,
        )
        _recheck_plan(plan, after)
        execution = BackupExecution(
            domain=domain_profile.domain,
            run_id=run_id,
            pod_name=pod_name,
            pod_uid=created_uid,
            profile_active_marker=validated_profile.active_marker,
            profile_source=validated_profile.source,
            stage_only=validated_profile.stage_only,
            activation_performed=False,
            marker_written=False,
            restore_performed=False,
        )
    except BaseException as error:
        primary_error = error

    cleanup_error: CnpgBackupExecutorError | None = None
    try:
        _cleanup_client_pod(runner, domain, run_id, pod_name, created_uid)
    except CnpgBackupExecutorError as error:
        cleanup_error = error
    except BaseException:
        cleanup_error = CnpgBackupExecutorError('backup client Pod cleanup failed')

    if primary_error is not None:
        if isinstance(primary_error, (KeyboardInterrupt, SystemExit)):
            if cleanup_error is not None:
                raise primary_error from None
            raise primary_error
        if isinstance(primary_error, CnpgBackupExecutorError):
            message = str(primary_error)
        else:
            message = 'CNPG backup execution failed'
        if cleanup_error is not None:
            raise CnpgBackupExecutorError(f'{message}; {cleanup_error}') from None
        if isinstance(primary_error, CnpgBackupExecutorError):
            raise primary_error
        raise CnpgBackupExecutorError(message) from None
    if cleanup_error is not None:
        raise cleanup_error
    if execution is None:
        _fail('CNPG backup execution did not complete')
    return execution


execute_backup = execute_dump
run_dump = execute_dump


def run_backup_dump(
    domain: str,
    *,
    root: Any = active_profile.ROOT,
    stage_only: bool = False,
    stage_only_postgres_image: Any = None,
    stage_only_operator_image: Any = None,
    **kwargs: Any,
) -> BackupExecution:
    """Resolve active marker or explicit stage-only profile and stream a dump."""
    profile = active_profile.resolve_profile(
        root,
        stage_only=stage_only,
        stage_only_postgres_image=stage_only_postgres_image,
        stage_only_operator_image=stage_only_operator_image,
    )
    return execute_dump(domain, profile, **kwargs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Stream a verified primary-aware CNPG binary logical dump to stdout',
    )
    parser.add_argument('domain', choices=profiles.DOMAINS)
    parser.add_argument('--root', default=str(active_profile.ROOT))
    parser.add_argument('--run-id', default=None)
    parser.add_argument('--client-lifetime', type=int, default=DEFAULT_CLIENT_LIFETIME)
    parser.add_argument('--stage-only', action='store_true')
    parser.add_argument('--stage-only-postgres-image', default=None)
    parser.add_argument('--stage-only-operator-image', default=None)
    args = parser.parse_args(argv)

    try:
        profile = active_profile.resolve_profile(
            Path(args.root),
            stage_only=args.stage_only,
            stage_only_postgres_image=args.stage_only_postgres_image,
            stage_only_operator_image=args.stage_only_operator_image,
        )
        execute_dump(
            args.domain,
            profile,
            run_id=args.run_id,
            lifetime=args.client_lifetime,
            output=getattr(sys.stdout, 'buffer', sys.stdout),
        )
        return 0
    except (CnpgBackupExecutorError, active_profile.CnpgActiveProfileError) as error:
        print(f'CNPG backup executor failed: {error}', file=sys.stderr)
        return 1
    except Exception:
        print('CNPG backup executor failed', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())


__all__ = [
    'ACTIVATION_PERFORMED',
    'APP_NAMESPACE',
    'BackupExecution',
    'CNPGBackupExecutorError',
    'CnpgBackupExecutorError',
    'CREATE_TIMEOUT',
    'DEFAULT_CLIENT_LIFETIME',
    'DELETE_KUBECTL_TIMEOUT',
    'DELETE_RUN_TIMEOUT',
    'GET_TIMEOUT',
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
    'READY_ATTEMPTS',
    'READY_RETRY_SECONDS',
    'RESTORE_IMPLEMENTED',
    'SQL_ATTEMPTS',
    'SQL_RETRY_SECONDS',
    'TERMINATION_TIMEOUT',
    'execute_backup',
    'execute_dump',
    'main',
    'run_backup_dump',
    'run_dump',
]
