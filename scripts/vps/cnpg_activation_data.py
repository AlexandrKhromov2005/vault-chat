"""Frozen-source CNPG transfer callbacks. Invoke only under the activation lock.

No command is executed on import. The coordinator must authenticate a full
backup separately before calling these callbacks. Migration dumps are encrypted
with a new operation-local age identity; no plaintext is stored on disk.
The old database StatefulSets and PVCs are retained. Rollback is permitted only
before an active marker exists. After the marker, the coordinator must fail
closed and recover forward. No NATS/SIEM reconfiguration is performed.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import time
from typing import Any

from scripts.vps import (
    cnpg_activation as activation,
    cnpg_active_profile as active,
    cnpg_backup_client as client,
    cnpg_backup_executor as backup,
    cnpg_backup_preflight as preflight,
    cnpg_four_profile as profiles,
    cnpg_restore_executor as restore_executor,
)

NAMESPACE = profiles.APP_NAMESPACE
EDGE = 'vault-chat-edge'
DOMAINS = profiles.domain_profiles()
FINGERPRINT_SQL = """SELECT table_schema || '.' || table_name || ' ' || (xpath('/row/f/text()', query_to_xml(format(
 'SELECT count(*) || '' '' || md5(coalesce(string_agg(md5(t::text), '''' ORDER BY md5(t::text)), '''')) AS f FROM %I.%I t',
 table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables
 WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY 1"""
SEQUENCE_SQL = """SELECT schemaname || '.' || sequencename || ' ' || coalesce(last_value::text,'NULL') FROM pg_catalog.pg_sequences WHERE schemaname NOT IN ('pg_catalog','information_schema') ORDER BY 1;"""
CLIENT_SQL = """SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend';"""


class ActivationDataError(RuntimeError):
    """Sanitized data-migration failure."""


class OldWorkloadNotReady(ActivationDataError):
    """A transient readiness observation of an otherwise valid old workload."""


def fail(message):
    raise ActivationDataError(message)


def digest_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def digest_file(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def wait_until(observe, label, timeout=300, sleep=time.sleep):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = observe()
            if result:
                return result
        except (ActivationDataError, KeyError, TypeError, ValueError):
            pass
        sleep(3)
    fail('timed out verifying ' + label)


def fresh_restore_plan(d, profile):
    rid = secrets.token_hex(8)
    manifest = client.build_client(d.domain, rid, profile.postgres_image)
    name = manifest['metadata']['name']
    runner = backup._default_run
    backup._check_client_absent(runner, name)
    uid = backup._create_client_pod(runner, d.domain, rid, name, json.dumps(manifest))
    try:
        backup._wait_client_running(runner, d.domain, rid, name, uid, attempts=backup.READY_ATTEMPTS,
                                    retry_delay=backup.READY_RETRY_SECONDS, sleep=time.sleep)
        observations = backup._gather_observations(d.domain, rid, run=runner,
            attempts=backup.SQL_ATTEMPTS, retry_delay=backup.READY_RETRY_SECONDS, sleep=time.sleep)
        return preflight.build_restore_plan(d.domain, **observations)
    finally:
        backup._cleanup_client_pod(runner, d.domain, rid, name, uid)


class DataMigration:
    def __init__(self, *, root, profile, operation_id, kubectl, kubectl_command,
                 private_dir, verify_old_ready, run=subprocess.run, popen=subprocess.Popen):
        if not isinstance(profile, active.CnpgActiveProfile) or not profile.stage_only:
            fail('explicit stage-only CNPG profile required')
        if not isinstance(operation_id, str) or len(operation_id) != 32 or any(c not in '0123456789abcdef' for c in operation_id):
            fail('invalid migration operation ID')
        self.root, self.profile, self.operation_id = Path(root), profile, operation_id
        self.kubectl, self.kubectl_command = kubectl, kubectl_command
        self.private_dir = Path(private_dir)
        self.run, self.popen = run, popen
        if not callable(verify_old_ready):
            fail('explicit old application readiness verifier required')
        self.verify_old_ready = verify_old_ready
        self.snapshot = None
        self.identity = None
        self.recipient = None
        self.capture = None

    def _operation(self, operation_id):
        if operation_id != self.operation_id:
            fail('different migration operation')

    def _marker_absent(self):
        try:
            active.marker_path(self.root).lstat()
        except FileNotFoundError:
            return
        except OSError:
            fail('active marker is ambiguous')
        fail('active marker exists; legacy rollback forbidden')

    def k(self, *args, namespace=NAMESPACE, **kwargs):
        try:
            return self.kubectl(*args, namespace=namespace, capture=True, **kwargs)
        except Exception:
            fail('Kubernetes observation or operation failed')

    def get(self, *args, namespace=NAMESPACE):
        try:
            obj = json.loads(self.k('get', *args, '-o', 'json', namespace=namespace))
        except (ValueError, TypeError):
            fail('invalid Kubernetes observation')
        if not isinstance(obj, dict):
            fail('invalid Kubernetes object')
        return obj

    def _pvc(self, domain):
        name = f'data-{domain}-postgres-0'
        obj = self.get('pvc', name)
        meta = obj['metadata']
        if meta['name'] != name or meta['namespace'] != NAMESPACE or obj['status']['phase'] != 'Bound':
            fail('old database PVC is not bound to the exact identity')
        return meta['uid']

    def _replicas(self, kind, name, namespace=NAMESPACE, *, ready=True):
        obj = self.get(kind, name, namespace=namespace)
        meta = obj['metadata']
        n = obj['spec']['replicas']
        if meta['name'] != name or meta['namespace'] != namespace or type(n) is not int or n < 0:
            fail('invalid workload identity or replicas')
        if ready and n < 1:
            fail('expected old workload has no desired replicas')
        if ready and obj.get('status', {}).get('readyReplicas') != n:
            raise OldWorkloadNotReady(f'expected old workload is not ready: {namespace}/{kind}/{name}')
        return n

    def _workload_identity(self, kind, name, namespace=NAMESPACE):
        obj = self.get(kind, name, namespace=namespace)
        meta = obj['metadata']
        if meta['name'] != name or meta['namespace'] != namespace or not meta.get('uid'):
            fail('unexpected old workload identity')
        spec = dict(obj['spec'])
        # Scaling is the only permitted old workload spec change during transfer.
        spec.pop('replicas', None)
        return (meta['uid'], digest_text(json.dumps(spec, sort_keys=True, separators=(',', ':'))))

    def observe_sources(self):
        """Capture old ready topology before creating the durable journal."""
        self._marker_absent()
        old = {}
        for d in DOMAINS:
            if self._replicas('statefulset', d.domain + '-postgres') != 1:
                fail('old database must be the singleton profile')
            old[d.domain] = {'pvc_uid': self._pvc(d.domain),
                             'replicas': self._replicas('deployment', d.domain),
                             'db_identity': self._workload_identity('statefulset', d.domain + '-postgres'),
                             'app_identity': self._workload_identity('deployment', d.domain)}
        old['gateway'] = self._replicas('deployment', 'gateway')
        old['gateway_identity'] = self._workload_identity('deployment', 'gateway')
        old['haproxy'] = self._replicas('deployment', 'haproxy', EDGE)
        old['haproxy_identity'] = self._workload_identity('deployment', 'haproxy', EDGE)
        if self.snapshot is not None and old != self.snapshot:
            fail('old source topology changed after preflight')
        self.snapshot = old
        return old

    def wait_ready_sources(self, *, timeout=180, clock=time.monotonic, sleep=time.sleep):
        """Wait only for transient readiness; never retry topology/identity failures."""
        deadline = clock() + timeout
        while True:
            try:
                return self.observe_sources()
            except OldWorkloadNotReady:
                if clock() >= deadline:
                    raise
                sleep(min(3, max(0, deadline - clock())))

    def _require_snapshot(self):
        if self.snapshot is None:
            fail('old topology has not been observed')
        for d in DOMAINS:
            if self._pvc(d.domain) != self.snapshot[d.domain]['pvc_uid']:
                fail('old database PVC identity changed')
            if self._workload_identity('statefulset', d.domain + '-postgres') != self.snapshot[d.domain]['db_identity']:
                fail('old database workload changed')
            if self._workload_identity('deployment', d.domain) != self.snapshot[d.domain]['app_identity']:
                fail('old application workload changed')
        if self._workload_identity('deployment', 'gateway') != self.snapshot['gateway_identity']:
            fail('old gateway workload changed')
        if self._workload_identity('deployment', 'haproxy', EDGE) != self.snapshot['haproxy_identity']:
            fail('old edge workload changed')

    def _scale(self, kind, name, replicas, namespace=NAMESPACE):
        self.k('scale', f'{kind}/{name}', f'--replicas={replicas}', namespace=namespace)
        if replicas:
            self.k('rollout', 'status', f'{kind}/{name}', '--timeout=300s', namespace=namespace, timeout=320)
            if self._replicas(kind, name, namespace) != replicas:
                fail('workload replica restoration is incomplete')
        else:
            wait_until(lambda: not self.get('pods', '-l', 'app=' + name, namespace=namespace)['items']
                       and self._replicas(kind, name, namespace, ready=False) == 0,
                       name + ' freeze')

    def _old_sql(self, d, query):
        return self.k('exec', d.domain + '-postgres-0', '-c', 'postgres', '--',
                      'psql', '-XAt', '-v', 'ON_ERROR_STOP=1', '-U', d.owner,
                      '-d', d.database, '-c', query, timeout=120).strip()

    def _new_sql(self, d, pod, query):
        return self.k('exec', pod, '-c', 'postgres', '--', 'psql', '-XAt',
                      '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', d.database,
                      '-c', query, namespace=d.namespace, timeout=120).strip()

    def freeze_gateway(self, *, operation_id):
        self._operation(operation_id); self._require_snapshot()
        self._scale('deployment', 'gateway', 0)
        self._scale('deployment', 'haproxy', 0, EDGE)
        return activation.GatewayFrozenReceipt(operation_id=operation_id, state='verified')

    def _writers_frozen(self):
        for name in ('gateway', *(d.domain for d in DOMAINS)):
            if self._replicas('deployment', name, ready=False) != 0 or self.get('pods', '-l', 'app=' + name)['items']:
                fail('application writers are not frozen')
        if self._replicas('deployment', 'haproxy', EDGE, ready=False) != 0:
            fail('public edge is not frozen')
        for d in DOMAINS:
            if self._old_sql(d, CLIENT_SQL) != '0':
                fail('old DB still has runtime clients')

    def freeze_writers(self, *, operation_id):
        self._operation(operation_id); self._require_snapshot()
        for d in DOMAINS:
            self._scale('deployment', d.domain, 0)
        self._writers_frozen()
        return activation.WritersFrozenReceipt(operation_id=operation_id, active_writers=0, state='verified')

    def _prepare_private(self):
        # Caller provides a fresh path inside an operator-owned directory.
        if self.identity is not None:
            fail('migration identity already exists; refusing reuse')
        parent = self.private_dir.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
            fail('private migration parent must be root-owned and non-writable by others')
        self.private_dir.mkdir(mode=0o700, exist_ok=False)
        self.identity = self.private_dir / 'migration.agekey'
        self._checked(['age-keygen', '-o', str(self.identity)])
        self.identity.chmod(0o600)
        p = self._checked(['age-keygen', '-y', str(self.identity)], capture=True)
        self.recipient = p.stdout.decode('ascii').strip()
        if not self.recipient.startswith('age1') or len(self.recipient) > 128:
            fail('invalid migration age recipient')

    def _checked(self, args, *, capture=False):
        try:
            p = self.run(args, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, timeout=120)
            if p.returncode != 0:
                fail('migration cryptographic operation failed')
            return p
        except (OSError, subprocess.SubprocessError):
            fail('migration cryptographic operation failed')

    def _archive(self, d):
        return self.private_dir / (d.domain + '.dump.age')

    def _dump(self, d):
        path = self._archive(d)
        source = target = None
        try:
            with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
                source = self.popen(self.kubectl_command('exec', d.domain + '-postgres-0',
                    '-c', 'postgres', '--', 'pg_dump', '-U', d.owner, '-Fc', d.database),
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                target = self.popen(['age', '--encrypt', '--recipient', self.recipient],
                    stdin=source.stdout, stdout=out, stderr=subprocess.DEVNULL)
                source.stdout.close()
                if target.wait(timeout=600) or source.wait(timeout=60):
                    fail('encrypted source dump failed')
                out.flush(); os.fsync(out.fileno())
        except (OSError, subprocess.SubprocessError):
            fail('encrypted source dump failed')
        finally:
            for process in (source, target):
                if process is not None and process.poll() is None:
                    process.kill(); process.wait()
        if path.stat().st_size <= 100:
            fail('encrypted source dump is unexpectedly small')
        self._checked(['age', '--decrypt', '--identity', str(self.identity), str(path)])
        return digest_file(path)

    def capture_sources(self, *, operation_id):
        self._operation(operation_id); self._require_snapshot(); self._writers_frozen()
        self._prepare_private()
        captured = []
        for d in DOMAINS:
            fingerprint = self._old_sql(d, FINGERPRINT_SQL)
            sequence = self._old_sql(d, SEQUENCE_SQL)
            if not fingerprint:
                fail('source database fingerprint is empty')
            archive_sha = self._dump(d)
            if fingerprint != self._old_sql(d, FINGERPRINT_SQL) or sequence != self._old_sql(d, SEQUENCE_SQL):
                fail('old source changed while capturing archive')
            captured.append(activation.DomainCapture(d.domain, self.snapshot[d.domain]['pvc_uid'],
                           archive_sha, digest_text(fingerprint), digest_text(sequence)))
        self.capture = activation.CaptureReceipt(operation_id, tuple(captured))
        return self.capture

    def _fresh_plan(self, d):
        return fresh_restore_plan(d, self.profile)

    def restore(self, *, operation_id, profile, backup, capture):
        self._operation(operation_id); self._require_snapshot(); self._writers_frozen()
        if profile != self.profile or capture != self.capture or not isinstance(backup, activation.BackupReceipt):
            fail('restore proof does not match the captured operation')
        restored = []
        for d, c in zip(DOMAINS, capture.domains, strict=True):
            path = self._archive(d)
            if digest_file(path) != c.dump_sha256:
                fail('encrypted migration dump changed')
            args = ['age', '--decrypt', '--identity', str(self.identity), str(path)]
            self._checked(args)
            plan = self._fresh_plan(d)
            with self.popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as stream:
                try:
                    report = restore_executor.execute_restore(d.domain, profile, plan, stream.stdout)
                finally:
                    stream.stdout.close()
                if stream.wait(timeout=60):
                    fail('migration archive authentication failed during restore')
            if not report.restore_performed or report.before_plan != report.after_plan:
                fail('exact restored primary proof mismatch')
            pods = self.get('pods', '-l', 'cnpg.io/cluster=' + d.base, namespace=d.namespace)['items']
            if len(pods) != 3:
                fail('expected three restored database members')
            members = []
            for pod in pods:
                meta = pod['metadata']; name = meta['name']
                member_role = meta['labels'].get('cnpg.io/instanceRole')
                def match():
                    return digest_text(self._new_sql(d, name, FINGERPRINT_SQL)) == c.fingerprint and digest_text(self._new_sql(d, name, SEQUENCE_SQL)) == c.sequence
                wait_until(match, d.domain + ' replica fingerprint', timeout=180)
                members.append(activation.MemberRestoreProof(name, meta['uid'], member_role, c.fingerprint, c.sequence))
            if digest_text(self._old_sql(d, FINGERPRINT_SQL)) != c.fingerprint or digest_text(self._old_sql(d, SEQUENCE_SQL)) != c.sequence:
                fail('old source changed after restore')
            restored.append(activation.RestoredDomain(d.domain, profile.postgres_image, tuple(members)))
        return activation.RestoreReceipt(operation_id, tuple(restored))

    def fence_old(self, *, operation_id, capture):
        self._operation(operation_id); self._require_snapshot(); self._writers_frozen()
        if capture != self.capture:
            fail('fence proof does not match captured sources')
        for d in DOMAINS:
            self._scale('statefulset', d.domain + '-postgres', 0)
        self._require_snapshot()
        return activation.FenceReceipt(operation_id, tuple(
            activation.DomainFenceProof(d.domain, self._pvc(d.domain)) for d in DOMAINS))

    def rollback(self, *, operation_id, profile, capture):
        """Restore only the original old topology; never delete staged resources."""
        self._operation(operation_id); self._marker_absent(); self._require_snapshot()
        if profile != self.profile:
            fail('different migration profile')
        for d in DOMAINS:
            self._scale('statefulset', d.domain + '-postgres', 1)
        self._require_snapshot()
        for d in DOMAINS:
            self._scale('deployment', d.domain, self.snapshot[d.domain]['replicas'])
        self._scale('deployment', 'gateway', self.snapshot['gateway'])
        self._scale('deployment', 'haproxy', self.snapshot['haproxy'], EDGE)
        self._require_snapshot()
        self._marker_absent()
        # The injected check must exercise old application dependencies and
        # public readiness; a rollout alone does not establish recovery.
        if self.verify_old_ready() is not True:
            fail('old application readiness was not verified')
        return activation.RollbackReceipt(operation_id=operation_id, domains=tuple(
            activation.RollbackDomainProof(d.domain, self._pvc(d.domain)) for d in DOMAINS))
