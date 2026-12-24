#!/usr/bin/env python3
"""Disposable #363 Patroni HA kind-lab acceptance; no production changes."""
import argparse
import json
import os
import re
import secrets
import socket
import stat
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAMESPACE, SERVICE, STATEFULSET = 'vault-ha-lab', 'chat-postgres-ha', 'chat-postgres-ha'
IMAGE = 'vault-chat/patroni:course-ha-lab'
KIND_CONFIG, MANIFEST = 'deployments/k8s/ha-lab/kind.yaml', 'deployments/k8s/ha-lab/patroni-chat.yaml'
MAX_TIMEOUT = 900


class CommandError(RuntimeError):
    pass


class NotReady(RuntimeError):
    pass


def expect(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait(condition, message):
    if not condition:
        raise NotReady(message)


def rows_expected(rows):
    return [f'{row_id}:{value}' for row_id, value in sorted(rows)]


def values_sql(rows):
    # These are generated test markers, never external SQL input.
    for row_id, value in rows:
        expect(type(row_id) is int and row_id > 0 and isinstance(value, str) and
               re.fullmatch(r'[a-z-]+[0-9a-f]{16}', value) is not None, 'invalid synthetic row')
    return ', '.join(f"({row_id}, '{value}')" for row_id, value in rows)


def validate_host(host):
    expect(host.startswith('unix:///'), '--docker-host must be an absolute unix:// endpoint')
    path = host[len('unix://'):]
    expect(os.path.isabs(path) and len(path) > 1 and '\n' not in host and '\r' not in host,
           '--docker-host must be an absolute unix:// endpoint')


class Lab:
    def __init__(self, docker_host, keep, worker_lab=False, isolated_vm=False):
        self.docker_host, self.keep = docker_host, keep
        self.worker_lab = worker_lab
        self.isolated_vm = isolated_vm
        self.db_role = "worker" if worker_lab else "control-plane"
        self.kind_config = "deployments/k8s/ha-lab/kind-workers.yaml" if worker_lab else KIND_CONFIG
        self.cluster = f'vault-ha-{secrets.token_hex(6)}'
        self.directory = Path(tempfile.mkdtemp(prefix=f'{self.cluster}-'))
        os.chmod(self.directory, 0o700)
        self.kubeconfig = self.directory / 'kubeconfig'
        self.env = dict(os.environ)
        self.env.pop('DOCKER_CONTEXT', None)
        self.env['DOCKER_HOST'] = docker_host
        self.env['KIND_EXPERIMENTAL_PROVIDER'] = 'docker'
        self.node_ids, self.cluster_records, self.owned_ids = {}, {}, []
        self.ownership_verified = self.create_attempted = False
        self.metrics = {}

    def run(self, argv, *, timeout, input_text=None):
        expect(isinstance(timeout, (int, float)) and 0 < timeout <= MAX_TIMEOUT, 'unbounded command deadline')
        try:
            process = subprocess.run([str(part) for part in argv], cwd=ROOT, env=self.env, input=input_text,
                                     text=True, capture_output=True, timeout=timeout, shell=False)
        except subprocess.TimeoutExpired as error:
            raise CommandError(f'{Path(argv[0]).name} timed out') from error
        if process.returncode != 0:
            if argv[0] == 'kind' and argv[1] == 'create':
                print(process.stderr[-12000:], file=sys.stderr, flush=True)
            # Never include input or output: commands may carry secrets.
            raise CommandError(f'{Path(argv[0]).name} exited {process.returncode}')
        return process

    def docker(self, *arguments, timeout=120):
        return self.run(['docker', '--host', self.docker_host, *arguments], timeout=timeout)

    def kind(self, *arguments, timeout=300):
        return self.run(['kind', *arguments], timeout=timeout)

    def kubectl(self, *arguments, timeout=120, input_text=None):
        return self.run(['kubectl', '--kubeconfig', str(self.kubeconfig),
                         '--context', f'kind-{self.cluster}', *arguments],
                        timeout=timeout, input_text=input_text)

    def preflight(self):
        validate_host(self.docker_host)
        info = json.loads(self.docker('info', '--format', '{{json .}}', timeout=60).stdout)
        options = info.get('SecurityOptions')
        options = [options] if isinstance(options, str) else options
        rootless = isinstance(options, list) and any('rootless' in str(item).lower() for item in options)
        if self.isolated_vm:
            # Explicit, additional safeguards for a dedicated disposable QEMU guest.
            # Never grant this exception to a workstation or a remote Docker context.
            marker = Path('/run/vault-ha-disposable')
            mode = marker.lstat()
            expect(os.geteuid() == 0 and socket.gethostname() == 'vault-k3s-test' and
                   self.docker_host == 'unix:///var/run/docker.sock' and
                   stat.S_ISREG(mode.st_mode) and mode.st_uid == 0 and stat.S_IMODE(mode.st_mode) == 0o400,
                   'isolated VM marker or identity invalid')
            virt = self.run(['systemd-detect-virt'], timeout=10).stdout.strip()
            expect(virt == 'qemu', 'isolated VM must be a QEMU guest')
        else:
            expect(rootless, 'only a rootless Docker daemon is accepted')
        existing = {line.strip() for line in self.kind('get', 'clusters', timeout=60).stdout.splitlines()
                    if line.strip()}
        expect(self.cluster not in existing, 'generated kind cluster name already exists')

    def inspect_nodes(self, ids):
        data = json.loads(self.docker('inspect', *ids, timeout=60).stdout)
        expect(isinstance(data, list) and len(data) == len(ids), 'unexpected docker inspect result')
        records = {}
        for item in data:
            container_id, name = item.get('Id'), (item.get('Name') or '').lstrip('/')
            labels = (item.get('Config') or {}).get('Labels') or {}
            expect(container_id in ids and name and all(container_id != v[0] for v in records.values()),
                   'invalid owned node container identity')
            expect(labels.get('io.x-k8s.kind.cluster') == self.cluster, 'node cluster label mismatch')
            role = labels.get('io.x-k8s.kind.role')
            expect(role in ('control-plane', 'worker', 'external-load-balancer'), 'unexpected cluster container role')
            records[name] = (container_id, role)
        expect(len(records) == len(ids), 'duplicate owned node names')
        return records

    def verify_ownership(self, initial=False):
        listing = self.docker('ps', '-aq', '--no-trunc', '--filter',
                              f'label=io.x-k8s.kind.cluster={self.cluster}', timeout=60).stdout
        ids = [line.strip() for line in listing.splitlines() if line.strip()]
        if initial:
            expect(len(ids) in ((4, 5) if self.worker_lab else (3, 4)), 'unexpected owned cluster node count')
        else:
            expect(set(ids) == set(self.owned_ids), 'owned container set changed')
        records = self.inspect_nodes(ids)
        nodes = {name: item[0] for name, item in records.items() if item[1] == self.db_role}
        expect(len(nodes) == 3, 'expected three database nodes')
        control_planes = sum(role == 'control-plane' for _, role in records.values())
        expect(control_planes == (1 if self.worker_lab else 3), 'unexpected control plane count')
        expect(sum(role == 'external-load-balancer' for _, role in records.values()) <= 1, 'unexpected load balancer count')
        if initial:
            self.node_ids, self.cluster_records, self.owned_ids = nodes, records, sorted(ids)
            self.ownership_verified = True
        else:
            expect(records == self.cluster_records and nodes == self.node_ids, 'owned node records changed')

    def owned_node_id(self, node_name):
        expect(node_name in self.node_ids and self.node_ids[node_name] in self.owned_ids,
               'pod node is not an owned kind node')
        container_id = self.node_ids[node_name]
        item = json.loads(self.docker('inspect', container_id, timeout=60).stdout)[0]
        labels = (item.get('Config') or {}).get('Labels') or {}
        expect(item.get('Id') == container_id and (item.get('Name') or '').lstrip('/') == node_name,
               'owned node container identity changed')
        expect(labels.get('io.x-k8s.kind.cluster') == self.cluster, 'node cluster label changed')
        expect(labels.get('io.x-k8s.kind.role') == self.db_role, 'node role label changed')
        return container_id

    def create_cluster(self):
        self.create_attempted = True
        print(f'creating isolated cluster {self.cluster}', file=sys.stderr, flush=True)
        self.kind('create', 'cluster', '--name', self.cluster, '--config', self.kind_config,
                  '--kubeconfig', str(self.kubeconfig), '--wait', '10m', timeout=900)
        expect(self.kubeconfig.is_file(), 'private kubeconfig was not created')
        os.chmod(self.kubeconfig, 0o600)
        self.verify_ownership(initial=True)
        print('isolated cluster ownership verified', file=sys.stderr, flush=True)
        self.kind('load', 'docker-image', IMAGE, '--name', self.cluster, timeout=900)
        for node in self.node_ids:
            self.owned_node_id(node)
            self.kubectl('label', 'node', node, 'vault-ha-db=true', timeout=60)

    def deploy_workload(self):
        self.kubectl('create', 'namespace', NAMESPACE, timeout=60)
        secret = {
            'apiVersion': 'v1', 'kind': 'Secret', 'type': 'Opaque',
            'metadata': {'name': 'patroni-chat-auth', 'namespace': NAMESPACE},
            'stringData': {
                'superuser-password': secrets.token_urlsafe(32),
                'replication-password': secrets.token_urlsafe(32),
                'rewind-password': secrets.token_urlsafe(32),
            },
        }
        self.kubectl('create', '-f', '-', input_text=json.dumps(secret), timeout=60)
        del secret
        self.kubectl('apply', '-f', MANIFEST, timeout=120)
        print('Patroni StatefulSet applied', file=sys.stderr, flush=True)
        self.kubectl('rollout', 'status', f'statefulset/{STATEFULSET}', '-n', NAMESPACE,
                     '--timeout=750s', timeout=780)
        self.kubectl('wait', '--for=condition=Ready', 'pod', '-l',
                     'application=patroni,cluster-name=chat-postgres-ha', '-n', NAMESPACE,
                     '--timeout=120s', timeout=150)

    def local_sql(self, pod, sql):
        return self.kubectl('-n', NAMESPACE, 'exec', pod, '--', 'psql', '-X', '-U', 'postgres',
                            '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-At', '-c', sql,
                            timeout=30).stdout

    def service_sql(self, pod, sql):
        return self.kubectl(
            '-n', NAMESPACE, 'exec', '-i', pod, '--', 'sh', '-ec',
            'PGPASSWORD="$PATRONI_SUPERUSER_PASSWORD" exec psql -h chat-postgres-ha '
            '-U postgres -d postgres -v ON_ERROR_STOP=1 -At',
            input_text=sql, timeout=30).stdout

    def is_recovery(self, pod):
        value = self.local_sql(pod, 'SELECT pg_is_in_recovery()').strip()
        wait(value in ('t', 'f'), 'unexpected pg_is_in_recovery result')
        return value == 't'

    def endpoint_addresses(self):
        data = json.loads(self.kubectl('-n', NAMESPACE, 'get', 'endpoints', SERVICE,
                                       '-o', 'json', timeout=60).stdout)
        return [address['ip'] for subset in data.get('subsets') or []
                for address in subset.get('addresses') or [] if address.get('ip')]

    def pod_records(self):
        data = json.loads(self.kubectl('-n', NAMESPACE, 'get', 'pods', '-l',
                                       'application=patroni,cluster-name=chat-postgres-ha',
                                       '-o', 'json', timeout=60).stdout)
        records = []
        for pod in data.get('items') or []:
            metadata, spec, status = pod.get('metadata') or {}, pod.get('spec') or {}, pod.get('status') or {}
            ready = any(c.get('type') == 'Ready' and c.get('status') == 'True'
                        for c in status.get('conditions') or [])
            records.append({'name': metadata.get('name'), 'node': spec.get('nodeName'),
                            'ip': status.get('podIP'), 'ready': ready, 'phase': status.get('phase')})
        return records

    def wait_for(self, description, timeout, check):
        deadline, last = time.monotonic() + timeout, 'not ready'
        while True:
            try:
                result = check()
                if result:
                    return result
            except (NotReady, CommandError, ValueError, KeyError) as error:
                last = f'{type(error).__name__}: {error}'
            if time.monotonic() >= deadline:
                raise RuntimeError(f'timed out waiting for {description}: {last}')
            time.sleep(1)

    def roles(self, pods):
        return {pod['name']: self.is_recovery(pod['name']) for pod in pods}

    def check_steady(self):
        pods = self.pod_records()
        wait(len(pods) == 3 and all(p['ready'] and p['phase'] == 'Running' for p in pods),
             'expected three ready PG pods')
        nodes = [pod['node'] for pod in pods]
        wait(len(set(nodes)) == 3 and set(nodes) == set(self.node_ids),
             'PG pods are not on three distinct owned nodes')
        for node in nodes:
            self.owned_node_id(node)
        roles = self.roles(pods)
        primaries = [pod for pod in pods if roles[pod['name']] is False]
        replicas = [pod for pod in pods if roles[pod['name']] is True]
        wait(len(primaries) == 1 and len(replicas) == 2, 'expected one primary and two replicas')
        primary = primaries[0]
        states = [line.strip() for line in self.local_sql(
            primary['name'], 'SELECT sync_state FROM pg_stat_replication').splitlines() if line.strip()]
        wait(len(states) == 2 and 'sync' in states, 'no synchronous replication member')
        addresses = self.endpoint_addresses()
        wait(len(addresses) == 1 and addresses[0] == primary['ip'],
             'endpoint does not publish one primary address')
        return {'pods': pods, 'primary': primary, 'replicas': replicas}

    def read_rows(self, pod):
        return self.service_sql(pod, "SELECT id || ':' || value FROM patroni_ha_lab ORDER BY id;").splitlines()

    def failover_ready(self, survivors, expected_rows):
        roles = self.roles(survivors)
        primaries = [pod for pod in survivors if roles[pod['name']] is False]
        replicas = [pod for pod in survivors if roles[pod['name']] is True]
        wait(len(primaries) == 1 and len(replicas) == 1, 'new primary not elected')
        primary, executor = primaries[0], replicas[0]['name']
        addresses = self.endpoint_addresses()
        wait(len(addresses) == 1 and addresses[0] == primary['ip'],
             'endpoint does not target new primary')
        wait(self.read_rows(executor) == expected_rows, 'acknowledged rows are not yet readable')
        return {'primary': primary, 'non_primary': executor}

    def rejoin_ready(self, pod_names, crashed_node, expected_rows):
        pods = self.pod_records()
        wait(len(pods) == 3 and {pod['name'] for pod in pods} == set(pod_names), 'original PG pods not present')
        wait(all(pod['ready'] and pod['phase'] == 'Running' for pod in pods),
             'PG pods are not ready after rejoin')
        nodes = [pod['node'] for pod in pods]
        wait(len(set(nodes)) == 3 and set(nodes) == set(self.node_ids),
             'PG pods are not on three distinct owned nodes')
        former = [pod for pod in pods if pod['node'] == crashed_node]
        wait(len(former) == 1, 'former node has no single PG pod')
        roles = self.roles(pods)
        primaries = [pod for pod in pods if roles[pod['name']] is False]
        replicas = [pod for pod in pods if roles[pod['name']] is True]
        wait(len(primaries) == 1 and len(replicas) == 2, 'expected one primary and two replicas after rejoin')
        wait(roles[former[0]['name']] is True, 'former node did not rejoin as replica')
        rows = self.local_sql(former[0]['name'], "SELECT id || ':' || value FROM patroni_ha_lab ORDER BY id;").splitlines()
        wait(rows == expected_rows, 'former primary has not replayed post-failover data')
        states = self.local_sql(primaries[0]['name'], 'SELECT sync_state FROM pg_stat_replication').splitlines()
        wait(len(states) == 2 and 'sync' in states, 'replication redundancy was not restored')
        addresses = self.endpoint_addresses()
        wait(len(addresses) == 1 and addresses[0] == primaries[0]['ip'], 'endpoint does not target primary')
        return {'pods': pods, 'primary': primaries[0], 'former_pod': former[0]}

    def run_acceptance(self):
        steady = self.wait_for('steady Patroni cluster', 180, self.check_steady)
        marker = secrets.token_hex(8)
        base_rows = [(1, f'a-{marker}'), (2, f'b-{marker}'), (3, f'c-{marker}'),
                     (4, f'd-{marker}'), (5, f'e-{marker}')]
        executor = steady['replicas'][0]['name']
        self.service_sql(executor, 'CREATE TABLE patroni_ha_lab (id integer PRIMARY KEY, value text NOT NULL);')
        self.service_sql(executor, 'INSERT INTO patroni_ha_lab (id, value) VALUES ' + values_sql(base_rows) + ';')
        expect(self.read_rows(executor) == rows_expected(base_rows), 'insert/read rows differ')
        updated = [(row_id, f'updated-{marker}' if row_id == 2 else value) for row_id, value in base_rows]
        self.service_sql(executor, f"UPDATE patroni_ha_lab SET value = 'updated-{marker}' WHERE id = 2;")
        expect(self.read_rows(executor) == rows_expected(updated), 'updated rows differ')
        survivors_rows = [(row_id, value) for row_id, value in updated if row_id != 3]
        self.service_sql(executor, 'DELETE FROM patroni_ha_lab WHERE id = 3;')
        expected_rows = rows_expected(survivors_rows)
        expect(self.read_rows(executor) == expected_rows, 'deleted rows differ')
        crashed_node = steady['primary']['node']
        node_id = self.owned_node_id(crashed_node)
        survivors = [pod for pod in steady['pods'] if pod['node'] != crashed_node]
        expect(len(survivors) == 2, 'expected two surviving nodes')
        started = time.monotonic()
        try:
            self.docker('kill', node_id, timeout=60)
            failover = self.wait_for('new primary and endpoint', 240,
                                     lambda: self.failover_ready(survivors, expected_rows))
            failover_row = (6, f'post-failover-{marker}')
            self.service_sql(failover['non_primary'],
                             'INSERT INTO patroni_ha_lab (id, value) VALUES ' + values_sql([failover_row]) + ';')
            failover_rows = sorted(survivors_rows + [failover_row])
            expect(self.read_rows(failover['non_primary']) == rows_expected(failover_rows),
                   'post-failover write/read rows differ')
            rto = time.monotonic() - started
        finally:
            self.docker('start', node_id, timeout=120)
        expect(self.owned_node_id(crashed_node) == node_id, 'former node container identity changed')
        rejoin = self.wait_for('rejoined replica', 240,
                               lambda: self.rejoin_ready([pod['name'] for pod in steady['pods']], crashed_node, rows_expected(failover_rows)))
        recovery_row = (7, f'post-recovery-{marker}')
        self.service_sql(rejoin['former_pod']['name'],
                         'INSERT INTO patroni_ha_lab (id, value) VALUES ' + values_sql([recovery_row]) + ';')
        final_rows = sorted(failover_rows + [recovery_row])
        expect(self.read_rows(rejoin['former_pod']['name']) == rows_expected(final_rows),
               'post-recovery write/read rows differ')
        self.wait_for('rejoined replica replayed final write', 180, lambda: self.local_sql(rejoin['former_pod']['name'], "SELECT id || ':' || value FROM patroni_ha_lab ORDER BY id;").splitlines() == rows_expected(final_rows))
        self.metrics = {'nodes': 3, 'dcs_control_planes': 1 if self.worker_lab else 3, 'rto_seconds': round(rto, 3), 'rpo_observed_rows_lost': 0,
                        'acknowledged_rows': len(survivors_rows), 'post_failover_rows': len(failover_rows),
                        'post_recovery_rows': len(final_rows), 'rejoined_replica': True,
                        'post_recovery_write': True}

    def diagnostics(self):
        if self.ownership_verified and self.kubeconfig.exists():
            for args in (('get', 'pods', '-n', NAMESPACE, '-o', 'wide'), ('get', 'events', '-n', NAMESPACE, '--sort-by=.lastTimestamp')):
                try:
                    result = self.kubectl(*args, timeout=25)
                    print(result.stdout[-6000:], file=sys.stderr, flush=True)
                except Exception:
                    pass

    def cleanup(self, failed=False, keep_failed=False):
        status, remaining = 'not_created', False
        if self.create_attempted:
            if not self.ownership_verified or not self.owned_ids:
                status, remaining = 'left: ownership not confirmed', True
            elif failed and keep_failed:
                try:
                    self.verify_ownership(initial=False)
                    receipt = self.directory / 'owned.json'
                    receipt.write_text(json.dumps({'cluster': self.cluster, 'records': self.cluster_records, 'node_ids': self.node_ids}))
                    receipt.chmod(0o600)
                    status, remaining = 'retained for diagnostics', True
                except Exception:
                    status, remaining = 'left: ownership verification failed', True
            else:
                try:
                    self.verify_ownership(initial=False)
                    self.kind('delete', 'cluster', '--name', self.cluster, timeout=300)
                    status = 'deleted'
                except Exception:
                    status, remaining = 'left: ownership verification or delete failed', True
        if self.keep or remaining:
            if self.kubeconfig.exists():
                if status == "deleted":
                    self.kubeconfig.unlink()
                else:
                    os.chmod(self.kubeconfig, 0o600)
            os.chmod(self.directory, 0o700)
            return status, str(self.directory)
        shutil.rmtree(self.directory, ignore_errors=True)
        return status, None


def main():
    parser = argparse.ArgumentParser(description='Disposable #363 Patroni HA kind-lab acceptance')
    parser.add_argument('--docker-host', required=True, help='absolute unix:// rootless Docker endpoint')
    parser.add_argument('--isolated-vm', action='store_true', help='allow local rootful Docker only inside marked disposable QEMU guest')
    parser.add_argument('--worker-lab', action='store_true', help='database-only failover with one API/etcd control plane')
    parser.add_argument('--keep-failed', action='store_true', help='retain only ownership-verified failed cluster for diagnostics')
    parser.add_argument('--keep', action='store_true', help='keep the private diagnostics directory')
    args = parser.parse_args()
    result, lab = {'ok': False}, None
    try:
        validate_host(args.docker_host)
        lab = Lab(args.docker_host, args.keep, args.worker_lab, args.isolated_vm)
        result['cluster'] = lab.cluster
        lab.preflight()
        lab.create_cluster()
        lab.deploy_workload()
        lab.run_acceptance()
        result.update(lab.metrics)
        result['ok'] = True
    except Exception as error:
        result['error'] = f'{type(error).__name__}: {error}'
        if lab is not None:
            lab.diagnostics()
    finally:
        if lab is not None:
            cleanup, diagnostics = lab.cleanup(failed=not result.get("ok"), keep_failed=args.keep_failed)
            result['cleanup'] = cleanup
            if diagnostics:
                result['diagnostics_dir'] = diagnostics
        else:
            result['cleanup'] = 'not_created'
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0 if result.get('ok') else 1


if __name__ == '__main__':
    sys.exit(main())
