"""Vault Chat on the k3s of the VPS; run through scripts/vps.sh cluster.

    import TAG|-       load the images of a release from Docker, or a `docker
                       save` archive from stdin
    migrate [--with-monitoring]
                       move a running Compose stack here, with its data
    rollback --lose-changes
                       return to the stopped Compose stack
    bootstrap          boot a fresh cluster without Compose (or repair a marked one)
    up                 apply the manifests, run the migrations, wait
    status             Pods with their CPU and memory
    tls | restart      reload the public certificate | all credentials

The files of /opt/vault-chat stay the source of truth: passwords in .env.vps
and keys in secrets/ are copied into the cluster over stdin on every `up`.
"""
import argparse
import base64
import contextlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.monitoring import config, k3s_check, k3s_runtime, k3s_transition  # noqa: E402
from scripts.vps import (  # noqa: E402
    cnpg_active_profile, cnpg_runtime, k3s_preview, minio_metrics, nats_profile, nats_cutover_journal,
    postgres_metrics, preview,
)

ROOT = Path(os.environ.get('VAULT_ROOT', '/opt/vault-chat'))
STANDARD_ROOT = Path('/opt/vault-chat')
SYSTEMD_UNITS = Path('/etc/systemd/system')
MANIFESTS = ROOT / 'deployments/k8s/vps'
MARKER = ROOT / '.env.cluster'
NATS_HA_MARKER_NAME = nats_profile.NATS_HA_MARKER_NAME
NATS_HA_STATEFULSETS = nats_profile.NATS_HA_STATEFULSETS
NAMESPACE, EDGE = 'vault-chat', 'vault-chat-edge'
PROC_NET = Path('/proc/net')
SERVICES = ('auth', 'chat', 'media', 'calls')
IMAGES = (*SERVICES, 'gateway', 'minio')
COMPOSE_DATABASES = {'auth': 'postgres', 'chat': 'chat-postgres', 'media': 'media-postgres', 'calls': 'calls-postgres'}
PUBLIC_TCP_PORTS = (443, 3478, 5349)
PUBLIC_UDP_PORTS = (3478, *range(50000, 50100))
RECOVERY_HELP = ("Compose remains stopped and disabled; fix the cause and retry `scripts/vps.sh up`, "
                 "or restore a later backup (docs/cluster.md). Do not start Compose with stale data.")
# Every table with its row count and a digest of its rows, whatever their order.
FINGERPRINT = """SELECT table_schema || '.' || table_name || ' ' || (xpath('/row/f/text()', query_to_xml(format(
 'SELECT count(*) || '' '' || md5(coalesce(string_agg(md5(t::text), '''' ORDER BY md5(t::text)), '''')) AS f FROM %I.%I t',
 table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables
 WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY 1"""

HASH_FILES = ('sh', '-c', 'cd /data && find . -type f -exec sha256sum {} +')


def step(text):
    print(f'==> {text}', file=sys.stderr, flush=True)


def run(command, stdin=None, capture=False, timeout=900):
    """stdin is text; the error names the command but never its input."""
    result = subprocess.run([str(part) for part in command], cwd=ROOT, input=stdin, text=True,
                            capture_output=capture, timeout=timeout)
    if result.returncode:
        detail = (result.stderr or '').strip()[-2000:] if capture else ''
        raise RuntimeError(f"{' '.join(map(str, command[:8]))} failed ({result.returncode}) {detail}")
    return result.stdout


def pipe(producer, consumer):
    """producer | consumer; fails when either does."""
    source = subprocess.Popen([str(part) for part in producer], cwd=ROOT, stdout=subprocess.PIPE)
    target = None
    try:
        target = subprocess.Popen([str(part) for part in consumer], cwd=ROOT, stdin=source.stdout,
                                  stdout=subprocess.DEVNULL)
        source.stdout.close()
        written, read = target.wait(timeout=1800), source.wait(timeout=60)
    finally:
        for process in (source, target):
            if process is not None and process.poll() is None:
                process.kill()
                process.wait()
    if read or written:
        raise RuntimeError(f'copy failed: {producer[0]} exited with {read}, {consumer[0]} with {written}')


def environment(path):
    return dict(line.split('=', 1) for line in path.read_text().splitlines()
                if line and not line.startswith('#') and '=' in line)


def kubectl_command(*arguments, namespace=NAMESPACE):
    return ['k3s', 'kubectl', *(['-n', namespace] if namespace else []), *arguments]


def kubectl(*arguments, namespace=NAMESPACE, **options):
    return run(kubectl_command(*arguments, namespace=namespace), **options)


def compose(*arguments, **options):
    return run([ROOT / 'scripts/vps/compose.sh', *arguments], **options)


def push_enabled():
    path = ROOT / '.env.push'
    return path.is_file() and bool(environment(path).get('AUTH_PUSH_FCM_CREDENTIALS_FILE'))


def nats_ha_enabled(root=None):
    """Only the explicit private .env.nats_ha marker selects the HA profile."""
    return nats_profile.nats_ha_enabled(ROOT if root is None else root)


def _require_cnpg_nats_ha_compatible(ha):
    if ha:
        _require_no_pending_cnpg()
        if _active_cnpg() is not None:
            raise RuntimeError('CNPG and NATS HA cannot be combined until verified JetStream migration and recovery are implemented')


def require_standalone_nats_resources_absent():
    """Refuse HA application overlays while standalone NATS still exists."""
    statefulset = kubectl(
        'get', 'statefulset', 'nats', '--ignore-not-found', '-o', 'name', capture=True,
    ).strip()
    pods = kubectl(
        'get', 'pods', '-l', 'app=nats,broker!=nats-ha', '--ignore-not-found',
        '-o', 'name', capture=True,
    ).split()
    metrics = kubectl(
        'get', 'service', 'nats-metrics', '--ignore-not-found', '-o', 'name', capture=True,
    ).strip()
    leftovers = [name for name in (statefulset, *pods, metrics) if name]
    if leftovers:
        raise RuntimeError(
            'refusing to apply the NATS HA profile while old standalone NATS resources remain '
            f"({', '.join(leftovers)}); drain/freeze and stop the standalone broker, remove its "
            'StatefulSet/Pods and old nats-metrics Service while retaining the standalone PVC, '
            'then put the validated .env.nats_ha marker in place (docs/nats-ha-vps.md)'
        )


def require_nats_ha_resources_absent():
    """Never start a standalone store over a remaining HA broker."""
    # Do not count retained PVCs: they are rollback/recovery material. Refuse
    # actual StatefulSet, Pod or Service overlap, even a scaled-zero old set.
    queries = (
        ('statefulset', *NATS_HA_STATEFULSETS),
        ('pods', '-l', 'app=nats,broker=nats-ha'),
        ('service', 'nats-ha-peer', 'nats-ha-metrics'),
    )
    for query in queries:
        found = kubectl('get', *query, '--ignore-not-found', '-o', 'name',
                        capture=True).strip()
        if found:
            raise RuntimeError(
                'refusing standalone NATS profile while HA resources remain; '
                'a verified reverse drain and rollback are required'
            )


def require_nats_profile_consistent(ha):
    if ha:
        require_standalone_nats_resources_absent()
    else:
        require_nats_ha_resources_absent()


def preview_configured():
    return os.path.lexists(ROOT / '.env.preview')


def preview_runner(command):
    return run(command, capture=True)


def load_preview():
    if not preview_configured():
        return None
    try:
        return preview.load_config(ROOT)
    except preview.PreviewError as error:
        raise RuntimeError(f'preview configuration is invalid: {error}') from error


def preflight_preview():
    if not preview_configured():
        return None
    project = os.environ.get('VAULT_PROJECT', 'vault-chat')
    try:
        return preview.preflight(ROOT, project, preview_runner)
    except preview.PreviewError as error:
        raise RuntimeError(f'preview preflight failed: {error}') from error


def preview_namespace_exists():
    try:
        output = kubectl('get', 'namespace', k3s_preview.PREVIEW_NAMESPACE,
                         '--ignore-not-found', '-o', 'name', namespace=None, capture=True)
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            f'could not verify preview namespace {k3s_preview.PREVIEW_NAMESPACE}: {error}'
        ) from error
    return bool(output.strip())


def preview_workloads():
    if not preview_namespace_exists():
        return []
    try:
        output = kubectl('get', 'deployments,pods', '-o', 'name',
                         namespace=k3s_preview.PREVIEW_NAMESPACE, capture=True)
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f'could not list preview workloads: {error}') from error
    if not isinstance(output, str):
        raise RuntimeError('preview workload listing is malformed')
    return [line.strip() for line in output.splitlines() if line.strip()]


def configured_preview():
    preview_config = load_preview()
    if preview_config is not None:
        return preview_config
    existing = preview_workloads()
    if existing:
        raise RuntimeError(
            '.env.preview is missing while preview workloads still exist in the cluster '
            f"({', '.join(existing)}); restore .env.preview or remove the preview workloads first")
    return None


def stage_preview_layer(preview_config):
    native = {} if legacy_docker_available() else {'native_pin': k3s_preview.NATIVE_PREVIEW_PIN}
    return k3s_preview.stage_preview(
        ROOT, preview_config.image_tag, run=run, apply=apply, pipe=pipe, **native,
    )


def require_compose_stopped():
    # Works on native-only hosts without the Compose plugin. Docker's project
    # label also finds running containers omitted from today's Compose file.
    require_legacy_containers_stopped()


def start_preview_layer(preview_config, image):
    require_compose_stopped()
    k3s_preview.start_and_verify_preview(
        ROOT, preview_config.image_tag, image,
        apply=apply, kubectl=kubectl, run=run, compose_stopped=True,
    )


def verified_preview_image(preview_config):
    native = {} if legacy_docker_available() else {'native_pin': k3s_preview.NATIVE_PREVIEW_PIN}
    return k3s_preview.stage_image(preview_config.image_tag, run=run, pipe=pipe, **native)


def stop_preview_before_compose():
    try:
        exists = preview_namespace_exists()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            f'refusing to start Compose: could not verify preview namespace ({error}); '
            'Compose was not started') from error
    if not exists:
        return
    step('stopping the preview workers')
    try:
        k3s_preview.stop_preview(kubectl=kubectl)
        remaining = preview_workloads()
        if remaining:
            raise RuntimeError(f'preview workloads remain: {remaining}')
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            f'refusing to start Compose: {error}; Compose was not started') from error


def application(preview_config=None):
    ha = nats_ha_enabled()
    _require_cnpg_nats_ha_compatible(ha)
    override = os.environ.get('VAULT_CLUSTER_APP')
    if preview_config is None:
        preview_config = load_preview()
    if override:
        if ha:
            raise RuntimeError(
                'custom application overlay cannot override the active NATS HA profile (.env.nats_ha)'
            )
        if preview_config is not None and preview_config.media_enabled:
            raise RuntimeError('custom application overlay cannot override active preview routing')
        return Path(override)
    if ha:
        if preview_config is not None and preview_config.media_enabled:
            return MANIFESTS / 'push-ha-preview'
        return MANIFESTS / 'push-ha'
    if preview_config is not None and preview_config.media_enabled:
        return MANIFESTS / ('push-preview' if push_enabled() else 'app-preview')
    return MANIFESTS / ('push' if push_enabled() else 'app')


def turn_tls_enabled(values):
    setting = values.get('TURN_TLS_ENABLED', 'false')
    if setting not in ('true', 'false'):
        raise RuntimeError('TURN_TLS_ENABLED must be true or false')
    return setting == 'true'


def public_ipv4(values):
    raw = values.get('PUBLIC_IP')
    if not isinstance(raw, str):
        raise RuntimeError('PUBLIC_IP must be an IPv4 address')
    try:
        return str(ipaddress.IPv4Address(raw))
    except ValueError:
        raise RuntimeError('PUBLIC_IP must be an IPv4 address') from None


def calls_turn_uris(public_ip, enabled):
    uris = [f'turn:{public_ip}:3478?transport=udp', f'turn:{public_ip}:3478?transport=tcp']
    if enabled:
        uris.append(f'turns:{public_ip}:5349?transport=tcp')
    return ','.join(uris)


def openssl_output(output):
    output = output or ''
    return output.decode() if isinstance(output, bytes) else output


def validate_turn_tls_certificate(cert_path, key_path, public_ip):
    cert_path, key_path = Path(cert_path), Path(key_path)
    if not cert_path.is_file() or not key_path.is_file():
        raise RuntimeError('TURN_TLS_ENABLED=true requires secrets/tls/fullchain.pem and privkey.pem')
    try:
        run(['openssl', 'x509', '-in', str(cert_path), '-noout', '-checkend', '0'], capture=True, timeout=30)
    except (RuntimeError, OSError, subprocess.SubprocessError):
        raise RuntimeError('TURN_TLS_ENABLED=true requires a current unexpired public certificate') from None
    try:
        san = run(['openssl', 'x509', '-in', str(cert_path), '-noout', '-ext', 'subjectAltName'],
                  capture=True, timeout=30)
    except (RuntimeError, OSError, subprocess.SubprocessError):
        raise RuntimeError('could not read the public certificate IP SAN') from None
    if not re.search(rf'(?:^|[,\s])IP Address:{re.escape(public_ip)}(?:\s|,|$)', openssl_output(san)):
        raise RuntimeError(
            f'TURN_TLS_ENABLED=true requires the public certificate IP SAN to match {public_ip} exactly')
    try:
        cert_public = run(['openssl', 'x509', '-in', str(cert_path), '-pubkey', '-noout'], capture=True, timeout=30)
        key_public = run(['openssl', 'pkey', '-in', str(key_path), '-pubout'], capture=True, timeout=30)
    except (RuntimeError, OSError, subprocess.SubprocessError):
        raise RuntimeError('TURN_TLS_ENABLED=true requires the public private key to match the certificate') from None
    cert_pem, key_pem = openssl_output(cert_public).strip(), openssl_output(key_public).strip()
    if not cert_pem or cert_pem != key_pem:
        raise RuntimeError('TURN_TLS_ENABLED=true requires the public private key to match the certificate')


def render(directory, values):
    enabled = turn_tls_enabled(values)
    public_ip = public_ipv4(values)
    text = kubectl('kustomize', '--load-restrictor', 'LoadRestrictionsNone', directory, capture=True)
    text = text.replace('@PUBLIC_IP@', public_ip)
    text = text.replace('@TURN_TLS_ENABLED@', 'true' if enabled else 'false')
    text = text.replace('@CALLS_TURN_URIS@', calls_turn_uris(public_ip, enabled))
    tag = values['VAULT_IMAGE_TAG']
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', tag):
        raise RuntimeError('invalid VAULT_IMAGE_TAG')
    return re.sub(r'(image: vault-chat/[a-z]+):RELEASE\b', rf'\g<1>:{tag}', text)


def apply(text):
    # Server-side: no copy of a Secret in an annotation. Every object names its
    # namespace, and there are two of them.
    kubectl('apply', '--server-side', '--force-conflicts', '--field-manager=vault-chat', '-f', '-',
            namespace=None, stdin=text, capture=True)


def secret_data(values):
    """Every Secret as {(namespace, name): {key: bytes}}. The CA signing key
    and the owner credentials of a service never reach another service."""
    secrets = ROOT / 'secrets'
    ha = nats_ha_enabled()
    _require_cnpg_nats_ha_compatible(ha)
    turn_tls = turn_tls_enabled(values)
    public_ip = public_ipv4(values) if turn_tls else None

    def text(key):
        if not values.get(key):
            if key == 'REDIS_METRICS_PASSWORD':
                raise RuntimeError(
                    'REDIS_METRICS_PASSWORD is missing in .env.vps; run the idempotent '
                    '`scripts/vps.sh init PUBLIC_IP VAULT_IMAGE_TAG` with the existing public IP '
                    'and image tag before upgrading to add it without replacing existing credentials'
                )
            raise RuntimeError(f'{key} is missing in .env.vps')
        return values[key].encode()

    result = {f'{service}-db': {'owner-password': text(f'{service.upper()}_DB_PASSWORD'),
                                'runtime-password': text(f'{service.upper()}_RUNTIME_DB_PASSWORD')}
              for service in SERVICES}
    result['redis'] = {'password': text('REDIS_PASSWORD')}
    result['redis-metrics'] = {'password': text('REDIS_METRICS_PASSWORD')}
    result.update(postgres_metrics.secret_entries(values))
    result['profile-cache'] = {'password': text('PROFILE_CACHE_PASSWORD')}
    result['s3-root'] = {'access-key': text('S3_ROOT_ACCESS_KEY'), 'secret-key': text('S3_ROOT_SECRET_KEY')}
    result['s3-media'] = {'access-key': text('S3_ACCESS_KEY'), 'secret-key': text('S3_SECRET_KEY')}
    result.update(minio_metrics.secret_entries(values))
    result['auth-jwt'] = {name: (secrets / name).read_bytes() for name in ('auth_jwt_private.pem', 'auth_jwt_public.pem')}
    gateway_tls_dir = secrets / 'tls'
    result['gateway-tls'] = {path.name: path.read_bytes() for path in sorted(gateway_tls_dir.glob('*.pem'))}
    result['turn'] = {'turn_secret': (secrets / 'turn_secret').read_bytes()}
    identities = [*SERVICES, 'gateway']
    if push_enabled():
        identities.append('nats')
        result['push'] = {'fcm.json': (secrets / 'push/fcm.json').read_bytes()}
    if ha:
        for name, entries in nats_profile.route_secret_entries(ROOT).items():
            if name in result:
                raise RuntimeError(f'NATS HA route Secret {name} conflicts with existing secret data')
            result[name] = entries
    for identity in identities:
        result[f'rpc-{identity}'] = {name: (secrets / 'rpc' / identity / name).read_bytes()
                                     for name in ('ca.pem', 'tls.crt', 'tls.key')}
    if not {'fullchain.pem', 'privkey.pem'} <= set(result['gateway-tls']):
        raise RuntimeError('secrets/tls has no certificate; run scripts/vps.sh tls')
    turn_tls_data = None
    if turn_tls:
        validate_turn_tls_certificate(gateway_tls_dir / 'fullchain.pem', gateway_tls_dir / 'privkey.pem', public_ip)
        turn_tls_data = {'tls.crt': result['gateway-tls']['fullchain.pem'],
                         'tls.key': result['gateway-tls']['privkey.pem']}
    data = {(NAMESPACE, name): value for name, value in result.items()}
    data[EDGE, 'turn'] = result['turn']
    if turn_tls_data is not None:
        data[EDGE, 'turn-tls'] = turn_tls_data
    return data


def apply_secrets(values, only=None):
    names = None if only is None else ({only} if isinstance(only, str) else set(only))
    items = [{'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {'name': name, 'namespace': namespace},
              'data': {key: base64.b64encode(value).decode() for key, value in data.items()}}
             for (namespace, name), data in secret_data(values).items()
             if names is None or name in names]
    apply(json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': items}))


def rollout(kind, *names, namespace=NAMESPACE):
    for name in names:
        kubectl('rollout', 'status', f'{kind}/{name}', '--timeout=300s', namespace=namespace, capture=True)


def deployments():
    return [*SERVICES, 'gateway']


def check_images(tag):
    listed = run(['k3s', 'ctr', '-n', 'k8s.io', 'images', 'ls', '-q'],
                 capture=True).split()
    missing = [name for name in IMAGES if f'docker.io/vault-chat/{name}:{tag}' not in listed]
    if missing:
        raise RuntimeError(f"images of {tag} are not in the cluster: {', '.join(missing)}; run cluster import")


def import_images(tag):
    target = ['k3s', 'ctr', '-n', 'k8s.io', 'images', 'import', '-']
    if tag == '-':
        subprocess.run(target, check=True, stdout=subprocess.DEVNULL)
        return
    pipe(['docker', 'save', *[f'vault-chat/{name}:{tag}' for name in IMAGES]], target)
    check_images(tag)


def wait_system():
    """The node and its own services after an installation."""
    deadline = time.monotonic() + 300
    while True:
        with contextlib.suppress(RuntimeError):
            kubectl('wait', '--for=condition=Ready', 'node', '--all', '--timeout=10s', capture=True)
            for name in ('coredns', 'local-path-provisioner', 'metrics-server'):
                kubectl('rollout', 'status', f'deployment/{name}', '--timeout=30s', namespace='kube-system', capture=True)
            return
        if time.monotonic() > deadline:
            raise RuntimeError('the cluster is not ready; see journalctl -u k3s')
        time.sleep(3)


def stage_base(values):
    """Base and secrets only; no workload starts beside the serving Compose stack."""
    secret_data(values)  # Validate missing credentials before touching the cluster.
    apply(render(MANIFESTS / 'base', values))
    apply_secrets(values)


def data_layer(values, plan=None):
    stage_base(values)
    step('databases, Redis and MinIO')
    if plan is None:
        apply(render(MANIFESTS / 'data', values))
        rollout('statefulset', *[f'{service}-postgres' for service in SERVICES], 'minio')
        reconcile_postgres_metrics(values)
    else:
        # Only the filtered data set from the guarded CNPG plan: Redis,
        # profile cache and MinIO. The four legacy singleton PostgreSQL
        # StatefulSets and the active CNPG Cluster spec are never reapplied.
        apply(plan['apply']['data'])
        rollout('statefulset', 'minio')
    rollout('deployment', 'redis', 'profile-cache')


def pull_images(values):
    """Pull every digest-pinned image of data, jobs, edge and the application."""
    layers = (MANIFESTS / 'data', MANIFESTS / 'jobs', MANIFESTS / 'edge', application())
    images = sorted(set(re.findall(r'image: (\S+@sha256:\S+)',
                                     ''.join(render(layer, values) for layer in layers))))
    step('pulling the pinned images of the cluster')
    for image in images:
        run(['k3s', 'crictl', 'pull', image], capture=True)


def finish_jobs(timeout=200):
    """Wait for every job, but not for one that has already failed."""
    deadline = time.monotonic() + timeout
    while True:
        jobs = {job['metadata']['name']: {condition['type'] for condition in job['status'].get('conditions', [])
                                          if condition['status'] == 'True'}
                for job in json.loads(kubectl('get', 'jobs', '-o', 'json', capture=True))['items']}
        if jobs and all('Complete' in conditions for conditions in jobs.values()):
            return
        failed = [name for name, conditions in jobs.items() if 'Failed' in conditions]
        if failed or time.monotonic() > deadline:
            for name in failed or [name for name, conditions in jobs.items() if 'Complete' not in conditions]:
                with contextlib.suppress(RuntimeError):
                    step(f"{name}: {kubectl('logs', f'job/{name}', '--tail=5', capture=True).strip()}")
            raise RuntimeError(f"jobs failed: {', '.join(failed)}" if failed else 'the jobs did not finish')
        time.sleep(1)


def _plan_has_standalone_nats(plan):
    try:
        document = json.loads(plan['apply']['app'])
        items = document['items']
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        raise RuntimeError('CNPG application apply plan is malformed') from None
    if (
        not isinstance(document, dict)
        or document.get('apiVersion') != 'v1'
        or document.get('kind') != 'List'
        or not isinstance(items, list)
    ):
        raise RuntimeError('CNPG application apply plan is malformed')
    return any(
        isinstance(item, dict)
        and item.get('kind') == 'StatefulSet'
        and isinstance(item.get('metadata'), dict)
        and item['metadata'].get('name') == 'nats'
        for item in items
    )


def application_layer(values, plan=None):
    ha = nats_ha_enabled()
    _require_cnpg_nats_ha_compatible(ha)
    require_nats_profile_consistent(ha)
    step('migrations and the S3 bucket')
    if plan is None:
        jobs = render(MANIFESTS / 'jobs', values)
    else:
        jobs = plan['apply']['jobs']
    # A Job cannot be changed after it ran; the jobs are repeatable.
    kubectl('delete', '-f', '-', '--ignore-not-found', '--timeout=120s', namespace=None, stdin=jobs, capture=True)
    apply(jobs)
    finish_jobs()
    step('application')
    if plan is None:
        text = render(application(), values)
        apply(text)
        if ha:
            rollout('statefulset', *NATS_HA_STATEFULSETS)
        elif 'name: nats\n' in text:
            rollout('statefulset', 'nats')
    else:
        text = plan['apply']['app']
        apply(text)
        # Standalone NATS remains optional in the push overlay; its rollout is
        # retained while no legacy singleton database is reintroduced.
        if _plan_has_standalone_nats(plan):
            rollout('statefulset', 'nats')
    rollout('deployment', *deployments())


def edge_layer(values):
    step('HAProxy and coturn')
    apply(render(MANIFESTS / 'edge', values))
    rollout('deployment', 'haproxy', 'coturn', namespace=EDGE)


def internal_ready(values, timeout=120):
    """Wait for /ready of every desired Gateway replica before exposing the edge."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            desired = int(kubectl('get', 'deployment', 'gateway', '-o', 'jsonpath={.spec.replicas}',
                                  capture=True).strip())
            pods = kubectl('get', 'pods', '-l', 'app=gateway', '--field-selector=status.phase=Running',
                           '-o', 'name', capture=True).split()
            if desired < 1 or len(pods) != desired or len(set(pods)) != desired:
                raise RuntimeError(f'Gateway running replicas: {len(pods)}, expected {desired}')
            for pod in pods:
                kubectl('exec', pod, '--', '/usr/local/bin/healthcheck', '-http',
                        f"https://{values['PUBLIC_IP']}/ready", '-connect', '127.0.0.1:8080',
                        '-proxy-v2-local', '-timeout', '5s', capture=True, timeout=10)
            return
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
            if time.monotonic() >= deadline:
                raise RuntimeError(f'Gateway readiness did not succeed on every replica: {error}') from error
        time.sleep(2)


def public_ready(values, timeout=60):
    """The public address through the edge, with its certificate."""
    host, port = os.environ.get('VAULT_EDGE_ADDRESS', f"{values['PUBLIC_IP']}:443").rsplit(':', 1)
    context, deadline = ssl.create_default_context(), time.monotonic() + timeout
    while True:
        try:
            with socket.create_connection((host, int(port)), timeout=5) as raw, \
                    context.wrap_socket(raw, server_hostname=values['PUBLIC_IP']) as stream:
                stream.sendall(f"GET /ready HTTP/1.1\r\nHost: {values['PUBLIC_IP']}\r\nConnection: close\r\n\r\n".encode())
                status = stream.recv(64).split(b'\r\n', 1)[0]
            if b' 200 ' in status + b' ':
                return
            error = status
        except OSError as failure:
            error = failure
        if time.monotonic() > deadline:
            raise RuntimeError(f'https://{values["PUBLIC_IP"]}/ready does not answer 200: {error}')
        time.sleep(1)


def ready(values, timeout=60):
    """/ready of every replica, preview verification, then of the public address."""
    preview_config = configured_preview()
    internal_ready(values)
    if preview_config is not None:
        image = verified_preview_image(preview_config)
        k3s_preview.verify_preview(
            preview_config.image_tag, image, kubectl=kubectl, run=run,
        )
    public_ready(values, timeout)


def _active_cnpg():
    return cnpg_active_profile.read_active_profile(ROOT)


def _require_no_pending_cnpg():
    # Until the combined normal-operation paths have been accepted, even
    # a root-owned combined marker must not silently fall back to standalone.
    if os.path.lexists(ROOT / '.env.cnpg-nats-active'):
        raise RuntimeError('combined operational marker is not yet supported; refusing normal reconciliation')
    try:
        nats_cutover_journal.require_no_pending(ROOT)
    except nats_cutover_journal.JournalError as error:
        raise RuntimeError(str(error)) from None
    # A missing marker is the only safe legacy state. A stale, malformed or
    # dangling journal is deliberately not replayed or erased by normal boot.
    try:
        (ROOT / '.env.cnpg-transition').lstat()
    except FileNotFoundError:
        return
    except OSError:
        raise RuntimeError('CNPG transition journal is unavailable; refusing normal reconciliation') from None
    raise RuntimeError('CNPG transition pending; refusing normal reconciliation until explicit recovery')


def _require_legacy_db_profile(operation):
    _require_no_pending_cnpg()
    if _active_cnpg() is not None:
        raise RuntimeError(f'{operation} is unavailable with active CNPG; refusing singleton or Compose fallback')


def _active_cnpg_plan(values, preview_config):
    if _active_cnpg() is None:
        return None
    return cnpg_runtime.prepare_runtime_plan(
        ROOT, kubectl=kubectl, render=render, values=values,
        manifests={'data': MANIFESTS / 'data', 'app': application(preview_config),
                   'jobs': MANIFESTS / 'jobs'},
    )


def up(values):
    _require_no_pending_cnpg()
    ha = nats_ha_enabled()
    _require_cnpg_nats_ha_compatible(ha)
    require_nats_profile_consistent(ha)
    check_images(values['VAULT_IMAGE_TAG'])
    preview_config = configured_preview()
    monitored = MARKER.exists() and monitoring_configured()
    plan = _active_cnpg_plan(values, preview_config)
    if preview_config is not None:
        require_compose_stopped()
    if plan is None:
        data_layer(values)
    else:
        data_layer(values, plan=plan)
    if preview_config is not None:
        preview_image = stage_preview_layer(preview_config)
        start_preview_layer(preview_config, preview_image)
    if plan is None:
        application_layer(values)
    else:
        application_layer(values, plan=plan)
    edge_layer(values)
    ready(values)
    if monitored:
        # Application recovery must not depend on registry access or metrics.
        reconcile_monitoring(values)
        verify_monitoring(values, post_edge=True)


def tools_image():
    """Has a shell and tar, which MinIO has not; both runtimes hold it for the databases."""
    return re.search(r'image: (postgres:\S+)', (ROOT / 'deployments/k8s/data/auth-postgres.yaml').read_text()).group(1)


@contextlib.contextmanager
def objects():
    """A Pod with the volume of MinIO at /data; yields the prefix of a command in it."""
    pod = {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'objects', 'namespace': NAMESPACE, 'labels': {'app': 'objects'}},
           'spec': {'restartPolicy': 'Never', 'automountServiceAccountToken': False, 'enableServiceLinks': False,
                    'terminationGracePeriodSeconds': 0,
                    'securityContext': {'runAsNonRoot': True, 'runAsUser': 65532, 'runAsGroup': 65532, 'fsGroup': 65532,
                                        'seccompProfile': {'type': 'RuntimeDefault'}},
                    'containers': [{'name': 'objects', 'image': tools_image(), 'command': ['sleep', '7200'],
                                    'resources': {'limits': {'memory': '64Mi'}},
                                    'volumeMounts': [{'name': 'data', 'mountPath': '/data'}],
                                    'securityContext': {'allowPrivilegeEscalation': False,
                                                        'readOnlyRootFilesystem': True,
                                                        'capabilities': {'drop': ['ALL']}}}],
                    'volumes': [{'name': 'data', 'persistentVolumeClaim': {'claimName': 'data-minio-0'}}]}}
    kubectl('delete', 'pod', 'objects', '--ignore-not-found', capture=True)
    try:
        apply(json.dumps(pod))
        kubectl('wait', '--for=condition=Ready', 'pod/objects', '--timeout=120s', capture=True)
        yield kubectl_command('exec', '-i', 'objects', '--')
    finally:
        kubectl('delete', 'pod', 'objects', '--ignore-not-found', '--wait=false', capture=True)


def psql(service, database, sql):
    return kubectl('exec', '-i', f'{service}-postgres-0', '-c', 'postgres', '--', 'psql', '-U', service, '-d', database, '-X', '-A', '-t',
                   '-v', 'ON_ERROR_STOP=1', stdin=sql, capture=True)


def reconcile_postgres_metrics(values):
    postgres_metrics.reconcile(values, psql)


def load(dump, media):
    """Replace the data of a cluster that does not serve yet: dump(service) and
    media are commands that write a pg_dump archive and a tar of the objects."""
    _require_legacy_db_profile('legacy database load')
    if MARKER.exists():
        raise RuntimeError('this cluster is in use; its data is not replaced')
    kubectl('scale', 'deployment', '--all', '--replicas=0', capture=True)
    kubectl('scale', 'statefulset/minio', '--replicas=0', capture=True)
    kubectl('wait', '--for=delete', 'pod/minio-0', '--timeout=120s', capture=True)
    for service in SERVICES:
        step(f'data of {service}')
        psql(service, 'postgres', f'DROP DATABASE {service}_db WITH (FORCE);\nCREATE DATABASE {service}_db OWNER {service};')
        pipe(dump(service), kubectl_command('exec', '-i', f'{service}-postgres-0', '-c', 'postgres', '--', 'pg_restore', '-U', service,
                                            '--no-owner', '--no-acl', '--exit-on-error', '-d', f'{service}_db'))
    step('attachments')
    with objects() as command:
        run([*command, 'find', '/data', '-mindepth', '1', '-delete'], capture=True)
        pipe(media, [*command, 'tar', '-C', '/data', '--no-same-owner', '--no-same-permissions', '-xf', '-'])
        hashes = run([*command, *HASH_FILES], capture=True).splitlines()
    kubectl('scale', 'statefulset/minio', '--replicas=1', capture=True)
    kubectl('scale', 'deployment/redis', 'deployment/profile-cache', '--replicas=1', capture=True)
    rollout('statefulset', 'minio')
    rollout('deployment', 'redis', 'profile-cache')
    return hashes


def compose_objects(*command):
    """A command in a throwaway container that sees the volume of the Compose MinIO, read-only."""
    project = os.environ.get('VAULT_PROJECT', 'vault-chat')
    return ['docker', 'run', '--rm', '--network', 'none', '--user', '65532:65532', '--read-only', '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges', '--memory', '64m', '-v', f'{project}_miniodata:/data:ro',
            '--entrypoint', command[0], tools_image(), *command[1:]]


def copy_from_compose():
    """Compose keeps its volumes untouched; its databases still run."""
    def dump(service):
        return [ROOT / 'scripts/vps/compose.sh', 'exec', '-T', COMPOSE_DATABASES[service],
                'pg_dump', '-U', service, '-Fc', f'{service}_db']
    copied = load(dump, compose_objects('tar', '-C', '/data', '-cf', '-', '.'))
    step('comparing the copy with the original')
    for service in SERVICES:
        original = compose('exec', '-T', COMPOSE_DATABASES[service], 'psql', '-U', service, '-d', f'{service}_db',
                           '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', stdin=FINGERPRINT, capture=True)
        if not original.strip() or original != psql(service, f'{service}_db', FINGERPRINT):
            raise RuntimeError(f'the copy of {service}_db differs from the original')
        rows = sum(int(line.split()[1]) for line in original.splitlines() if line)
        step(f'{service}_db: {len(original.split(chr(10))) - 1} tables, {rows} rows, identical')
    if sorted(copied) != sorted(run(compose_objects(*HASH_FILES), capture=True).splitlines()):
        raise RuntimeError('the copied attachments differ from the original')
    step(f'attachments: {len(copied)} files, identical')


def edge_pods():
    """The host-network edge Pods still present in the edge namespace."""
    return kubectl('get', 'pods', '-l', 'app in (haproxy,coturn)', '-o', 'name', namespace=EDGE,
                   capture=True).split()


def application_pods():
    """The application Pods still present in the main namespace."""
    return kubectl('get', 'pods', '-l', 'app in (auth,chat,media,calls,gateway,nats)', '-o', 'name',
                   capture=True).split()


def job_pods():
    """The migration and bucket Job Pods still present in the main namespace."""
    return kubectl('get', 'pods', '-l', 'app in (auth-migrate,chat-migrate,media-migrate,calls-migrate,s3-init)',
                   '-o', 'name', capture=True).split()


def data_pods():
    """The database, MinIO and Redis Pods still present in the main namespace."""
    return kubectl('get', 'pods', '-l', 'app in (auth-postgres,chat-postgres,media-postgres,calls-postgres,'
                   'minio,redis,profile-cache,objects)', '-o', 'name', capture=True).split()


def _ports_in(path, listening_only, required=True):
    """The local ports in a /proc/net socket table; optional files may only be absent."""
    try:
        text = Path(path).read_text()
    except FileNotFoundError as error:
        if not required:
            return set()
        raise RuntimeError(f'{path} is missing; cannot verify that the public host ports are free') from error
    except OSError as error:
        raise RuntimeError(f'{path} cannot be read ({error}); cannot verify that the public host ports are free') from error
    except UnicodeDecodeError as error:
        raise RuntimeError(f'{path} is malformed: not a text socket table') from error
    lines = text.splitlines()
    header = lines[0].split() if lines else []
    if (len(header) < 4 or header[1] != 'local_address' or
            header[2] not in ('rem_address', 'remote_address') or header[3] != 'st'):
        raise RuntimeError(f'{path} is malformed: no socket table header')
    result = set()
    for number, line in enumerate(lines[1:], 2):
        fields = line.split()
        if len(fields) < 4 or not re.fullmatch(r'[0-9A-Fa-f]{2}', fields[3]):
            raise RuntimeError(f'{path} is malformed on line {number}')
        for field in (fields[1], fields[2]):
            address, separator, port = field.rpartition(':')
            if not separator or not re.fullmatch(r'[0-9A-Fa-f]+', address) \
                    or not re.fullmatch(r'[0-9A-Fa-f]{1,4}', port):
                raise RuntimeError(f'{path} is malformed on line {number}')
        if listening_only and fields[3].upper() != '0A':
            continue
        result.add(int(fields[1].rpartition(':')[2], 16))
    return result


def host_ports_free():
    """True only when no process listens on the public edge ports (read-only check).

    /proc/net/tcp and /proc/net/udp are mandatory. The IPv6 tables are optional
    only when absent; unreadable or malformed tables fail closed.
    """
    tcp = _ports_in(PROC_NET / 'tcp', True) | _ports_in(PROC_NET / 'tcp6', True, required=False)
    udp = _ports_in(PROC_NET / 'udp', False) | _ports_in(PROC_NET / 'udp6', False, required=False)
    return not (tcp & set(PUBLIC_TCP_PORTS) or udp & set(PUBLIC_UDP_PORTS))


def private_edge_ports_free():
    """Loopback-only metrics listeners must not collide with existing services."""
    tcp = _ports_in(PROC_NET / 'tcp', True) | _ports_in(PROC_NET / 'tcp6', True, required=False)
    return not (tcp & {19101, 19641})


def ports_free(root=None):
    """True only when none of the configured monitoring ports is listening locally."""
    ports = {config.settings(ROOT if root is None else root)[key] for key in k3s_check.PORT_KEYS}
    tcp = _ports_in(PROC_NET / 'tcp', True) | _ports_in(PROC_NET / 'tcp6', True, required=False)
    return not (tcp & ports)


def remove_layer(directory, values, pods, name, remaining):
    """Delete one rendered layer in the foreground without naming PVCs or volumes."""
    try:
        manifests = render(directory, values)
        kubectl('delete', '-f', '-', '--ignore-not-found', '--cascade=foreground', '--timeout=120s',
                capture=True, namespace=None, stdin=manifests)
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f'refusing to start Compose: the cluster {name} could not be removed ({error}); '
                           'Compose was not started') from error
    try:
        left = pods()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f'refusing to start Compose: could not verify that the cluster {name} is stopped '
                           f'({error}); Compose was not started') from error
    if left:
        raise RuntimeError(f'refusing to start Compose: {remaining} ({", ".join(left)}); Compose was not started')


def return_to_compose(values, deliberate=False):
    _require_legacy_db_profile('return to Compose')
    if MARKER.exists() and not deliberate:
        raise RuntimeError('the cutover marker exists and the cluster may have accepted writes; automatic rollback '
                           'to Compose is disabled. ' + RECOVERY_HELP)
    # Nothing may interrupt this half; the children inherit it.
    for number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(number, signal.SIG_IGN)
    step('stopping the cluster edge')
    remove_layer(MANIFESTS / 'edge', values, edge_pods, 'edge', 'the cluster edge still has Pods')
    try:
        ports_free = host_ports_free()
    except (RuntimeError, OSError) as error:
        raise RuntimeError(f'refusing to start Compose: could not verify that the public host ports are free '
                           f'({error}); Compose was not started') from error
    if not ports_free:
        raise RuntimeError('refusing to start Compose: the public host ports (443/tcp, 3478/tcp and udp, '
                           '5349/tcp TURN/TLS, 50000-50099/udp; 5349/tcp is checked even when TURN_TLS_ENABLED '
                           'is false) are still in use after stopping the cluster edge; Compose was not '
                           'started. Stop the process holding them; firewall changes are not needed')
    step('stopping the cluster application')
    remove_layer(application(), values, application_pods, 'application',
                 'the cluster application still has Pods')
    step('stopping the cluster jobs')
    remove_layer(MANIFESTS / 'jobs', values, job_pods, 'jobs', 'the cluster jobs still have Pods')
    step('stopping the cluster data services')
    try:
        kubectl('delete', 'pod', 'objects', '--ignore-not-found', '--cascade=foreground',
                '--timeout=120s', capture=True)
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f'refusing to start Compose: the cluster objects Pod could not be removed ({error}); '
                           'Compose was not started') from error
    remove_layer(MANIFESTS / 'data', values, data_pods, 'data services',
                 'the cluster data services still have Pods')
    stop_preview_before_compose()
    if not deliberate and MARKER.exists():
        raise RuntimeError('the cutover marker appeared while returning to Compose; automatic rollback to stale '
                           'Compose is disabled. ' + RECOVERY_HELP)
    step('starting Compose again')
    MARKER.unlink(missing_ok=True)
    compose('up', '-d', '--no-build', '--wait')


def unit(action, *arguments):
    """systemd units belong to the standard installation only."""
    if ROOT != STANDARD_ROOT:
        return
    # Fresh Kubernetes-only installations intentionally have no legacy unit.
    # Native monitoring (and daemon-reload) still belongs to the standard host.
    if 'vault-chat.service' in arguments and not (SYSTEMD_UNITS / 'vault-chat.service').exists():
        return
    run(['systemctl', action, *arguments])


def install_forward_unit():
    """Install the persistent forwarder on the standard checkout without enabling it."""
    if ROOT != STANDARD_ROOT:
        return
    source = ROOT / 'deployments/monitoring' / k3s_transition.FORWARD_UNIT
    target = SYSTEMD_UNITS / k3s_transition.FORWARD_UNIT
    run(['install', '-m', '644', source, target])
    unit('daemon-reload')


def monitoring_configured():
    return (ROOT / '.env.monitoring').exists()


def refuse_configured_monitoring(action):
    if monitoring_configured():
        raise RuntimeError('monitoring is configured (.env.monitoring) and there is no verified monitoring transition '
                           f'to the cluster yet; refusing to {action} to avoid silently losing Grafana and Prometheus '
                           '(docs/cluster.md)')


def reconcile_monitoring(values):
    ha = nats_ha_enabled()
    _require_cnpg_nats_ha_compatible(ha)
    kwargs = {'ha': True} if ha else {}
    if _active_cnpg() is not None:
        k3s_transition.preflight(ROOT, values['PUBLIC_IP'], run, prefer_cached=True, **kwargs)
    else:
        k3s_transition.preflight(ROOT, values['PUBLIC_IP'], run, **kwargs)
    k3s_transition.start_cluster(ROOT, values['PUBLIC_IP'], kubectl, **kwargs)
    install_forward_unit()
    unit('enable', '--now', k3s_transition.FORWARD_UNIT)


def verify_monitoring(values, *, post_edge):
    settings = config.settings(ROOT)
    password = k3s_runtime._read_secret(ROOT, k3s_runtime.GRAFANA_PASSWORD_PATH, 'Grafana password')
    if _active_cnpg() is not None:
        # On the measured two-vCPU host, freshly restarted application metrics
        # can briefly refuse scrapes even after readiness and monitor rollout.
        # The measured four-cluster cutover took just over four minutes for
        # all native scrapes and application metrics to stabilize. Bound the
        # wait at ten minutes; retain the complete acceptance check and then
        # recheck after at least one 15-second scrape/evaluation cycle.
        k3s_check.check(settings, password, public_ip=values['PUBLIC_IP'], post_edge=post_edge, cnpg=True, timeout=600)
        step('CNPG monitoring initial strict verification passed')
        time.sleep(20)
        k3s_check.check(settings, password, public_ip=values['PUBLIC_IP'], post_edge=post_edge, cnpg=True, timeout=120)
        step('CNPG monitoring second strict verification passed')
    else:
        k3s_check.check(settings, password, public_ip=values['PUBLIC_IP'], post_edge=post_edge)


def require_standard_monitor_root():
    if ROOT != Path('/opt/vault-chat') or compose_project() != 'vault-chat':
        raise RuntimeError('systemd monitoring installation requires the standard VPS checkout/project')


def monitoring_install(values):
    """Initialize monitoring directly on a marked k3s cluster, never Compose."""
    require_standard_monitor_root()
    if not marker_present():
        raise RuntimeError('monitoring install requires a valid k3s marker')
    env = ROOT / '.env.monitoring'
    if env.is_symlink() or (env.exists() and not env.is_file()):
        raise RuntimeError('unsafe monitoring configuration file')
    require_initialized_k3s()
    require_legacy_service_stopped()
    require_legacy_containers_stopped()
    for name in k3s_transition.LEGACY_UNITS:
        require_legacy_unit_stopped(name)
    if legacy_docker_available():
        running = run(['docker', 'ps', '-q', '--filter',
                       f'label=com.docker.compose.project={compose_project()}-monitoring'], capture=True)
        if running.strip():
            raise RuntimeError('running legacy Compose monitoring containers found')
    status = run(['systemctl', 'show', '-p', 'LoadState', '-p', 'ActiveState',
                  k3s_transition.FORWARD_UNIT], capture=True)
    states = dict(line.split('=', 1) for line in status.splitlines() if '=' in line)
    if states.get('LoadState') not in ('loaded', 'not-found') or states.get('ActiveState') not in ('active', 'inactive', 'failed'):
        raise RuntimeError('k3s monitoring forwarding unit state is unknown')
    if states['ActiveState'] == 'active':
        if states['LoadState'] != 'loaded' or not monitoring_configured():
            raise RuntimeError('active monitoring forwarding unit without valid configuration')
    elif not ports_free():
        raise RuntimeError('monitoring loopback ports are already in use')
    # Initialization creates only shared config and a new random password if
    # absent. The k3s runtime renderer uses no legacy Compose network.
    config.initialize(ROOT)
    run(['install', '-d', '-m', '755', '/var/lib/vault-chat/metrics'])
    for name in ('vault-operations.service', 'vault-operations.timer'):
        run(['install', '-m', '644', ROOT / 'deployments/monitoring' / name, SYSTEMD_UNITS / name])
    unit('daemon-reload')
    run(['/usr/bin/python3', ROOT / 'scripts/monitoring/operations.py'])
    monitoring_up(values)
    unit('enable', '--now', 'vault-operations.timer')


def monitoring_up(values):
    if not monitoring_configured():
        raise RuntimeError('monitoring is not configured (.env.monitoring); refusing to start it in the cluster')
    reconcile_monitoring(values)
    verify_monitoring(values, post_edge=True)


def monitoring_stop():
    k3s_transition.stop_cluster(ROOT, kubectl, unit, ports_free)


def monitoring_status():
    namespace = kubectl('get', 'namespace', k3s_runtime.NAMESPACE, '--ignore-not-found', '-o', 'name',
                        namespace=None, capture=True).strip()
    if not namespace:
        step('monitoring is not deployed in the cluster')
        return
    kubectl('get', 'deployments,pods', '-o', 'wide', namespace=k3s_runtime.NAMESPACE)


def migrate(values):
    return _migrate(values, monitor=False)


def _migrate(values, *, monitor=False):
    _require_legacy_db_profile('Compose migration')
    if MARKER.exists():
        raise RuntimeError('Vault Chat already runs in the cluster')
    ha = nats_ha_enabled()
    if ha:
        raise RuntimeError('NATS HA migration requires verified JetStream drain and recovery')
    if not monitor:
        refuse_configured_monitoring('migrate')
    if (ROOT / '.env.email').exists() or os.path.lexists(ROOT / 'secrets/mail/outbox.key'):
        raise RuntimeError('the cluster has no manifests for mail delivery (docs/mail.md) yet')
    check_images(values['VAULT_IMAGE_TAG'])
    running = compose('ps', '--services', '--status', 'running', capture=True).split()
    if not {'gateway', *COMPOSE_DATABASES.values()} <= set(running):
        raise RuntimeError('the Compose stack must be running')
    try:
        configured = compose('config', '--services', capture=True).split()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            f'refusing to migrate: could not read the current Compose configuration ({error}); Compose was not stopped'
        ) from error
    if not configured:
        raise RuntimeError(
            'refusing to migrate: the current Compose configuration lists no services; Compose was not stopped')
    preview_config = preflight_preview()
    previews = sorted({name for name in running
                       if name == 'media-preview' or name.startswith('media-preview-')})
    if preview_config is None:
        if previews:
            raise RuntimeError(
                f"refusing to migrate: preview workers are running ({', '.join(previews)}); the cluster has no preview "
                'support and migrate will not stop or remove them; preserve Compose until preview support is verified')
    elif previews != sorted(k3s_preview.PREVIEW_DEPLOYMENTS):
        raise RuntimeError(
            'refusing to migrate: preview workers must be exactly media-preview-1 and media-preview-2 when '
            f".env.preview is configured (running: {', '.join(previews) or 'none'})")
    unknown = sorted(set(running) - set(configured))
    if unknown:
        raise RuntimeError(
            'refusing to migrate: running Compose services are not in the current Compose configuration '
            f"({', '.join(unknown)}); migrate will not stop services it does not know; stop them or remove their "
            'overlay before migration only after a separately approved service retirement')
    supported = {
        *SERVICES, *COMPOSE_DATABASES.values(), 'gateway', 'gateway-2',
        'haproxy', 'coturn', 'minio', 'redis', 'profile-cache',
    }
    if preview_config is not None:
        supported.update(k3s_preview.PREVIEW_DEPLOYMENTS)
    if push_enabled():
        supported.add('nats')
    unsupported = sorted(set(running) - supported)
    if unsupported:
        raise RuntimeError(
            'refusing to migrate: running Compose services have no verified k3s counterpart '
            f"({', '.join(unsupported)}); preserve Compose until their migration is supported")
    if not private_edge_ports_free():
        raise RuntimeError('refusing migration: private metrics ports 19101/19641 are already in use; Compose was not stopped')
    # Everything slow happens while Compose still serves, staging only base
    # and secrets so no second stack of workloads runs beside Compose.
    stage_base(values)
    pull_images(values)
    preview_image = None
    if preview_config is not None:
        if preview_workloads():
            raise RuntimeError('refusing migration while cluster preview workloads already exist')
        preview_image = stage_preview_layer(preview_config)
    if monitor:
        k3s_transition.preflight(ROOT, values['PUBLIC_IP'], run, **({'ha': True} if ha else {}))
        install_forward_unit()
    step('backup of the Compose stack')
    run([ROOT / 'scripts/vps.sh', 'backup'])
    started = time.monotonic()
    if monitor:
        try:
            k3s_transition.stop_legacy(ROOT, run, unit, ports_free)
        except BaseException as error:
            try:
                k3s_transition.restore_legacy(ROOT, run, unit)
            except BaseException as restore_error:
                raise RuntimeError(f'{error}; restoring legacy monitoring also failed: {restore_error}') from error
            raise
    step('stopping the application; downtime starts')
    try:
        compose('stop', *[name for name in running if name not in COMPOSE_DATABASES.values()])
        # Only Compose PostgreSQL remains for the streaming copy.
        data_layer(values)
        copy_from_compose()
        # Compose has no remaining role and must not return on reboot alongside k3s.
        compose('stop')
        unit('disable', '--now', 'vault-chat.service')
        if preview_config is not None:
            start_preview_layer(preview_config, preview_image)
        application_layer(values)
        internal_ready(values)
        if monitor and MARKER.exists():
            raise RuntimeError('the cutover marker appeared before this migration reached its boundary')
        if monitor:
            k3s_transition.start_cluster(ROOT, values['PUBLIC_IP'], kubectl, **({'ha': True} if ha else {}))
            k3s_transition.temporary_forward(ROOT, values['PUBLIC_IP'], subprocess.Popen)
        if MARKER.exists():
            raise RuntimeError('the cutover marker appeared before this migration reached its boundary')
        # Durable boundary: from here the k3s edge may accept writes and Compose must not start automatically.
        write_marker()
        if monitor:
            unit('enable', '--now', k3s_transition.FORWARD_UNIT)
        edge_layer(values)
        ready(values)
        if monitor:
            verify_monitoring(values, post_edge=True)
    except BaseException as error:
        if MARKER.exists():
            raise RuntimeError('the cutover marker exists and the public edge may have accepted writes; automatic '
                               'rollback to stale Compose is disabled. ' + RECOVERY_HELP) from error
        if monitor:
            try:
                k3s_transition.stop_cluster(ROOT, kubectl, unit, ports_free)
            except BaseException as monitoring_error:
                raise RuntimeError(f'{error}; rollback also failed: stopping cluster monitoring failed: '
                                   f'{monitoring_error}') from error
        try:
            return_to_compose(values)
        except BaseException as rollback_error:
            raise RuntimeError(f'{error}; rollback also failed: {rollback_error}') from error
        unit('enable', 'vault-chat.service')
        if monitor:
            try:
                k3s_transition.restore_legacy(ROOT, run, unit)
            except BaseException as restore_error:
                raise RuntimeError(f'{error}; rollback restored Compose but restoring legacy monitoring failed: '
                                   f'{restore_error}') from error
        raise
    step(f'the cluster serves; downtime {time.monotonic() - started:.0f} s')


def write_marker():
    fd = os.open(MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write('VAULT_RUNTIME=k3s\n')
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(MARKER.parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def marker_present():
    """Only a regular file written by write_marker enables the cluster runtime."""
    return (MARKER.is_file() and not MARKER.is_symlink() and
            MARKER.stat().st_size == len('VAULT_RUNTIME=k3s\n') and
            MARKER.read_bytes() == b'VAULT_RUNTIME=k3s\n')


def compose_project():
    project = os.environ.get('VAULT_PROJECT', 'vault-chat')
    if not re.fullmatch(r'[a-z0-9_-]+', project):
        raise RuntimeError('invalid VAULT_PROJECT')
    return project


def require_legacy_unit_stopped(name):
    # systemctl is-active exits nonzero both for inactive units and for errors.
    # Query the properties together, and refuse unknown/transitioning states.
    status = run(['systemctl', 'show', '-p', 'LoadState', '-p', 'ActiveState',
                  '-p', 'UnitFileState', name], capture=True)
    states = dict(line.split('=', 1) for line in status.splitlines() if '=' in line)
    if states.get('ActiveState') not in ('inactive', 'failed'):
        raise RuntimeError(f'the legacy {name} is active or its state is unknown')
    if states.get('LoadState') not in ('loaded', 'not-found', 'masked'):
        raise RuntimeError(f'the legacy {name} load state is unknown')
    if states.get('UnitFileState') not in ('disabled', 'masked', 'masked-runtime', 'static', ''):
        raise RuntimeError(f'the legacy {name} is enabled or its enablement is unknown')
    if not states.get('UnitFileState') and states.get('LoadState') != 'not-found':
        raise RuntimeError(f'the legacy {name} enablement is unknown')



def require_legacy_service_stopped():
    require_legacy_unit_stopped('vault-chat.service')

def legacy_docker_available():
    """Only skip Compose inventory on a demonstrably Docker-free host.

    An unavailable daemon, removed client, custom socket or retained data is
    not equivalent to a fresh native K3s installation.
    """
    if shutil.which('docker') is not None:
        return True
    paths = (Path('/var/lib/docker'), Path('/etc/docker'), Path('/run/docker.sock'),
             Path('/run/docker'), Path('/var/run/docker.sock'))
    if (shutil.which('dockerd') is not None or any(os.environ.get(k) for k in ('DOCKER_HOST', 'DOCKER_CONTEXT'))
            or any(p.exists() or p.is_symlink() for p in paths)):
        raise RuntimeError('Docker client is missing but legacy Docker state may exist')
    for name in ('docker.service', 'docker.socket'):
        status = run(['systemctl', 'show', '-p', 'LoadState', '-p', 'ActiveState',
                      '-p', 'UnitFileState', name], capture=True)
        states = dict(line.split('=', 1) for line in status.splitlines() if '=' in line)
        if states != {'LoadState': 'not-found', 'ActiveState': 'inactive', 'UnitFileState': ''}:
            raise RuntimeError('Docker client is missing but legacy unit state is not absent')
    return False


def require_legacy_containers_stopped():
    if not legacy_docker_available():
        return
    running = run(['docker', 'ps', '-q', '--filter',
                   f'label=com.docker.compose.project={compose_project()}'], capture=True)
    if running.strip():
        raise RuntimeError('running legacy Compose containers found; stop them before k3s bootstrap')


def legacy_compose_resources():
    if not legacy_docker_available():
        return [], []
    project = compose_project()
    containers = run(
        ['docker', 'ps', '-a', '-q', '--filter', f'label=com.docker.compose.project={project}'],
        capture=True,
    ).split()
    volumes = run(
        ['docker', 'volume', 'ls', '-q', '--filter', f'label=com.docker.compose.project={project}'],
        capture=True,
    ).split()
    return containers, volumes


def require_initialized_k3s():
    try:
        kubectl('get', 'node', namespace=None, capture=True)
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            f'k3s is not initialized; run scripts/vps.sh cluster install first ({error})'
        ) from error


def preexisting_cluster_state():
    managed = {f'namespace/{name}' for name in (NAMESPACE, EDGE, k3s_preview.PREVIEW_NAMESPACE,
                                                k3s_runtime.NAMESPACE)}
    namespaces = {
        line.strip() for line in kubectl(
            'get', 'namespace', '--ignore-not-found', '-o', 'name',
            namespace=None, capture=True,
        ).splitlines() if line.strip()
    }
    found = sorted(managed & namespaces)
    claims = kubectl(
        'get', 'pvc', '--all-namespaces', '--ignore-not-found', '-o', 'name',
        namespace=None, capture=True,
    ).splitlines()
    volumes = kubectl(
        'get', 'pv', '--ignore-not-found', '-o', 'name',
        namespace=None, capture=True,
    ).splitlines()
    found.extend(line.strip() for line in (*claims, *volumes) if line.strip())
    return found


def bootstrap(values):
    """Start a fresh k3s installation without Compose, or repair a marked one."""
    _require_legacy_db_profile('fresh bootstrap')
    require_initialized_k3s()
    require_legacy_service_stopped()
    require_legacy_containers_stopped()
    if (MARKER.exists() or MARKER.is_symlink()) and not marker_present():
        raise RuntimeError('the k3s marker is not a regular file or has invalid contents; refusing to modify the cluster')
    repair = marker_present()
    if not repair:
        containers, volumes = legacy_compose_resources()
        if containers or volumes:
            found = ', '.join([*containers, *volumes])
            raise RuntimeError(
                f'legacy Compose containers/volumes already exist ({found}); '
                'use explicit cluster migrate or restore'
            )
    check_images(values['VAULT_IMAGE_TAG'])
    if not repair:
        existing = preexisting_cluster_state()
        if existing:
            raise RuntimeError(
                'preexisting namespace/data already exists in the cluster '
                f"({', '.join(existing)}); refusing fresh bootstrap without the k3s marker"
            )
        if not host_ports_free():
            raise RuntimeError('refusing fresh bootstrap: public edge ports are already in use')
        if not private_edge_ports_free():
            raise RuntimeError('refusing fresh bootstrap: private metrics ports 19101/19641 are already in use')
        # Durable boundary before any workload or edge can start; a failure
        # afterwards stays in k3s and never starts legacy Compose.
        write_marker()
    up(values)


def rollback(values, lose_changes):
    _require_legacy_db_profile('legacy rollback')
    if nats_ha_enabled():
        raise RuntimeError('NATS HA rollback requires verified reverse drain; no Compose fallback')
    if not MARKER.exists():
        raise RuntimeError('Vault Chat does not run in the cluster')
    if not lose_changes:
        raise RuntimeError('Compose has the data of the day of the migration: messages sent since then stay in the '
                           'cluster only. Repeat with --lose-changes, or restore a later backup (docs/cluster.md)')
    monitored = monitoring_configured()
    if monitored:
        monitoring_stop()
    return_to_compose(values, deliberate=True)
    unit('enable', 'vault-chat.service')
    if monitored:
        k3s_transition.restore_legacy(ROOT, run, unit)


def require_fresh_restore_target():
    """Never touch a cluster with an existing marker, workload or retained data."""
    _require_legacy_db_profile('legacy restore')
    if MARKER.exists() or MARKER.is_symlink():
        raise RuntimeError('this cluster is in use; restore requires a fresh cluster (docs/cluster.md)')
    require_initialized_k3s()
    require_legacy_service_stopped()
    require_legacy_containers_stopped()
    containers, volumes = legacy_compose_resources()
    if containers or volumes:
        raise RuntimeError('legacy Compose containers/volumes already exist; refusing fresh restore')
    for name in (*k3s_transition.LEGACY_UNITS, k3s_transition.FORWARD_UNIT):
        require_legacy_unit_stopped(name)
    project = f'{compose_project()}-monitoring'
    if legacy_docker_available():
        for command in (['docker', 'ps', '-a', '-q'], ['docker', 'volume', 'ls', '-q']):
            if run([*command, '--filter', f'label=com.docker.compose.project={project}'], capture=True).strip():
                raise RuntimeError('legacy monitoring containers/volumes already exist; refusing fresh restore')
    if preexisting_cluster_state():
        raise RuntimeError('preexisting namespace/data already exists in the cluster; refusing fresh restore')
    if not host_ports_free() or not private_edge_ports_free():
        raise RuntimeError('public or private edge ports are already in use; refusing fresh restore')


def validate_restored_monitoring(root, values):
    """Validate settings and archived credentials without creating new secrets."""
    require_standard_monitor_root()
    ha = nats_ha_enabled(root)
    k3s_runtime.render(root, values['PUBLIC_IP'], **({'ha': True} if ha else {}))
    k3s_runtime._secret_manifest(root, k3s_runtime._telegram_chat_id(root) is not None)
    ports = {config.settings(root)[key] for key in k3s_check.PORT_KEYS}
    if ports & {*PUBLIC_TCP_PORTS, 19101, 19641}:
        raise RuntimeError('restored monitoring ports collide with edge ports')
    if not ports_free(root):
        raise RuntimeError('restored monitoring loopback ports are already in use')


def check_restore_archive(path):
    """Check the target and monitoring metadata before extracting real files."""
    require_fresh_restore_target()
    # Only bounded regular files already accepted by archive.py are staged in a
    # private temporary directory. Never extract a full archive for validation.
    from scripts.vps.archive import _verify_config_archive
    with tarfile.open(path) as archive:
        _verify_config_archive(archive)
        members = {PurePosixPath(member.name).as_posix(): member for member in archive.getmembers()}
        if '.env.monitoring' not in members:
            return
        names = {'.env.vps', '.env.monitoring', str(k3s_runtime.GRAFANA_PASSWORD_PATH),
                 str(k3s_runtime.TELEGRAM_TOKEN_PATH), str(k3s_runtime.TELEGRAM_CHAT_ID_PATH),
                 nats_profile.NATS_HA_MARKER_NAME, '.env.push'}
        with tempfile.TemporaryDirectory(prefix='vault-restore-check-') as directory:
            root = Path(directory)
            for name in names & members.keys():
                member = members[name]
                if not member.isfile() or not 0 < member.size <= 65536:
                    raise RuntimeError('invalid restored monitoring configuration or credential file')
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as stream:
                    target.write_bytes(stream.read(65537))
                target.chmod(0o600)
            validate_restored_monitoring(root, environment(root / '.env.vps'))


def restore(values, directory):
    """The second half of scripts/vps/restore.sh: files are decrypted and checked."""
    require_fresh_restore_target()
    ha = nats_ha_enabled()
    if ha:
        raise RuntimeError('NATS HA restore requires verified JetStream backup/restore support')
    check_images(values['VAULT_IMAGE_TAG'])
    monitored = monitoring_configured()
    if monitored:
        validate_restored_monitoring(ROOT, values)
        # Validate all pinned images before a restored workload can start.
        k3s_transition.preflight(ROOT, values['PUBLIC_IP'], run, **({'ha': True} if ha else {}))
    preview_config = configured_preview()
    if preview_config is not None:
        require_compose_stopped()
    data_layer(values)
    load(lambda service: ['cat', directory / f'{service}.dump'], ['gzip', '-dc', directory / 'media-objects.tar.gz'])
    # Restoring with --no-acl must not introduce access to application data.
    reconcile_postgres_metrics(values)
    if preview_config is not None:
        preview_image = stage_preview_layer(preview_config)
        start_preview_layer(preview_config, preview_image)
    application_layer(values)
    internal_ready(values)
    if MARKER.exists() or MARKER.is_symlink():
        raise RuntimeError('the cutover marker appeared before this restore reached its boundary')
    # Durable boundary: from here the k3s edge may accept writes.
    write_marker()
    edge_layer(values)
    ready(values)
    if monitored:
        monitoring_install(values)


def restart(*names, namespace=NAMESPACE):
    if not names:
        raise ValueError("restart requires at least one deployment name")
    kubectl('rollout', 'restart', *[f'deployment/{name}' for name in names], namespace=namespace, capture=True)
    rollout('deployment', *names, namespace=namespace)


def renew_tls(values):
    _require_no_pending_cnpg()
    turn_tls = turn_tls_enabled(values)
    apply_secrets(values, only=('gateway-tls', 'turn-tls') if turn_tls else 'gateway-tls')
    restart('gateway')
    if turn_tls:
        # coturn uses Recreate; restarting it interrupts active calls (docs/tls-lifecycle.md).
        try:
            restart('coturn', namespace=EDGE)
        except (RuntimeError, OSError, subprocess.SubprocessError):
            raise RuntimeError('TURN TLS certificate applied but coturn restart failed; inspect coturn readiness before declaring renewal successful') from None
    ready(values)


def status():
    nats_ha_enabled()
    preview_config = configured_preview()
    for namespace in (NAMESPACE, EDGE):
        kubectl('get', 'deployments,statefulsets,pods', '-o', 'wide', namespace=namespace)
    if preview_config is not None:
        kubectl('get', 'deployments,statefulsets,pods', '-o', 'wide',
                namespace=k3s_preview.PREVIEW_NAMESPACE)
    return kubectl('top', 'pods')


def restart_cluster(values):
    _require_no_pending_cnpg()
    if nats_ha_enabled():
        raise RuntimeError(
            'refusing HA NATS restart/rotation: all three brokers must not be restarted together; '
            'a safe sequential rotation requires live leader/quorum, stream replication/lag and '
            'pending-signal validation that is not implemented yet (docs/nats-ha-vps.md)'
        )
    if _active_cnpg() is not None:
        cnpg_runtime.guard_activated_cluster(ROOT, kubectl=kubectl)
    preview_config = configured_preview()
    apply_secrets(values)
    if push_enabled():
        kubectl('rollout', 'restart', 'statefulset/nats', capture=True)
        rollout('statefulset', 'nats')
    restart(*deployments())
    if preview_config is not None:
        image = verified_preview_image(preview_config)
        k3s_preview.stage_secret(ROOT, apply=apply)
        kubectl('rollout', 'restart',
                *[f'deployment/{name}' for name in k3s_preview.PREVIEW_DEPLOYMENTS],
                namespace=k3s_preview.PREVIEW_NAMESPACE, capture=True)
        k3s_preview.rollout_preview(kubectl)
        k3s_preview.verify_preview(preview_config.image_tag, image, kubectl=kubectl, run=run)
    ready(values)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('wait-system', 'bootstrap', 'up', 'status', 'tls', 'restart', 'dump-objects',
                 'monitoring-install', 'monitoring-up', 'monitoring-stop', 'monitoring-status'):
        commands.add_parser(name)
    commands.add_parser('migrate').add_argument('--with-monitoring', action='store_true')
    commands.add_parser('import').add_argument('tag')
    commands.add_parser('check-images').add_argument('tag')
    commands.add_parser('check-preview-image').add_argument('tag')
    commands.add_parser('load-backup').add_argument('directory', type=Path)
    commands.add_parser('check-restore').add_argument('archive', type=Path)
    commands.add_parser('rollback').add_argument('--lose-changes', action='store_true')
    commands.add_parser('invite').add_argument('email')
    args = parser.parse_args()
    if args.command not in ('status', 'monitoring-status', 'dump-objects', 'check-images', 'check-restore', 'check-preview-image', 'wait-system'):
        _require_no_pending_cnpg()
    if args.command == 'wait-system':
        return wait_system()
    if args.command == 'import':
        return import_images(args.tag)
    if args.command == 'check-restore':
        return check_restore_archive(args.archive)
    if args.command == 'check-images':
        return check_images(args.tag)
    if args.command == 'check-preview-image':
        def missing(*_):
            raise RuntimeError('preview image must already be imported for restore')
        return k3s_preview.stage_image(args.tag, run=run, pipe=missing)
    if args.command == 'status':
        return status()
    if args.command == 'monitoring-status':
        return monitoring_status()
    if args.command == 'dump-objects':
        with objects() as command:
            subprocess.run([*command, 'tar', '-C', '/data', '-czf', '-', '.'], check=True)
        return None
    values = environment(ROOT / '.env.vps')
    if args.command == 'migrate':
        if args.with_monitoring:
            if not monitoring_configured():
                raise RuntimeError(
                    'monitoring is not configured (.env.monitoring); refusing to migrate with monitoring')
            _migrate(values, monitor=True)
        else:
            migrate(values)
    elif args.command == 'rollback':
        rollback(values, args.lose_changes)
    elif args.command == 'load-backup':
        restore(values, args.directory)
    elif args.command == 'bootstrap':
        bootstrap(values)
    elif not MARKER.exists():
        raise RuntimeError('Vault Chat does not run in the cluster; use migrate or restore')
    elif args.command == 'up':
        up(values)
    elif args.command == 'monitoring-install':
        monitoring_install(values)
    elif args.command == 'monitoring-up':
        monitoring_up(values)
    elif args.command == 'monitoring-stop':
        monitoring_stop()
    elif args.command == 'invite':
        kubectl('exec', 'deploy/auth', '--', '/usr/local/bin/invite', args.email)
    elif args.command == 'tls':
        renew_tls(values)
    elif args.command == 'restart':
        restart_cluster(values)


if __name__ == '__main__':
    def stop(number, _):
        raise SystemExit(128 + number)
    # A lost SSH session or a stop must still bring Compose back.
    for number in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(number, stop)
    try:
        main()
    except (RuntimeError, OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f'cluster: {type(error).__name__}: {error}')
