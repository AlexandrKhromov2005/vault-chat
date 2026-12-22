#!/usr/bin/env python3
"""Run Vault Chat on a local throwaway Kubernetes cluster (docs/kubernetes.md).

    scripts/k8s_demo.py up          build the images, create the cluster, deploy
    scripts/k8s_demo.py status      Pods, Services and their CPU and memory
    scripts/k8s_demo.py kubeconfig  print the path for `export KUBECONFIG=...`
    scripts/k8s_demo.py down        delete the cluster with all its data

Needs Docker, kind, kubectl and OpenSSL. The cluster has its own kubeconfig and
ownership marker; up and down refuse a same-named cluster they did not create
and never touch the user's current context.
"""
import argparse
import base64
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / 'deployments/k8s'
NAMESPACE = 'vault-chat'
IMAGES = {service: ['--build-arg', f'SERVICE={service}'] for service in ('auth', 'chat', 'media', 'gateway')}
IMAGES['minio'] = ['-f', 'Dockerfile.minio']
DATABASES = ('auth-postgres', 'chat-postgres', 'media-postgres')
PORT_PLACEHOLDER = 'hostPort: 0 '


class Demo:
    """One kind cluster, addressed only through its own kubeconfig."""

    def __init__(self, name='vault-chat-demo', port=8088, directory=ROOT / '.tools/k8s-demo'):
        self.name, self.port = name, port
        self.directory = Path(directory)
        self.kubeconfig = self.directory / 'kubeconfig'
        self.marker = self.directory / 'ownership.json'
        self.endpoint = None
        # The pinned kind may live next to the other project tools.
        self.env = dict(os.environ, PATH=f"{ROOT / '.tools/bin'}{os.pathsep}{os.environ.get('PATH', '')}")
        self.env['KIND_EXPERIMENTAL_PROVIDER'] = 'docker'

    def run(self, *command, stdin=None, capture=False, timeout=600):
        result = subprocess.run([str(part) for part in command], cwd=ROOT, env=self.env, input=stdin, text=True,
                                capture_output=capture, timeout=timeout)
        if result.returncode:
            detail = (result.stderr or '').strip()[-2000:] if capture else ''
            raise RuntimeError(f"{' '.join(map(str, command[:6]))} failed ({result.returncode}) {detail}")
        return result.stdout

    def kubectl(self, *command, **options):
        return self.run('kubectl', '--kubeconfig', self.kubeconfig, '--context', f'kind-{self.name}',
                        *command, **options)

    def exists(self):
        return self.name in self.run('kind', 'get', 'clusters', capture=True).split()

    def preflight(self):
        missing = [tool for tool in ('docker', 'kind', 'kubectl', 'openssl')
                   if not shutil.which(tool, path=self.env['PATH'])]
        if missing:
            raise RuntimeError(f"not found: {', '.join(missing)} (docs/kubernetes.md)")
        # Ask the Docker CLI for its effective endpoint so DOCKER_CONTEXT keeps
        # its precedence over DOCKER_HOST and Docker's config is not mutated.
        endpoint = self.run(
            'docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}', capture=True).strip()
        if not endpoint.startswith('unix:///') or '\x00' in endpoint or any(ch.isspace() for ch in endpoint):
            raise RuntimeError('the demo cluster requires an absolute local Unix Docker endpoint')
        self.env['DOCKER_HOST'] = endpoint
        self.env.pop('DOCKER_CONTEXT', None)
        self.env['KIND_EXPERIMENTAL_PROVIDER'] = 'docker'
        self.endpoint = endpoint
        return endpoint

    def container_id(self, node):
        identity = self.run('docker', 'inspect', '--type=container', '--format', '{{.Id}}', node,
                            capture=True).strip()
        if not re.fullmatch(r'[0-9a-f]{64}', identity):
            raise RuntimeError(f'could not read the container ID of node {node}')
        return identity

    def kubeconfig_sha256(self):
        path = self.kubeconfig
        try:
            info = path.lstat()
        except OSError as error:
            raise RuntimeError(f'cluster {self.name} has no dedicated kubeconfig {path}; '
                               'refusing to touch it') from error
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(f'dedicated kubeconfig {path} is not a regular file; refusing to touch it')
        try:
            return hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as error:
            raise RuntimeError(f'could not read dedicated kubeconfig {path}; refusing to touch it') from error

    def ownership_files_present(self):
        return any(path.exists() or path.is_symlink() for path in (self.marker, self.kubeconfig))

    def ownership(self, endpoint):
        kubeconfig_sha256 = self.kubeconfig_sha256()
        try:
            data = json.loads(self.marker.read_text())
        except (OSError, ValueError) as error:
            raise RuntimeError(f'cluster {self.name} exists without a valid ownership marker {self.marker}; '
                               'refusing to touch it') from error
        valid = (isinstance(data, dict)
                 and data.get('version') == 1
                 and data.get('name') == self.name
                 and data.get('docker_endpoint') == endpoint
                 and data.get('kubeconfig_sha256') == kubeconfig_sha256
                 and isinstance(data.get('cluster_id'), str)
                 and re.fullmatch(r'[0-9a-f]{32}', data['cluster_id'])
                 and isinstance(data.get('node'), str) and data['node']
                 and isinstance(data.get('node_id'), str)
                 and re.fullmatch(r'[0-9a-f]{64}', data['node_id']))
        if not valid:
            raise RuntimeError(f'ownership marker {self.marker} does not match cluster {self.name} on '
                               f'{endpoint}; refusing to touch it')
        nodes = self.run('kind', 'get', 'nodes', '--name', self.name, capture=True).split()
        if nodes != [data['node']]:
            raise RuntimeError(f'cluster {self.name} nodes do not match ownership marker; refusing to touch it')
        if self.container_id(data['node']) != data['node_id']:
            raise RuntimeError(f'cluster {self.name} node container ID does not match ownership marker; '
                               'refusing to touch it')
        return data

    def write_ownership(self, endpoint, node, node_id):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        data = {'version': 1, 'name': self.name, 'cluster_id': secrets.token_hex(16),
                'docker_endpoint': endpoint, 'node': node, 'node_id': node_id,
                'kubeconfig_sha256': self.kubeconfig_sha256()}
        handle, temporary = tempfile.mkstemp(prefix='.ownership-', dir=self.directory)
        path = Path(temporary)
        try:
            with os.fdopen(handle, 'w') as stream:
                json.dump(data, stream, sort_keys=True)
                stream.write('\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(path, self.marker)
        except BaseException:
            path.unlink(missing_ok=True)
            raise

    def build(self):
        for name, options in IMAGES.items():
            step(f'image {name}')
            self.run('docker', 'build', '-q', *options, '-t', f'vault-chat/{name}:k8s-demo', '.', timeout=3600)

    def create(self):
        if not self.endpoint:
            raise RuntimeError('preflight must pass before creating the cluster')
        config = (MANIFESTS / 'kind.yaml').read_text()
        if config.count(PORT_PLACEHOLDER) != 1:
            raise RuntimeError('deployments/k8s/kind.yaml has no port to fill in')
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.run('kind', 'create', 'cluster', '--name', self.name, '--kubeconfig', self.kubeconfig,
                 '--wait', '180s', '--config', '-',
                 stdin=config.replace(PORT_PLACEHOLDER, f'hostPort: {self.port} '))
        if not self.kubeconfig.is_file():
            raise RuntimeError(f'kind created {self.name} without dedicated kubeconfig {self.kubeconfig}; '
                               'refusing to write an ownership marker')
        self.kubeconfig_sha256()
        nodes = self.run('kind', 'get', 'nodes', '--name', self.name, capture=True).split()
        if len(nodes) != 1:
            raise RuntimeError(f'kind cluster {self.name} does not have exactly one node; '
                               'refusing to write an ownership marker')
        node = nodes[0]
        # Every later command, here and in a terminal, needs no -n. Set the
        # namespace once before hashing the kubeconfig into the marker.
        self.kubectl('config', 'set-context', '--current', f'--namespace={NAMESPACE}', capture=True)
        self.write_ownership(self.endpoint, node, self.container_id(node))

    def deploy(self):
        self.kubectl('apply', '-k', MANIFESTS / 'base', capture=True)
        self.kubectl('apply', '-k', MANIFESTS / 'metrics-server', capture=True)
        self.secrets()
        step('databases, Redis and MinIO')
        self.kubectl('apply', '-k', MANIFESTS / 'data', capture=True)
        self.wait('statefulset', *DATABASES, 'minio')
        self.wait('deployment', 'redis', 'profile-cache')
        step('migrations and the S3 bucket')
        # A Job cannot be changed after it ran; the jobs are repeatable.
        self.kubectl('delete', '-k', MANIFESTS / 'jobs', '--ignore-not-found', capture=True)
        self.kubectl('apply', '-k', MANIFESTS / 'jobs', capture=True)
        self.kubectl('wait', '--for=condition=complete', 'job', '--all', '--timeout=180s', capture=True)
        step('Auth, Chat, Media and three Gateway replicas')
        self.kubectl('apply', '-k', MANIFESTS / 'app', capture=True)
        self.wait('deployment', 'auth', 'chat', 'media', 'gateway')

    def wait(self, kind, *names):
        for name in names:
            self.kubectl('rollout', 'status', f'{kind}/{name}', '--timeout=300s', capture=True)

    def secrets(self):
        """Random credentials, sent to the cluster over stdin only. They are
        created once: the databases keep the passwords they started with."""
        wanted = secret_names()
        present = set(self.kubectl('get', 'secrets', '-o', 'name', capture=True).split())
        existing = {name for name in wanted if f'secret/{name}' in present}
        if existing == wanted:
            return
        if existing:
            raise RuntimeError('an interrupted run left some of the secrets; run `down`, then `up`')
        step('secrets')
        items = [{'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {'name': name, 'namespace': NAMESPACE},
                  'data': {key: base64.b64encode(value).decode() for key, value in data.items()}}
                 for name, data in generate_secrets().items()]
        self.kubectl('create', '-f', '-', capture=True,
                     stdin=json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': items}))

    def ready(self, timeout=90):
        """Gateway answers /ready once it reaches Auth, Chat and Media."""
        deadline = time.monotonic() + timeout
        while True:
            with contextlib.suppress(OSError):
                with urllib.request.urlopen(f'http://127.0.0.1:{self.port}/ready', timeout=5) as response:
                    if response.status == 200:
                        return
            if time.monotonic() > deadline:
                raise RuntimeError(f'http://127.0.0.1:{self.port}/ready does not answer 200')
            time.sleep(1)

    def up(self):
        endpoint = self.preflight()
        reused = self.exists()
        if reused:
            self.ownership(endpoint)
        elif self.ownership_files_present():
            raise RuntimeError(f'stale local kubeconfig or ownership marker for {self.name} in {self.directory}; '
                               'inspect and remove only the stale files yourself')
        self.build()
        if reused:
            # Revalidate ownership after the build, immediately before loading or deploying.
            self.ownership(endpoint)
        else:
            if self.exists():
                raise RuntimeError(f'cluster {self.name} appeared during the build; refusing to touch it')
            if self.ownership_files_present():
                raise RuntimeError(f'stale local kubeconfig or ownership marker for {self.name} in {self.directory}; '
                                   'inspect and remove only the stale files yourself')
            step(f'cluster {self.name}')
            self.create()
            # Validate the newly recorded ownership before loading or deploying.
            self.ownership(endpoint)
        step('loading the images into the cluster')
        self.run('kind', 'load', 'docker-image', '--name', self.name,
                 *[f'vault-chat/{name}:k8s-demo' for name in IMAGES], capture=True)
        self.deploy()
        if reused:
            # The tag stays the same, so running Pods do not notice new images.
            self.kubectl('rollout', 'restart', 'deployment', 'auth', 'chat', 'media', 'gateway', capture=True)
            self.wait('deployment', 'auth', 'chat', 'media', 'gateway')
        step('metrics-server')
        self.kubectl('-n', 'kube-system', 'rollout', 'status', 'deployment/metrics-server', '--timeout=180s',
                     capture=True)
        self.ready()

    def down(self):
        endpoint = self.preflight()
        if not self.exists():
            if self.ownership_files_present():
                raise RuntimeError(f'cluster {self.name} was not found, but stale local ownership files remain in '
                                   f'{self.directory}; refusing to guess')
            return
        self.ownership(endpoint)
        self.run('kind', 'delete', 'cluster', '--name', self.name, '--kubeconfig', self.kubeconfig)
        self.kubeconfig.unlink(missing_ok=True)
        self.marker.unlink(missing_ok=True)

    def status(self):
        endpoint = self.preflight()
        self.ownership(endpoint)
        self.kubectl('get', 'deployments,statefulsets,pods,services', '-o', 'wide')
        with contextlib.suppress(RuntimeError):
            self.kubectl('top', 'pods', '--containers')


def secret_names():
    return {'auth-db', 'chat-db', 'media-db', 'redis', 'profile-cache', 's3-root', 's3-media', 'auth-jwt',
            'rpc-auth', 'rpc-chat', 'rpc-media', 'rpc-gateway'}


def generate_secrets():
    """Every secret by name. The key files exist only in a private temporary
    directory, and the CA signing key never leaves it."""
    def password():
        return secrets.token_hex(24).encode()

    result = {f'{service}-db': {'owner-password': password(), 'runtime-password': password()}
              for service in ('auth', 'chat', 'media')}
    result.update({name: {'password': password()} for name in ('redis', 'profile-cache')})
    result.update({name: {'access-key': secrets.token_hex(8).encode(), 'secret-key': password()}
                   for name in ('s3-root', 's3-media')})
    spec = importlib.util.spec_from_file_location('rpc_certs', ROOT / 'scripts/gen-rpc-certs.py')
    certs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(certs)
    with tempfile.TemporaryDirectory(prefix='vault-chat-k8s-') as directory:
        with contextlib.redirect_stdout(sys.stderr):
            certs.issue(directory)
        for service in ('auth', 'chat', 'media', 'gateway'):
            result[f'rpc-{service}'] = {name: (Path(directory) / 'rpc' / service / name).read_bytes()
                                        for name in ('ca.pem', 'tls.crt', 'tls.key')}
        jwt = Path(directory) / 'jwt'
        subprocess.run(['sh', str(ROOT / 'scripts/gen-jwt-keys.sh'), str(jwt)], check=True, capture_output=True)
        result['auth-jwt'] = {name: (jwt / name).read_bytes()
                              for name in ('auth_jwt_private.pem', 'auth_jwt_public.pem')}
    return result


def step(text):
    print(f'==> {text}', file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('up', 'status', 'kubeconfig', 'down'))
    parser.add_argument('--port', type=int, default=8088, help='loopback port of the Gateway for a new cluster')
    args = parser.parse_args()
    demo = Demo(port=args.port)
    if args.command == 'kubeconfig':
        print(demo.kubeconfig)
        return
    getattr(demo, args.command)()
    if args.command == 'up':
        print(f'\nVault Chat: http://localhost:{demo.port}/\nexport KUBECONFIG={demo.kubeconfig}')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f'k8s demo failed: {error}')
