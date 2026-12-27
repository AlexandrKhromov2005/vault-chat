"""Deterministic source-level tests for scripts/vps/k3s_preview.py."""
from __future__ import annotations

import base64
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import k3s_preview as kp  # noqa: E402

DOCKER_REF = 'vault-chat/preview:v1'
CONTAINERD_REF = 'docker.io/vault-chat/preview:v1'

OCI_INDEX = 'application/vnd.oci.image.index.v1+json'
OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
OCI_CONFIG = 'application/vnd.oci.image.config.v1+json'


def digest(number: int) -> str:
    return 'sha256:' + f'{number:064x}'


def index_document(manifest: str, config: str, arch: str = 'amd64') -> str:
    return json.dumps({
        'schemaVersion': 2,
        'mediaType': OCI_INDEX,
        'manifests': [{
            'mediaType': OCI_MANIFEST,
            'digest': manifest,
            'size': 123,
            'platform': {'os': 'linux', 'architecture': arch},
        }],
        'config': {'digest': config},
    })


def manifest_document(config: str) -> str:
    return json.dumps({
        'schemaVersion': 2,
        'mediaType': OCI_MANIFEST,
        'config': {'mediaType': OCI_CONFIG, 'digest': config, 'size': 123},
        'layers': [],
    })


def docker_inspect(image_id: str) -> str:
    return json.dumps({'Id': image_id, 'RepoTags': [DOCKER_REF]})


def ctr_list(digest_value: str | None) -> str:
    header = 'REF TYPE DIGEST SIZE PLATFORMS LABELS'
    if digest_value is None:
        return header + '\n'
    return (
        header + '\n'
        + f'{CONTAINERD_REF} {OCI_INDEX} {digest_value} 123 linux/amd64,linux/arm64\n'
    )


class ScriptedRun:
    def __init__(self, responses):
        self.responses = responses
        self.calls: list[list[str]] = []

    def __call__(self, command, *, capture=False, **kwargs):
        self.calls.append(list(command))
        key = tuple(command)
        response = self.responses.get(key)
        if response is None:
            raise AssertionError(f'unexpected command: {command!r}')
        return response() if callable(response) else response


class FakeKubectl:
    def __init__(self, responses=None):
        self.responses = responses or {}
        self.calls: list[tuple[list[str], str | None, bool]] = []

    def __call__(self, *arguments, namespace=None, capture=False, **kwargs):
        args = [str(argument) for argument in arguments]
        self.calls.append((args, namespace, capture))
        key = tuple(args)
        response = self.responses.get(key)
        if response is None:
            if args[:1] in (['rollout'], ['delete']):
                return ''
            raise AssertionError(f'unexpected kubectl call: {args!r}')
        return response() if callable(response) else response


def image_responses(manifest: str, config: str, *, docker_id: str,
                    target: str, arch: str = 'amd64', index: bool = True):
    responses = {
        ('docker', 'image', 'inspect', '--format', '{{json .}}', DOCKER_REF):
            docker_inspect(docker_id),
        ('k3s', 'ctr', '-n', 'k8s.io', 'images', 'ls'): ctr_list(target),
        ('k3s', 'ctr', '-n', 'k8s.io', 'content', 'get', manifest):
            manifest_document(config),
        ('k3s', 'crictl', 'inspecti', CONTAINERD_REF):
            json.dumps({'status': {'id': config, 'repoTags': [CONTAINERD_REF]}}),
    }
    if index:
        responses[('k3s', 'ctr', '-n', 'k8s.io', 'content', 'get', target)] = (
            index_document(manifest, config, arch)
        )
    return responses


class StageImageTests(unittest.TestCase):
    def test_index_is_resolved_to_exact_cri_config_digest_without_pull(self):
        index_digest, manifest_digest, config_digest = digest(1), digest(2), digest(3)
        run = ScriptedRun(image_responses(
            manifest_digest, config_digest, docker_id=index_digest,
            target=index_digest,
        ))
        pipe_calls = []
        image = kp.stage_image(
            'v1', run=run, pipe=lambda *args: pipe_calls.append(args),
            architecture='amd64',
        )
        self.assertEqual(image.config_digest, config_digest)
        self.assertEqual(image.manifest_digest, manifest_digest)
        self.assertEqual(image.docker_id, index_digest)
        self.assertEqual(pipe_calls, [])
        self.assertFalse(any('pull' in part for call in run.calls for part in call))

    def test_direct_manifest_accepts_matching_manifest_or_config_id(self):
        manifest_digest, config_digest = digest(2), digest(3)
        for docker_id in (manifest_digest, config_digest):
            with self.subTest(docker_id=docker_id):
                responses = {
                    ('docker', 'image', 'inspect', '--format', '{{json .}}', DOCKER_REF):
                        docker_inspect(docker_id),
                    ('k3s', 'ctr', '-n', 'k8s.io', 'images', 'ls'):
                        f'REF TYPE DIGEST SIZE PLATFORMS LABELS\n'
                        f'{CONTAINERD_REF} {OCI_MANIFEST} {manifest_digest} 1 linux/amd64\n',
                    ('k3s', 'ctr', '-n', 'k8s.io', 'content', 'get', manifest_digest):
                        manifest_document(config_digest),
                    ('k3s', 'crictl', 'inspecti', CONTAINERD_REF):
                        json.dumps({'status': {'id': config_digest}}),
                }
                run = ScriptedRun(responses)
                image = kp.stage_image(
                    'v1', run=run, pipe=lambda *_: self.fail('unexpected import'),
                    architecture='linux/amd64',
                )
                self.assertEqual(image.config_digest, config_digest)

    def test_mismatched_existing_tag_is_rejected_before_import(self):
        index_digest, manifest_digest, config_digest = digest(1), digest(2), digest(3)
        run = ScriptedRun(image_responses(
            manifest_digest, config_digest, docker_id=digest(9),
            target=index_digest,
        ))
        with self.assertRaises(kp.PreviewError):
            kp.stage_image(
                'v1', run=run, pipe=lambda *_: self.fail('unexpected import'),
                architecture='amd64',
            )

    def test_missing_tag_is_imported_from_docker_save_then_verified(self):
        index_digest, manifest_digest, config_digest = digest(1), digest(2), digest(3)
        imported = False

        def images():
            return ctr_list(index_digest if imported else None)

        def pipe(producer, consumer):
            nonlocal imported
            self.assertEqual(producer, ['docker', 'save', DOCKER_REF])
            self.assertEqual(
                consumer,
                ['k3s', 'ctr', '-n', 'k8s.io', 'images', 'import', '-'],
            )
            imported = True

        responses = image_responses(
            manifest_digest, config_digest, docker_id=index_digest,
            target=index_digest,
        )
        responses[('k3s', 'ctr', '-n', 'k8s.io', 'images', 'ls')] = images
        run = ScriptedRun(responses)
        image = kp.stage_image('v1', run=run, pipe=pipe, architecture='amd64')
        self.assertTrue(imported)
        self.assertEqual(image.config_digest, config_digest)

    def test_selected_arm64_manifest_and_unsupported_media_fail_closed(self):
        index_digest, manifest_digest, config_digest = digest(1), digest(2), digest(3)
        index = json.dumps({
            'schemaVersion': 2,
            'mediaType': OCI_INDEX,
            'manifests': [
                {'digest': digest(4), 'mediaType': OCI_MANIFEST,
                 'platform': {'os': 'linux', 'architecture': 'amd64'}},
                {'digest': manifest_digest, 'mediaType': OCI_MANIFEST,
                 'platform': {'os': 'linux', 'architecture': 'arm64'}},
            ],
        })
        responses = {
            ('docker', 'image', 'inspect', '--format', '{{json .}}', DOCKER_REF):
                docker_inspect(index_digest),
            ('k3s', 'ctr', '-n', 'k8s.io', 'images', 'ls'): ctr_list(index_digest),
            ('k3s', 'ctr', '-n', 'k8s.io', 'content', 'get', index_digest): index,
            ('k3s', 'ctr', '-n', 'k8s.io', 'content', 'get', manifest_digest):
                manifest_document(config_digest),
            ('k3s', 'crictl', 'inspecti', CONTAINERD_REF):
                json.dumps({'status': {'id': config_digest}}),
        }
        run = ScriptedRun(responses)
        image = kp.stage_image(
            'v1', run=run, pipe=lambda *_: self.fail('unexpected import'),
            architecture='arm64',
        )
        self.assertEqual(image.manifest_digest, manifest_digest)

        responses[('k3s', 'ctr', '-n', 'k8s.io', 'content', 'get', index_digest)] = (
            json.dumps({'mediaType': 'application/x-unsupported', 'manifests': []})
        )
        with self.assertRaises(kp.PreviewError):
            kp.stage_image(
                'v1', run=ScriptedRun(responses),
                pipe=lambda *_: self.fail('unexpected import'), architecture='amd64',
            )

    def test_mismatched_cri_image_id_is_rejected(self):
        index_digest, manifest_digest, config_digest = digest(1), digest(2), digest(3)
        responses = image_responses(
            manifest_digest, config_digest, docker_id=index_digest,
            target=index_digest,
        )
        responses[('k3s', 'crictl', 'inspecti', CONTAINERD_REF)] = json.dumps(
            {'status': {'id': digest(9)}}
        )
        with self.assertRaises(kp.PreviewError):
            kp.stage_image(
                'v1', run=ScriptedRun(responses),
                pipe=lambda *_: self.fail('unexpected import'), architecture='amd64',
            )


def make_checkout(temp: Path) -> Path:
    preview = temp / 'deployments/k8s/vps/preview'
    preview.mkdir(parents=True)
    (preview / 'namespace.yaml').write_text(
        'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: vault-chat-preview\n',
        encoding='utf-8',
    )
    (preview / 'runtime-class.yaml').write_text(
        'apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata:\n  name: vault-preview\n',
        encoding='utf-8',
    )
    (preview / 'network-policies.yaml').write_text(
        'apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n'
        'metadata:\n  name: preview-from-media\n  namespace: vault-chat-preview\n',
        encoding='utf-8',
    )
    (preview / 'workers.yaml').write_text(
        'apiVersion: v1\nkind: Service\nmetadata:\n  name: media-preview-1\n---\n'
        'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: media-preview-1\n'
        'spec:\n  replicas: 1\n  template:\n    spec:\n'
        '      runtimeClassName: vault-preview\n'
        '      containers:\n      - name: media-preview-1\n'
        '        image: vault-chat/preview:PREVIEW_RELEASE\n---\n'
        'apiVersion: v1\nkind: Service\nmetadata:\n  name: media-preview-2\n---\n'
        'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: media-preview-2\n'
        'spec:\n  replicas: 1\n  template:\n    spec:\n'
        '      runtimeClassName: vault-preview\n'
        '      containers:\n      - name: media-preview-2\n'
        '        image: vault-chat/preview:PREVIEW_RELEASE\n',
        encoding='utf-8',
    )
    secrets = temp / 'secrets/rpc/preview'
    secrets.mkdir(parents=True)
    (secrets / 'ca.pem').write_bytes(b'test-ca')
    (secrets / 'tls.crt').write_bytes(b'test-cert')
    (secrets / 'tls.key').write_bytes(b'test-key')
    return temp


class StagingTests(unittest.TestCase):
    def test_isolation_and_secret_stage_without_workloads_or_printing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = make_checkout(Path(directory))
            applied: list[str] = []
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                kp.stage_isolation(root, apply=applied.append)
                self.assertEqual(len(applied), 3)
                self.assertFalse(any('kind: Deployment' in text for text in applied))
                kp.stage_secret(root, apply=applied.append)
            self.assertEqual(output.getvalue(), '')
            secret = json.loads(applied[-1])
            self.assertEqual(secret['kind'], 'Secret')
            self.assertEqual(secret['metadata'], {
                'name': 'rpc-preview', 'namespace': 'vault-chat-preview',
            })
            self.assertEqual(set(secret['data']), {'ca.pem', 'tls.crt', 'tls.key'})
            self.assertEqual(base64.b64decode(secret['data']['tls.key']), b'test-key')

    def test_secret_error_never_contains_secret_material(self):
        with tempfile.TemporaryDirectory() as directory:
            root = make_checkout(Path(directory))
            (root / 'secrets/rpc/preview/tls.key').unlink()
            with self.assertRaises(kp.PreviewError) as caught:
                kp.build_preview_secret(root)
            self.assertNotIn('test-ca', str(caught.exception))
            self.assertNotIn('test-cert', str(caught.exception))

    def test_workers_render_requires_exactly_two_replacements(self):
        with tempfile.TemporaryDirectory() as directory:
            root = make_checkout(Path(directory))
            rendered = kp.render_workers(root, 'v1')
            self.assertEqual(rendered.count('vault-chat/preview:v1'), 2)
            self.assertNotIn('PREVIEW_RELEASE', rendered)
            workers = root / 'deployments/k8s/vps/preview/workers.yaml'
            workers.write_text(
                workers.read_text(encoding='utf-8')
                + '\n# stray vault-chat/preview:PREVIEW_RELEASE\n',
                encoding='utf-8',
            )
            with self.assertRaises(kp.PreviewError):
                kp.render_workers(root, 'v1')

    def test_isolation_rejects_manifest_that_introduces_a_workload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = make_checkout(Path(directory))
            path = root / 'deployments/k8s/vps/preview/namespace.yaml'
            path.write_text(
                path.read_text(encoding='utf-8') + '\nkind: Deployment\n',
                encoding='utf-8',
            )
            applied: list[str] = []
            with self.assertRaises(kp.PreviewError):
                kp.stage_isolation(root, apply=applied.append)
            self.assertEqual(applied, [])


class StartVerifyStopTests(unittest.TestCase):
    def test_start_requires_compose_stopped_then_rolls_out_exact_deployments(self):
        with tempfile.TemporaryDirectory() as directory:
            root = make_checkout(Path(directory))
            kubectl = FakeKubectl()
            applied: list[str] = []
            with self.assertRaises(kp.PreviewError):
                kp.start_preview(
                    root, 'v1', apply=applied.append, kubectl=kubectl,
                    compose_stopped=False,
                )
            self.assertEqual(applied, [])
            self.assertEqual(kubectl.calls, [])

            kp.start_preview(
                root, 'v1', apply=applied.append, kubectl=kubectl,
                compose_stopped=lambda: True,
            )
            self.assertEqual(len(applied), 1)
            self.assertEqual(applied[0].count('image: vault-chat/preview:v1'), 2)
            rollouts = [call for call in kubectl.calls if call[0][:2] == ['rollout', 'status']]
            self.assertEqual(len(rollouts), 2)
            self.assertEqual(
                {call[0][2] for call in rollouts},
                {'deployment/media-preview-1', 'deployment/media-preview-2'},
            )
            self.assertTrue(all(call[1] == kp.PREVIEW_NAMESPACE for call in rollouts))

    def test_verify_checks_runtime_readiness_and_host_cgroup2(self):
        index_digest, manifest_digest, config_digest = digest(1), digest(2), digest(3)
        image = kp.PreviewImage(
            tag='v1', reference=DOCKER_REF, containerd_ref=CONTAINERD_REF,
            docker_id=index_digest, manifest_digest=manifest_digest,
            config_digest=config_digest,
        )
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            addresses = {
                'media-preview-1': ('containerd://' + 'a' * 64, 101),
                'media-preview-2': ('containerd://' + 'b' * 64, 102),
            }
            kubectl_responses = {}
            run_responses = {}
            for name, (container_id, pid) in addresses.items():
                deployment = {
                    'metadata': {'name': name, 'namespace': kp.PREVIEW_NAMESPACE},
                    'spec': {
                        'replicas': 1,
                        'template': {'spec': {
                            'runtimeClassName': 'vault-preview',
                            'containers': [{'name': name, 'image': DOCKER_REF}],
                        }},
                    },
                }
                pod = {
                    'metadata': {
                        'name': f'{name}-pod', 'namespace': kp.PREVIEW_NAMESPACE,
                        'labels': {'app': name},
                    },
                    'spec': {
                        'runtimeClassName': 'vault-preview',
                        'containers': [{'name': name, 'image': DOCKER_REF}],
                    },
                    'status': {
                        'phase': 'Running',
                        'conditions': [{'type': 'Ready', 'status': 'True'}],
                        'containerStatuses': [{
                            'name': name, 'ready': True, 'image': CONTAINERD_REF,
                            'imageID': config_digest, 'containerID': container_id,
                        }],
                    },
                }
                kubectl_responses[('get', 'deployment', name, '-o', 'json')] = (
                    json.dumps(deployment)
                )
                kubectl_responses[(
                    'get', 'pods', '-l', f'app={name}', '-o', 'json',
                )] = json.dumps({'items': [pod]})
                identifier = container_id.removeprefix('containerd://')
                run_responses[('k3s', 'crictl', 'inspect', identifier)] = json.dumps({
                    'status': {'id': identifier}, 'info': {'pid': pid},
                })
                cgroup = temp / 'sys/fs/cgroup/kubepods.slice' / f'{name}.scope'
                cgroup.mkdir(parents=True)
                (cgroup / 'pids.max').write_text('16\n', encoding='utf-8')
                (cgroup / 'memory.max').write_text('201326592\n', encoding='utf-8')
                (cgroup / 'memory.swap.max').write_text('0\n', encoding='utf-8')
                proc = temp / 'proc' / str(pid)
                proc.mkdir(parents=True)
                (proc / 'cgroup').write_text(
                    f'0::/kubepods.slice/{name}.scope\n', encoding='utf-8',
                )

            kubectl = FakeKubectl(kubectl_responses)
            run = ScriptedRun(run_responses)
            kp.verify_preview(
                'v1', image, kubectl=kubectl, run=run,
                proc_root=temp / 'proc', cgroup_root=temp / 'sys/fs/cgroup',
            )
            self.assertEqual(len(kubectl.calls), 4)
            self.assertEqual(len(run.calls), 2)

            key = ('get', 'pods', '-l', 'app=media-preview-1', '-o', 'json')
            bad = json.loads(kubectl_responses[key])
            del bad['items'][0]['status']['containerStatuses'][0]['imageID']
            with self.assertRaises(kp.PreviewError):
                kp.verify_preview(
                    'v1', image, kubectl=FakeKubectl(kubectl_responses | {key: json.dumps(bad)}),
                    run=ScriptedRun(run_responses), proc_root=temp / 'proc',
                    cgroup_root=temp / 'sys/fs/cgroup',
                )

            (temp / 'sys/fs/cgroup/kubepods.slice/media-preview-1.scope/pids.max').write_text(
                '17\n', encoding='utf-8',
            )
            with self.assertRaises(kp.PreviewError):
                kp.verify_preview(
                    'v1', image, kubectl=FakeKubectl(kubectl_responses),
                    run=ScriptedRun(run_responses),
                    proc_root=temp / 'proc', cgroup_root=temp / 'sys/fs/cgroup',
                )

    def test_verify_rejects_bad_runtime_and_cgroup_path_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            proc = temp / 'proc/5'
            proc.mkdir(parents=True)
            (proc / 'cgroup').write_text('0::/../../escape\n', encoding='utf-8')
            with self.assertRaises(kp.PreviewError):
                kp.verify_cgroup2_limits(
                    5, proc_root=temp / 'proc', cgroup_root=temp / 'sys/fs/cgroup',
                )

        with tempfile.TemporaryDirectory() as directory:
            root = make_checkout(Path(directory))
            kubectl = FakeKubectl({
                ('get', 'deployment', 'media-preview-1', '-o', 'json'): json.dumps({
                    'metadata': {
                        'name': 'media-preview-1', 'namespace': kp.PREVIEW_NAMESPACE,
                    },
                    'spec': {'replicas': 1, 'template': {'spec': {
                        'runtimeClassName': 'runsc',
                        'containers': [{'name': 'media-preview-1',
                                        'image': 'vault-chat/preview:v1'}],
                    }}},
                }),
            })
            with self.assertRaises(kp.PreviewError):
                kp.verify_preview(
                    'v1', digest(3), kubectl=kubectl, run=ScriptedRun({}),
                    proc_root=root, cgroup_root=root,
                )

    def test_stop_deletes_only_preview_deployments_and_requires_zero_pods(self):
        kubectl = FakeKubectl({
            ('get', 'pods', '-o', 'json'): json.dumps({'items': []}),
        })
        kp.stop_preview(kubectl=kubectl)
        self.assertEqual(len(kubectl.calls), 2)
        delete_args, delete_namespace, _ = kubectl.calls[0]
        self.assertEqual(delete_args[:3], ['delete', 'deployment', 'media-preview-1'])
        self.assertIn('media-preview-2', delete_args)
        self.assertNotIn('--all', delete_args)
        self.assertFalse(any(word in delete_args for word in (
            'namespace', 'service', 'secret', 'pod',
        )))
        self.assertEqual(delete_namespace, kp.PREVIEW_NAMESPACE)
        self.assertEqual(kubectl.calls[1][1], kp.PREVIEW_NAMESPACE)

        leftover = FakeKubectl({
            ('get', 'pods', '-o', 'json'): json.dumps({
                'items': [{'metadata': {'name': 'unrelated-pod'}}],
            }),
        })
        with self.assertRaises(kp.PreviewError):
            kp.stop_preview(kubectl=leftover)
        self.assertEqual(len(leftover.calls), 2)


if __name__ == '__main__':
    unittest.main()


class NativePreviewPinTests(unittest.TestCase):
    def make_pin(self):
        return kp.PreviewImage('v1', DOCKER_REF, CONTAINERD_REF, digest(1), digest(2), digest(3))

    def test_native_image_exact_chain_without_docker_or_import(self):
        from unittest.mock import patch
        pin=self.make_pin()
        responses=image_responses(pin.manifest_digest,pin.config_digest,docker_id=pin.docker_id,target=pin.docker_id)
        del responses[('docker','image','inspect','--format','{{json .}}',DOCKER_REF)]
        run=ScriptedRun(responses)
        with patch.object(kp,'read_native_preview_pin',return_value=pin):
            self.assertEqual(kp.stage_image('v1',run=run,pipe=lambda *_:self.fail('native import'),architecture='amd64',native_pin=Path('/pin')),pin)
        self.assertTrue(all(call[0]=='k3s' for call in run.calls))

    def test_wrong_pinned_config_or_missing_image_refuses(self):
        from unittest.mock import patch
        pin=self.make_pin()
        responses=image_responses(pin.manifest_digest,digest(9),docker_id=pin.docker_id,target=pin.docker_id)
        del responses[('docker','image','inspect','--format','{{json .}}',DOCKER_REF)]
        with patch.object(kp,'read_native_preview_pin',return_value=pin):
            with self.assertRaises(kp.PreviewError):
                kp.stage_image('v1',run=ScriptedRun(responses),pipe=lambda *_:self.fail('native import'),architecture='amd64',native_pin=Path('/pin'))
            responses[('k3s','ctr','-n','k8s.io','images','ls')]=ctr_list(None)
            with self.assertRaises(kp.PreviewError):
                kp.stage_image('v1',run=ScriptedRun(responses),pipe=lambda *_:self.fail('native import'),architecture='amd64',native_pin=Path('/pin'))

    def test_root_private_file_required_and_duplicate_rejected(self):
        import os
        from dataclasses import asdict
        if os.geteuid()!=0 or os.getegid()!=0:self.skipTest('requires mapped root; run under unshare -Urn')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);path=root/'pin.json';pin=self.make_pin()
            path.write_text(json.dumps(asdict(pin)));path.chmod(0o600)
            self.assertEqual(kp.read_native_preview_pin(path,'v1'),pin)
            with self.assertRaises(kp.PreviewError):kp.read_native_preview_pin(path,'other')
            path.chmod(0o644)
            with self.assertRaises(kp.PreviewError):kp.read_native_preview_pin(path,'v1')
            path.chmod(0o600)
            link=root/'link';link.symlink_to(path)
            with self.assertRaises(kp.PreviewError):kp.read_native_preview_pin(link,'v1')
            path.write_text(json.dumps(asdict(pin))[:-1]+', "tag":"v1"}')
            with self.assertRaises(kp.PreviewError):kp.read_native_preview_pin(path,'v1')
