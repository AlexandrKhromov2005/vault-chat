"""Deterministic tests for preview Compose selection and read-only preflight."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('preview', ROOT / 'scripts/vps/preview.py')
preview = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = preview
spec.loader.exec_module(preview)

TAG = 'v0.6.1'
IMAGE_ID = 'sha256:' + 'a' * 64
MEDIA_IMAGE_ID = 'sha256:' + 'b' * 64
REFERENCE = f'vault-chat/preview:{TAG}'
ROUTING = (
    'passthrough:///media-preview-1:50054,'
    'passthrough:///media-preview-2:50054'
)


def config_text(tag=TAG, enabled='0'):
    return f'PREVIEW_IMAGE_TAG={tag}\nPREVIEW_MEDIA_ENABLED={enabled}\n'


def worker_doc(container_id, service, *, image_ref=REFERENCE, image_id=IMAGE_ID,
               health='healthy', running=True, status='running'):
    return {
        'Id': container_id,
        'Image': image_id,
        'Config': {'Image': image_ref},
        'State': {
            'Running': running,
            'Status': status,
            'Health': {'Status': health},
        },
    }


def media_doc(container_id, *, env=(), networks=None, running=True, status='running'):
    if networks is None:
        networks = {
            'vault-chat_rpc': {},
            'vault-chat_media-data': {},
            'vault-chat_objects': {},
        }
    return {
        'Id': container_id,
        'Image': MEDIA_IMAGE_ID,
        'Config': {'Image': 'vault-chat/media:v0.8.0', 'Env': list(env)},
        'State': {'Running': running, 'Status': status},
        'NetworkSettings': {'Networks': dict(networks)},
    }


def base_documents():
    return {
        'worker-1-id': worker_doc('worker-1-id', 'media-preview-1'),
        'worker-2-id': worker_doc('worker-2-id', 'media-preview-2'),
        'media-id': media_doc('media-id'),
    }


class FakeDocker:
    def __init__(self, *, documents=None, rows=None, image=None, error=None):
        self.calls = []
        self.error = error
        self.documents = base_documents() if documents is None else documents
        self.rows = [
            'worker-1-id|vault-chat-media-preview-1-1|media-preview-1',
            'worker-2-id|vault-chat-media-preview-2-1|media-preview-2',
            'media-id|vault-chat-media-1|media',
        ] if rows is None else rows
        self.image = {
            'Id': IMAGE_ID,
            'RepoTags': [REFERENCE],
        } if image is None else image

    def __call__(self, command):
        self.calls.append(list(command))
        if self.error is not None:
            raise preview.PreviewError(self.error)
        if command[:3] == ['docker', 'image', 'inspect']:
            return json.dumps(self.image) + '\n'
        if command[:2] == ['docker', 'ps']:
            return ''.join(f'{row}\n' for row in self.rows)
        if command[:2] == ['docker', 'inspect']:
            ids = command[4:]
            lines = []
            for container_id in ids:
                if container_id not in self.documents:
                    raise preview.PreviewError('missing container inspect fixture')
                lines.append(json.dumps(self.documents[container_id]))
            return '\n'.join(lines) + ('\n' if lines else '')
        raise preview.PreviewError(f'unexpected command: {command}')


class PreviewConfigTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, text):
        (self.root / '.env.preview').write_text(text)

    def test_absent_file_fails_closed(self):
        with self.assertRaisesRegex(preview.PreviewError, 'missing'):
            preview.preflight(self.root, 'vault-chat', FakeDocker())

    def test_strict_format_rejects_malformed_unknown_extra_and_duplicate_keys(self):
        malformed = {
            'empty': '',
            'only tag': f'PREVIEW_IMAGE_TAG={TAG}\n',
            'only flag': 'PREVIEW_MEDIA_ENABLED=0\n',
            'unknown key': f'PREVIEW_IMAGE_TAG={TAG}\nSECRET=value\n',
            'extra key': f'PREVIEW_IMAGE_TAG={TAG}\nPREVIEW_MEDIA_ENABLED=0\nEXTRA=1\n',
            'duplicate key': f'PREVIEW_IMAGE_TAG={TAG}\nPREVIEW_IMAGE_TAG={TAG}\n',
            'bad tag space': 'PREVIEW_IMAGE_TAG=bad tag\nPREVIEW_MEDIA_ENABLED=0\n',
            'bad tag slash': 'PREVIEW_IMAGE_TAG=../escape\nPREVIEW_MEDIA_ENABLED=0\n',
            'bad flag': f'PREVIEW_IMAGE_TAG={TAG}\nPREVIEW_MEDIA_ENABLED=true\n',
            'empty flag': f'PREVIEW_IMAGE_TAG={TAG}\nPREVIEW_MEDIA_ENABLED=\n',
            'comment line': f'# preview\nPREVIEW_IMAGE_TAG={TAG}\n',
            'blank line': f'PREVIEW_IMAGE_TAG={TAG}\n\n',
            'crlf': f'PREVIEW_IMAGE_TAG={TAG}\r\nPREVIEW_MEDIA_ENABLED=0\r\n',
            'leading space': f' PREVIEW_IMAGE_TAG={TAG}\nPREVIEW_MEDIA_ENABLED=0\n',
            'space separator': f'PREVIEW_IMAGE_TAG = {TAG}\nPREVIEW_MEDIA_ENABLED=0\n',
        }
        for name, text in malformed.items():
            with self.subTest(name=name):
                self.write(text)
                docker = FakeDocker()
                with self.assertRaises(preview.PreviewError):
                    preview.preflight(self.root, 'vault-chat', docker)
                self.assertEqual(docker.calls, [], 'malformed file must fail before Docker calls')

    def test_non_regular_and_oversized_config_fail_closed(self):
        target = self.root / 'target'
        target.write_text(config_text())
        link = self.root / '.env.preview'
        link.symlink_to(target)
        with self.assertRaisesRegex(preview.PreviewError, 'regular file'):
            preview.preflight(self.root, 'vault-chat', FakeDocker())
        link.unlink()
        link.mkdir()
        with self.assertRaisesRegex(preview.PreviewError, 'regular file'):
            preview.preflight(self.root, 'vault-chat', FakeDocker())
        link.rmdir()
        self.write(' ' * (preview.MAX_CONFIG_BYTES + 1))
        with self.assertRaisesRegex(preview.PreviewError, 'too large'):
            preview.preflight(self.root, 'vault-chat', FakeDocker())

    def test_valid_config_parses_both_keys_in_either_order(self):
        for text in (config_text(), config_text(enabled='1')):
            with self.subTest(text=text):
                values = preview.parse_config(text)
                self.assertEqual(values.image_tag, TAG)
                self.assertEqual(values.media_enabled, text.endswith('1\n'))
        reversed_text = f'PREVIEW_MEDIA_ENABLED=1\nPREVIEW_IMAGE_TAG={TAG}\n'
        values = preview.parse_config(reversed_text)
        self.assertTrue(values.media_enabled)
        self.assertEqual(values.image_tag, TAG)


class PreflightStateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / '.env.preview').write_text(config_text())

    def set_enabled(self, enabled):
        (self.root / '.env.preview').write_text(config_text(enabled=enabled))

    def assert_fails(self, docker, pattern):
        with self.assertRaisesRegex(preview.PreviewError, pattern):
            preview.preflight(self.root, 'vault-chat', docker)
        for command in docker.calls:
            self.assertNotIn('rm', command)
            self.assertNotIn('stop', command)
            self.assertNotIn('start', command)

    def test_inactive_media_without_preview_network_or_routing_passes(self):
        docker = FakeDocker()
        values = preview.preflight(self.root, 'vault-chat', docker)
        self.assertEqual(values.image_tag, TAG)
        self.assertFalse(values.media_enabled)
        self.assertTrue(docker.calls)
        self.assertTrue(all(call[0] == 'docker' for call in docker.calls))

    def test_active_media_requires_network_and_exact_routing(self):
        self.set_enabled('1')
        networks = {'vault-chat_rpc': {}, 'vault-chat_preview': {}}
        documents = base_documents()
        documents['media-id'] = media_doc(
            'media-id',
            env=[f'MEDIA_PREVIEW_GRPC_ADDRS={ROUTING}'],
            networks=networks,
        )
        values = preview.preflight(self.root, 'vault-chat', FakeDocker(documents=documents))
        self.assertTrue(values.media_enabled)

        missing_network = base_documents()
        missing_network['media-id'] = media_doc(
            'media-id', env=[f'MEDIA_PREVIEW_GRPC_ADDRS={ROUTING}'],
        )
        self.assert_fails(FakeDocker(documents=missing_network),
                          'not connected to vault-chat_preview')

        wrong_routing = base_documents()
        wrong_routing['media-id'] = media_doc(
            'media-id',
            env=['MEDIA_PREVIEW_GRPC_ADDRS=passthrough:///media-preview-1:50054'],
            networks=networks,
        )
        self.assert_fails(FakeDocker(documents=wrong_routing), 'routing does not match')

        absent_routing = base_documents()
        absent_routing['media-id'] = media_doc('media-id', networks=networks)
        self.assert_fails(FakeDocker(documents=absent_routing), 'routing does not match')

    def test_inactive_media_rejects_network_or_routing(self):
        attached = base_documents()
        attached['media-id'] = media_doc(
            'media-id', networks={'vault-chat_rpc': {}, 'vault-chat_preview': {}},
        )
        self.assert_fails(FakeDocker(documents=attached), 'connected to vault-chat_preview')

        routed = base_documents()
        routed['media-id'] = media_doc(
            'media-id', env=[f'MEDIA_PREVIEW_GRPC_ADDRS={ROUTING}'],
        )
        self.assert_fails(FakeDocker(documents=routed), 'has preview routing')

        explicit_empty = base_documents()
        explicit_empty['media-id'] = media_doc(
            'media-id', env=['MEDIA_PREVIEW_GRPC_ADDRS='],
        )
        preview.preflight(self.root, 'vault-chat', FakeDocker(documents=explicit_empty))

    def test_ambiguous_duplicate_media_routing_or_malformed_env_fails(self):
        documents = base_documents()
        documents['media-id'] = media_doc(
            'media-id',
            env=[f'MEDIA_PREVIEW_GRPC_ADDRS={ROUTING}',
                 f'MEDIA_PREVIEW_GRPC_ADDRS={ROUTING}'],
            networks={'vault-chat_preview': {}},
        )
        self.assert_fails(FakeDocker(documents=documents), 'routing is ambiguous')

        malformed = base_documents()
        malformed['media-id'] = media_doc('media-id', env=['MALFORMED_ENTRY'])
        self.assert_fails(FakeDocker(documents=malformed), 'environment is malformed')

    def test_tag_and_verified_image_id_mismatches_fail(self):
        documents = base_documents()
        documents['worker-1-id'] = worker_doc(
            'worker-1-id', 'media-preview-1', image_ref='vault-chat/preview:v0.6.2',
        )
        self.assert_fails(FakeDocker(documents=documents), 'does not match PREVIEW_IMAGE_TAG')

        other_id = 'sha256:' + 'c' * 64
        documents = base_documents()
        documents['worker-2-id'] = worker_doc(
            'worker-2-id', 'media-preview-2', image_id=other_id,
        )
        self.assert_fails(FakeDocker(documents=documents), 'image ID does not match')

        self.assert_fails(FakeDocker(image={'Id': IMAGE_ID, 'RepoTags': ['vault-chat/preview:other']}),
                          'tag does not match')
        self.assert_fails(FakeDocker(image={'Id': 'sha256:abc', 'RepoTags': [REFERENCE]}),
                          'no verified Docker image ID')
        self.assert_fails(FakeDocker(error='docker failed'), 'docker failed')

    def test_missing_partial_unknown_or_duplicate_worker_names_fail(self):
        one = [
            'worker-1-id|vault-chat-media-preview-1-1|media-preview-1',
            'media-id|vault-chat-media-1|media',
        ]
        self.assert_fails(FakeDocker(rows=one), 'expected exactly two running preview workers')

        three = [
            'worker-1-id|vault-chat-media-preview-1-1|media-preview-1',
            'worker-2-id|vault-chat-media-preview-2-1|media-preview-2',
            'extra-id|vault-chat-media-preview-3-1|media-preview-3',
            'media-id|vault-chat-media-1|media',
        ]
        self.assert_fails(FakeDocker(rows=three), 'expected exactly two running preview workers')

        duplicate = [
            'worker-1-id|vault-chat-media-preview-1-1|media-preview-1',
            'worker-2-id|vault-chat-media-preview-1-2|media-preview-1',
            'media-id|vault-chat-media-1|media',
        ]
        self.assert_fails(FakeDocker(rows=duplicate), 'must be exactly media-preview-1')

        duplicate_names = [
            'worker-1-id|same-name|media-preview-1',
            'worker-2-id|same-name|media-preview-2',
            'media-id|vault-chat-media-1|media',
        ]
        self.assert_fails(FakeDocker(rows=duplicate_names), 'worker names are ambiguous')

        unknown_name = [
            'worker-1-id|vault-chat-media-preview-1-1|media-preview-1',
            'worker-2-id|vault-chat-media-preview-2-1|media-preview-2',
            'extra-id|vault-chat-media-preview-3-1|',
            'media-id|vault-chat-media-1|media',
        ]
        self.assert_fails(FakeDocker(rows=unknown_name), 'expected exactly two running preview workers')

    def test_missing_or_ambiguous_media_fails(self):
        no_media = [
            'worker-1-id|vault-chat-media-preview-1-1|media-preview-1',
            'worker-2-id|vault-chat-media-preview-2-1|media-preview-2',
        ]
        self.assert_fails(FakeDocker(rows=no_media), 'expected exactly one running Media')

        two_media = no_media + [
            'media-id|vault-chat-media-1|media',
            'media-id-2|vault-chat-media-2|media',
        ]
        self.assert_fails(FakeDocker(rows=two_media), 'expected exactly one running Media')

    def test_unhealthy_or_stopped_workers_fail(self):
        for name, change in {
            'starting': {'health': 'starting'},
            'unhealthy': {'health': 'unhealthy'},
            'no health': {'health': None},
            'stopped': {'running': False, 'status': 'exited'},
            'paused status': {'status': 'paused'},
        }.items():
            with self.subTest(name=name):
                documents = base_documents()
                kwargs = dict(change)
                if 'health' in kwargs and kwargs['health'] is None:
                    doc = worker_doc('worker-1-id', 'media-preview-1')
                    doc['State'].pop('Health', None)
                else:
                    doc = worker_doc('worker-1-id', 'media-preview-1', **kwargs)
                documents['worker-1-id'] = doc
                self.assert_fails(FakeDocker(documents=documents),
                                  'is not healthy|is not running')

    def test_malformed_ps_or_inspect_output_fails_closed(self):
        self.assert_fails(FakeDocker(rows=['bad-line']), 'ambiguous container listing')
        self.assert_fails(FakeDocker(rows=[
            'worker-1-id|vault-chat-media-preview-1-1|media-preview-1',
            'worker-1-id|vault-chat-media-preview-2-1|media-preview-2',
            'media-id|vault-chat-media-1|media',
        ]), 'duplicate container ID')
        self.assert_fails(FakeDocker(documents={}), 'missing container inspect fixture')


class ComposeSelectionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / 'scripts/vps').mkdir(parents=True)
        shutil.copyfile(ROOT / 'scripts/vps/preview.py', self.root / 'scripts/vps/preview.py')
        self.bin = self.root / 'bin'
        self.bin.mkdir(mode=0o700)
        self.trace = self.root / 'trace'
        docker = self.bin / 'docker'
        docker.write_text(
            '#!/usr/bin/env python3\n'
            'import json, os, sys\n'
            'with open(os.environ["TRACE"], "a") as stream:\n'
            '    stream.write(json.dumps({"argv": sys.argv[1:], "env": {\n'
            '        key: os.environ.get(key) for key in (\n'
            '            "VAULT_IMAGE_TAG", "PREVIEW_IMAGE_TAG", "PREVIEW_MEDIA_ENABLED")\n'
            '    }}) + "\\n")\n'
        )
        docker.chmod(0o700)
        (self.root / '.env.vps').write_text(
            'VAULT_IMAGE_TAG=app-v1\nPUBLIC_IP=198.51.100.10\n'
        )
        self.environment = {
            'PATH': f'{self.bin}:{os.environ["PATH"]}',
            'HOME': str(self.root),
            'VAULT_ROOT': str(self.root),
            'VAULT_PROJECT': 'vault-chat',
            'TRACE': str(self.trace),
            'VAULT_IMAGE_TAG': 'ambient-app',
            'PREVIEW_IMAGE_TAG': 'ambient-preview',
            'PREVIEW_MEDIA_ENABLED': '1',
        }
        self.environment.pop('VAULT_LOCK_HELD', None)

    def compose(self):
        if self.trace.exists():
            self.trace.unlink()
        result = subprocess.run(
            ['sh', '-eu', '-c', '. "$1"; compose config', 'fixture',
             str(ROOT / 'scripts/vps/common.sh')],
            env=self.environment, capture_output=True, text=True, timeout=10,
        )
        calls = []
        if self.trace.exists():
            calls = [json.loads(line) for line in self.trace.read_text().splitlines()]
        return result, calls

    def test_preview_inactive_selects_workers_only_and_pins_both_tags(self):
        (self.root / '.env.preview').write_text(config_text(enabled='0'))
        result, calls = self.compose()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 1)
        call = calls[0]
        argv = call['argv']
        self.assertIn(str(self.root / '.env.preview'), argv)
        self.assertIn(str(self.root / 'deployments/docker-compose.preview.yml'), argv)
        self.assertNotIn(str(self.root / 'deployments/docker-compose.preview-media.yml'), argv)
        self.assertEqual(call['env']['VAULT_IMAGE_TAG'], 'app-v1')
        self.assertEqual(call['env']['PREVIEW_IMAGE_TAG'], TAG)
        self.assertEqual(call['env']['PREVIEW_MEDIA_ENABLED'], '0')

    def test_preview_enabled_adds_separate_media_overlay(self):
        (self.root / '.env.preview').write_text(config_text(enabled='1'))
        result, calls = self.compose()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 1)
        argv = calls[0]['argv']
        self.assertIn(str(self.root / 'deployments/docker-compose.preview-media.yml'), argv)
        self.assertIn(str(self.root / 'deployments/docker-compose.preview.yml'), argv)
        self.assertEqual(calls[0]['env']['VAULT_IMAGE_TAG'], 'app-v1')
        self.assertEqual(calls[0]['env']['PREVIEW_IMAGE_TAG'], TAG)
        self.assertEqual(calls[0]['env']['PREVIEW_MEDIA_ENABLED'], '1')

    def test_default_without_preview_file_is_unchanged(self):
        result, calls = self.compose()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 1)
        argv = calls[0]['argv']
        self.assertNotIn(str(self.root / '.env.preview'), argv)
        self.assertNotIn('docker-compose.preview.yml', ' '.join(argv))
        self.assertNotIn('docker-compose.preview-media.yml', ' '.join(argv))
        self.assertEqual(calls[0]['env']['VAULT_IMAGE_TAG'], 'ambient-app')

    def test_malformed_preview_file_fails_closed_before_docker(self):
        (self.root / 'deployments').mkdir()
        (self.root / '.env.preview').write_text(
            f'PREVIEW_IMAGE_TAG={TAG}\nPREVIEW_MEDIA_ENABLED=0\nTOKEN=secret\n'
        )
        result, calls = self.compose()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('.env.preview', result.stderr)
        self.assertEqual(calls, [])

    def test_malformed_tag_fails_closed_before_docker(self):
        (self.root / '.env.preview').write_text(
            'PREVIEW_IMAGE_TAG=bad tag\nPREVIEW_MEDIA_ENABLED=0\n'
        )
        result, calls = self.compose()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('.env.preview', result.stderr)
        self.assertEqual(calls, [])


class StaticComposeDefinitionTests(unittest.TestCase):
    def test_preview_overlay_uses_separate_tag_and_media_patch_is_separate(self):
        preview_file = (ROOT / 'deployments/docker-compose.preview.yml').read_text()
        media_file = (ROOT / 'deployments/docker-compose.preview-media.yml').read_text()
        images = [line.strip() for line in preview_file.splitlines() if line.strip().startswith('image:')]
        self.assertEqual(images, [
            'image: vault-chat/preview:${PREVIEW_IMAGE_TAG:?set PREVIEW_IMAGE_TAG in .env.preview}'
        ])
        self.assertNotIn('MEDIA_PREVIEW_GRPC_ADDRS', preview_file)
        self.assertNotIn('  media:', preview_file)
        self.assertNotIn('image:', media_file)
        self.assertIn('networks: [preview]', media_file)
        self.assertIn('MEDIA_PREVIEW_GRPC_ADDRS: passthrough:///media-preview-1:50054,'
                      'passthrough:///media-preview-2:50054', media_file)
        self.assertIn('preview: {internal: true}', media_file)

    def test_placeholder_is_only_in_opt_in_workers_and_distinct_from_release(self):
        workers = (ROOT / 'deployments/k8s/vps/preview/workers.yaml').read_text()
        self.assertEqual(
            [line.strip() for line in workers.splitlines() if line.strip().startswith('image:')],
            ['image: vault-chat/preview:PREVIEW_RELEASE',
             'image: vault-chat/preview:PREVIEW_RELEASE'],
        )
        self.assertNotIn('vault-chat/preview:RELEASE', workers)
        self.assertNotIn('PREVIEW_RELEASE', (ROOT / 'deployments/docker-compose.preview.yml').read_text())
        self.assertFalse((ROOT / '.env.preview').exists())


if __name__ == '__main__':
    unittest.main()
