from unittest import TestCase,mock
from scripts.vps import cluster

ABSENT='LoadState=not-found\nActiveState=inactive\nUnitFileState=\n'


class NativeDockerAbsenceTests(TestCase):
    def test_normal_docker_still_requires_inventory(self):
        with mock.patch.object(cluster.shutil,'which',return_value='/usr/bin/docker'),mock.patch.object(cluster,'run',return_value='old-container'):
            self.assertTrue(cluster.legacy_docker_available())
            with self.assertRaises(RuntimeError):cluster.require_legacy_containers_stopped()

    def test_native_only_repeated_inventory_is_read_only(self):
        with mock.patch.object(cluster.shutil,'which',return_value=None),mock.patch.object(cluster.Path,'exists',return_value=False),mock.patch.object(cluster.Path,'is_symlink',return_value=False),mock.patch.dict(cluster.os.environ,{},clear=True),mock.patch.object(cluster,'run',return_value=ABSENT) as run:
            self.assertFalse(cluster.legacy_docker_available())
            cluster.require_legacy_containers_stopped()
            self.assertEqual(cluster.legacy_compose_resources(),([],[]))
            self.assertEqual(len(run.call_args_list),6)
            self.assertTrue(all(call.args[0][:2]==['systemctl','show'] for call in run.call_args_list))

    def test_absent_cli_with_data_or_unit_refuses(self):
        with mock.patch.object(cluster.shutil,'which',return_value=None),mock.patch.object(cluster.Path,'exists',return_value=True),mock.patch.dict(cluster.os.environ,{},clear=True):
            with self.assertRaises(RuntimeError):cluster.legacy_docker_available()
        with mock.patch.object(cluster.shutil,'which',return_value=None),mock.patch.object(cluster.Path,'exists',return_value=False),mock.patch.object(cluster.Path,'is_symlink',return_value=False),mock.patch.dict(cluster.os.environ,{},clear=True),mock.patch.object(cluster,'run',return_value='LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n'):
            with self.assertRaises(RuntimeError):cluster.legacy_docker_available()

    def test_missing_client_with_external_context_refuses(self):
        with mock.patch.object(cluster.shutil,'which',return_value=None),mock.patch.dict(cluster.os.environ,{'DOCKER_HOST':'tcp://127.0.0.1:1234'},clear=True):
            with self.assertRaises(RuntimeError):cluster.legacy_docker_available()
