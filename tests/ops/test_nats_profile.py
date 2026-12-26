"""Private marker and route material checks, no live cluster access."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.vps import nats_profile as profile, nats_route_certs


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.marker = self.root / profile.NATS_HA_MARKER_NAME
        self.push = self.root / '.env.push'

    def write(self, path, data, mode=0o600):
        path.write_bytes(data)
        path.chmod(mode)

    def test_absence_does_not_read_push_or_route(self):
        self.push.symlink_to(self.root / 'absent')
        self.assertFalse(profile.nats_ha_enabled(self.root))

    def test_valid_marker_requires_valid_push(self):
        self.write(self.marker, profile.NATS_HA_MARKER_CONTENT)
        with self.assertRaises(profile.NatsProfileError):
            profile.nats_ha_enabled(self.root)
        self.write(self.push, b'AUTH_PUSH_FCM_CREDENTIALS_FILE=/run/secrets/fcm.json\n')
        self.assertTrue(profile.nats_ha_enabled(self.root))
        for bad in (b'', b'AUTH_PUSH_FCM_CREDENTIALS_FILE= \n',
                    b'AUTH_PUSH_FCM_CREDENTIALS_FILE=x\nAUTH_PUSH_FCM_CREDENTIALS_FILE=y\n',
                    b'AUTH_PUSH_FCM_CREDENTIALS_FILE=x\x00\n'):
            self.write(self.push, bad)
            with self.assertRaises(profile.NatsProfileError):
                profile.nats_ha_enabled(self.root)
        self.write(self.push, b'AUTH_PUSH_FCM_CREDENTIALS_FILE=x\n', 0o644)
        with self.assertRaises(profile.NatsProfileError):
            profile.nats_ha_enabled(self.root)

    def test_marker_invalid_never_falls_back(self):
        for bad in (b'', b'NATS_PROFILE=standalone\n', b'NATS_PROFILE=ha\nextra=x\n', b'x'*65):
            self.write(self.marker, bad)
            with self.assertRaises(profile.NatsProfileError):
                profile.marker_enabled(self.root)
        self.write(self.marker, profile.NATS_HA_MARKER_CONTENT, 0o644)
        with self.assertRaises(profile.NatsProfileError):
            profile.marker_enabled(self.root)
        self.marker.chmod(0o600)
        os.link(self.marker, self.root / 'hardlink')
        with self.assertRaises(profile.NatsProfileError):
            profile.marker_enabled(self.root)
        self.marker.unlink()
        self.marker.symlink_to(self.root / 'hardlink')
        with self.assertRaises(profile.NatsProfileError):
            profile.marker_enabled(self.root)

    def test_real_distinct_route_leafs_no_ca_private_key(self):
        target = self.root / profile.NATS_HA_ROUTE_ROOT
        nats_route_certs.ensure(target)
        entries = profile.route_secret_entries(self.root)
        self.assertEqual(set(entries), set(profile.NATS_HA_ROUTE_SECRETS))
        for values in entries.values():
            self.assertEqual(set(values), set(profile.NATS_HA_ROUTE_KEYS))
            self.assertNotEqual(values['tls.key'], (target / 'ca/ca.key').read_bytes())
        self.assertEqual(len({entry['tls.key'] for entry in entries.values()}), 3)
        (target / 'peers/nats-ha-b/tls.key').chmod(0o644)
        with self.assertRaises(profile.NatsProfileError):
            profile.route_secret_entries(self.root)

    def test_unexpected_secret_keys_rejected(self):
        with patch.object(nats_route_certs, 'secret_entries', return_value={'ca.key': b'fixture'}):
            with self.assertRaises(profile.NatsProfileError):
                profile.route_secret_entries(self.root)

class GuardTests(unittest.TestCase):
    def test_combined_active_cnpg_and_ha_refused_before_any_mutation(self):
        from scripts.vps import cluster
        with patch.object(cluster, '_require_no_pending_cnpg'), \
                patch.object(cluster, '_active_cnpg', return_value=object()), \
                patch.object(cluster, 'nats_ha_enabled', return_value=True), \
                patch.object(cluster, 'kubectl') as kubectl, \
                patch.object(cluster, 'apply') as apply:
            for fn, args in ((cluster.up, ({},)), (cluster.application, ()),
                             (cluster.secret_data, ({},)), (cluster.application_layer, ({},)),
                             (cluster.reconcile_monitoring, ({},))):
                with self.subTest(fn=fn.__name__):
                    with self.assertRaisesRegex(RuntimeError, 'CNPG and NATS HA cannot be combined'):
                        fn(*args)
            kubectl.assert_not_called()
            apply.assert_not_called()

    def test_active_cnpg_and_ha_monitor_render_refused(self):
        from scripts.monitoring import k3s_runtime
        with self.assertRaisesRegex(ValueError, 'CNPG profile and NATS HA'):
            k3s_runtime._render_with_profile(Path('.'), '192.0.2.1', None, object(), ha=True)

    def test_ha_marker_refused_by_direct_cnpg_receipt_config_parser(self):
        import io
        import tarfile
        from scripts.vps import cnpg_backup_receipt
        data = profile.NATS_HA_MARKER_CONTENT
        with io.BytesIO() as raw:
            with tarfile.open(fileobj=raw, mode='w:gz') as bundle:
                item = tarfile.TarInfo(profile.NATS_HA_MARKER_NAME)
                item.size = len(data)
                item.mode = 0o600
                bundle.addfile(item, io.BytesIO(data))
            raw.seek(0)
            with self.assertRaisesRegex(cnpg_backup_receipt.BackupReceiptError, 'JetStream backup/restore'):
                cnpg_backup_receipt._safe_members(raw, config=True)

    def test_reverse_overlap_fails_for_any_residual_live_resource(self):
        from scripts.vps import cluster
        for response in ('statefulset.apps/nats-ha-a', 'pod/nats-ha-b-0', 'service/nats-ha-peer'):
            with patch.object(cluster, 'kubectl', return_value=response):
                with self.assertRaisesRegex(RuntimeError, 'reverse drain'):
                    cluster.require_nats_profile_consistent(False)
        with patch.object(cluster, 'kubectl', return_value='') as kubectl:
            cluster.require_nats_profile_consistent(False)
            self.assertEqual(kubectl.call_count, 3)

    def test_forward_overlap_fails_for_old_resources(self):
        from scripts.vps import cluster
        with patch.object(cluster, 'kubectl', return_value='statefulset.apps/nats'):
            with self.assertRaisesRegex(RuntimeError, 'old standalone'):
                cluster.require_nats_profile_consistent(True)

    def test_config_only_ha_archive_refused_before_restore(self):
        import io
        import tarfile
        from scripts.vps import archive
        data = profile.NATS_HA_MARKER_CONTENT
        with io.BytesIO() as raw:
            with tarfile.open(fileobj=raw, mode='w') as bundle:
                item = tarfile.TarInfo(profile.NATS_HA_MARKER_NAME)
                item.size = len(data)
                item.mode = 0o600
                bundle.addfile(item, io.BytesIO(data))
            raw.seek(0)
            with tarfile.open(fileobj=raw, mode='r') as bundle:
                with self.assertRaisesRegex(ValueError, 'JetStream backup/restore'):
                    archive._verify_config_archive(bundle)


if __name__ == '__main__':
    unittest.main()
