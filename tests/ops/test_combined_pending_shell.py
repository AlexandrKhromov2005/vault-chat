import os,subprocess,tempfile,unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]

class CombinedPendingShell(unittest.TestCase):
    def run_guard(self,root):
        return subprocess.run(['sh','-c','. "$1"; require_no_pending_nats','guard',str(ROOT/'scripts/vps/common.sh')],env={**os.environ,'VAULT_ROOT':str(root)},capture_output=True,text=True)
    def test_partial_new_intents_and_dangling_symlinks_block_normal_shell(self):
        with tempfile.TemporaryDirectory() as path:
            root=Path(path);self.assertEqual(self.run_guard(root).returncode,0)
            for name in ('.env.nats-edge-fence-intent','.env.nats-edge-fence-attempt','.env.nats-gateway-intent','.env.nats-gateway-attempt','.env.nats-recovery-intent','.env.nats-combined-intent','.env.nats-combined-edge-stage','.env.nats-combined-edge-start-attempt','.env.nats-combined-edge-stop-attempt','.env.cnpg-nats-active'):
                marker=root/name;marker.touch();self.assertNotEqual(self.run_guard(root).returncode,0);marker.unlink()
                marker.symlink_to(root/'absent');self.assertNotEqual(self.run_guard(root).returncode,0);marker.unlink()
            self.assertEqual(self.run_guard(root).returncode,0)
