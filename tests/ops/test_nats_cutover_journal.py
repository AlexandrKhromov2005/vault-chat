from dataclasses import replace
import os
import fcntl
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import subprocess
import uuid
from scripts.vps import cluster
from scripts.vps.nats_cutover_journal import *


def fixture():
    def uid(i): return str(uuid.UUID(int=i))
    deployments=tuple(DeploymentIdentity(name,uid(10+i),1,((name+'-fixture',uid(20+i)),)) for i,name in enumerate(DEPLOYMENTS))
    return Journal(CutoverIdentity(uid(1),'a'*40,'b'*64,uid(2),'pvc-lab',uid(3),'c'*64,'d'*64,'e'*64,uid(4),tuple((name,uid(5+i)) for i,name in enumerate(SERVICES)),deployments))


class Tests(unittest.TestCase):
    def test_roundtrip_and_prefix(self):
        j=fixture()
        for phase in PHASES[1:]:
            j=j.advance(phase,'a'*64)
            self.assertEqual(decode(j.encode()),j)
        with self.assertRaises(JournalError):j.advance('rollback_pending','a'*64)
    def test_no_skip_rewrite_or_incomplete_rollback(self):
        j=fixture()
        with self.assertRaises(JournalError):j.advance('ha_verified','a'*64)
        with self.assertRaises(JournalError):j.advance('applications_quiesced','wrong')
        j=j.advance('applications_quiesced','a'*64).advance('rollback_pending','b'*64)
        with self.assertRaises(JournalError):j.advance('ha_verified','a'*64)
        j=j.advance('rollback_standalone_ready','c'*64).advance('rollback_verified','d'*64)
        self.assertEqual(decode(j.encode()),j)
    def test_guarded_atomic_cas_and_unsafe_file(self):
        owner=os.geteuid()
        with TemporaryDirectory() as tmp:
            root=Path(tmp);j=fixture()
            fd=os.open(root/'.vps.lock',os.O_CREAT|os.O_RDWR,0o600);self.addCleanup(os.close,fd)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(JournalError):write_at(root,None,j,lock_fd=-1,owner=owner)
            write_at(root,None,j,lock_fd=fd,owner=owner)
            self.assertEqual(read_at(root,owner=owner),j)
            n=j.advance('applications_quiesced','a'*64)
            write_at(root,j,n,lock_fd=fd,owner=owner)
            self.assertEqual(read_at(root,owner=owner),n)
            with self.assertRaises(JournalError):write_at(root,j,n,lock_fd=fd,owner=owner)
            with self.assertRaises(JournalError):decode(n.encode().replace(b'"version":1',b'"version":1,"version":1'))
            (root/JOURNAL_NAME).chmod(0o644)
            with self.assertRaises(JournalError):read_at(root,owner=owner)

    def test_normal_paths_refuse_pending_malformed_or_partial(self):
        from unittest.mock import patch
        common=Path(__file__).resolve().parents[2]/'scripts/vps/common.sh'
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.object(cluster,'ROOT',root):
                require_no_pending(root)
                cluster._require_no_pending_cnpg()
                for name in (JOURNAL_NAME,NEXT_NAME,TARGET_INTENT_NAME,AUTH_INTENT_NAME,ROLLBACK_INTENT_NAME,SOURCE_CHECKPOINT_NAME,SOURCE_RESTORE_INTENT_NAME,CLIENT_RESUME_INTENT_NAME,SOURCE_ATTESTATION_NAME,PROVIDER_INTENT_NAME,PROVIDER_PROOF_NAME,IDLE_BACKUP_INTENT_NAME):
                    marker=root/name
                    marker.symlink_to(root/'absent')
                    with self.assertRaises(JournalError): require_no_pending(root)
                    with self.assertRaises(RuntimeError): cluster._require_no_pending_cnpg()
                    env={**os.environ,'VAULT_ROOT':tmp,'VAULT_LOCK_HELD':'1'}
                    result=subprocess.run(['sh','-ec','. "$1"; lock_operations','sh',str(common)],env=env,capture_output=True)
                    self.assertNotEqual(result.returncode,0)
                    self.assertIn(b'NATS transition pending',result.stderr)
                    marker.unlink()
                require_no_pending(root)

    def test_exact_durable_workload_identity(self):
        j=fixture(); i=j.identity
        self.assertEqual(decode(j.encode()).identity.deployments,i.deployments)
        with self.assertRaises(JournalError): replace(i,deployments=tuple(reversed(i.deployments)))
        with self.assertRaises(JournalError): replace(i,standalone_controller_uid=i.standalone_pvc_uid)
        with self.assertRaises(JournalError): replace(i.deployments[0],replicas=2)
        with self.assertRaises(JournalError): replace(i,deployments=(replace(i.deployments[0],uid=i.deployments[1].uid),*i.deployments[1:]))
