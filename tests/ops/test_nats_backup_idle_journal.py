from dataclasses import replace
from datetime import datetime,timezone,timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
from scripts.vps import nats_backup_idle_journal as x
from tests.ops.test_nats_cutover_edge_fence import uid
from tests.ops.test_nats_cutover_journal import fixture
q=x.q;j=x.j

class Tests(unittest.TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc);self.i=x.Intent('1'*64,uid(1),'2'*40,'3'*64,'4'*64,'5'*64,uid(100),'18','6'*64,
            fixture().identity.deployments,self.now)
    def test_exact_intent_and_no_duplicate_identities(self):
        self.assertIn(b'"activation":false',self.i.encode());self.assertIn(b'"backup_verified":false',self.i.encode())
        for kw in ({'edge_uid':self.i.cluster_uid},{'deployments':self.i.deployments[:-1]},
                   {'edge_resource_version':'bad value'},{'operation_id':'../other'}, {'created_at':self.now.replace(tzinfo=None)}):
            with self.assertRaises(q.QuiesceError):replace(self.i,**kw)
    def test_phase_document_is_canonical_and_refuses_fake_proof(self):
        previous=j.digest(self.i.encode());raw=x.phase_document(self.i,index=0,previous_sha256=previous,proof_sha256='a'*64,observed_at=self.now)
        self.assertIn(b'"phase":"edge_fenced"',raw)
        for kw in ({'index':False},{'proof_sha256':previous},{'observed_at':self.now-timedelta(seconds=1)}):
            args={'index':0,'previous_sha256':previous,'proof_sha256':'a'*64,'observed_at':self.now,**kw}
            with self.assertRaises(q.QuiesceError):x.phase_document(self.i,**args)
    def test_append_order_no_overwrite_and_pending_never_removed(self):
        # Filesystem and protocol behavior only; root/profile/lock validation
        # is deliberately replaced and no production root is contacted.
        with TemporaryDirectory() as td:
            root=Path(td);op=root/('nats-idle-backup-'+self.i.operation_id);op.mkdir();(op/'intent.json').write_bytes(self.i.encode());(root/x.NAME).write_bytes(self.i.encode())
            def write(directory,name,raw):
                with (directory/name).open('xb') as f:f.write(raw)
            with patch.object(x,'STATE',root),patch.object(x,'_guard'),patch.object(x.private,'_read',side_effect=lambda d,n:(d/n).read_bytes()),patch.object(x.private,'_write',side_effect=write):
                previous=j.digest(self.i.encode())
                with self.assertRaises(q.QuiesceError):x.advance(self.i,phase='applications_stopped',expected_previous_sha256=previous,proof_sha256='a'*64,observed_at=self.now)
                first=x.advance(self.i,phase='edge_fenced',expected_previous_sha256=previous,proof_sha256='a'*64,observed_at=self.now)
                with self.assertRaises(q.QuiesceError):x.advance(self.i,phase='edge_fenced',expected_previous_sha256=first,proof_sha256='b'*64,observed_at=self.now)
                with self.assertRaises(q.QuiesceError):x.advance(self.i,phase='applications_stopped',expected_previous_sha256=first,proof_sha256='a'*64,observed_at=self.now)
                with self.assertRaises(q.QuiesceError):x.advance(self.i,phase='applications_stopped',expected_previous_sha256=previous,proof_sha256='b'*64,observed_at=self.now)
                x.advance(self.i,phase='applications_stopped',expected_previous_sha256=first,proof_sha256='b'*64,observed_at=self.now)
                self.assertEqual(x.read_chain(self.i)[0],2);self.assertEqual((root/x.NAME).read_bytes(),self.i.encode())
                (op/'01-edge_fenced.json').write_bytes((op/'01-edge_fenced.json').read_bytes().replace(b'a'*64,b'c'*64))
                with self.assertRaises(q.QuiesceError):x.read_chain(self.i)
                (op/'unexpected').touch()
                with self.assertRaises(q.QuiesceError):x.read_chain(self.i)
    def test_pending_marker_blocks_normal_operations_even_dangling(self):
        with TemporaryDirectory() as td:
            root=Path(td);(root/x.NAME).symlink_to(root/'absent')
            with self.assertRaises(j.JournalError):j.require_no_pending(root)
if __name__=='__main__':unittest.main()
