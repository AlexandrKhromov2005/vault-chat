from dataclasses import asdict,replace
from types import SimpleNamespace
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest
from scripts.vps import nats_backup_idle_entry as e,nats_backup_idle_launcher as l
from tests.ops.test_cnpg_nats_active_profile import record,REPLICAS
from tests.ops.test_nats_backup_idle_store import Tests as StoreTests

class EntryTests(unittest.TestCase):
    def test_synthetic_profile_refused_before_any_rpc_or_coordinator(self):
        value=e.ledger.active.CombinedProfile(record('synthetic-fixture'),'2'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'6'*64)
        pin=e.channel.store.Pin('1'*64,'2'*64,value.runtime.cluster_uid,value.runtime.deployed_commit,e.ledger.j.digest(value.encode()),'7'*64,{'old_message_sha256':'8'*64,'attachment_sha256':'9'*64,'new_message_sha256':'a'*64});cluster=SimpleNamespace(ROOT=e.ROOT)
        with patch.object(e.ledger.entry,'require_lock'),patch.object(e.ledger.active,'read',return_value=value),patch.object(e.coordinator,'run') as run,self.assertRaises(e.ledger.q.QuiesceError):e.operate(pin,object(),cluster)
        run.assert_not_called()
    def test_real_exact_pin_routes_only_bounded_callbacks(self):
        value=e.ledger.active.CombinedProfile(record('approved-real-provider'),'2'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'6'*64)
        pin=e.channel.store.Pin('1'*64,'2'*64,value.runtime.cluster_uid,value.runtime.deployed_commit,e.ledger.j.digest(value.encode()),'7'*64,{'old_message_sha256':'8'*64,'attachment_sha256':'9'*64,'new_message_sha256':'a'*64});cluster=SimpleNamespace(ROOT=e.ROOT)
        client=SimpleNamespace(**{x:lambda *a:None for x in ('baseline','outside_observer','direct_reader','outside_read','retain','offhost_authenticate','finish')})
        with patch.object(e.ledger.entry,'require_lock'),patch.object(e.ledger.active,'read',return_value=value),patch.object(e.fresh,'_uid',return_value=pin.cluster_uid),patch.object(e.source,'code_files',return_value=[]),patch.object(e.source,'code_digest',return_value=pin.code_sha256),patch.object(e.coordinator,'run') as run:
            e.operate(pin,client,cluster);self.assertEqual(run.call_args.kwargs['code_sha256'],pin.code_sha256)

class TerminalTests(unittest.TestCase):
    def setUp(self):
        f=StoreTests();f.setUp();self.addCleanup(f.doCleanups);f.prefix();self.f=f;td=TemporaryDirectory();self.addCleanup(td.cleanup);self.parent=Path(td.name);self.local=self.parent/('idle-backup-'+f.intent.operation_id);self.local.mkdir(mode=0o700)
        raw=l.ledger.private._canonical(asdict(f.authenticated));p=self.local/'offhost-authentication.json';p.write_bytes(raw);p.chmod(0o600)
        self.proof=f.store.verify_complete();done=f.store.docs[l.store.KINDS[-1]];self.phase=l.ledger.phase_document(f.intent,index=8,previous_sha256=done['phase8_sha256'],proof_sha256=self.proof,observed_at=f.intent.created_at)
        self.result=asdict(l.complete.Completed('20261229T000000Z',self.proof,l.ledger.j.digest(self.phase)));self.server=SimpleNamespace(terminal=self.result,authenticated=f.authenticated)
        self.checked=[];self.pending=False
        def read(args):
            self.checked.append(args)
            if args[0]=='test':return 'pending' if self.pending else ''
            if args[0]=='cat':return f.intent.deployed_commit+'\n' if args[-1].endswith('DEPLOYED_COMMIT') else self.phase.decode()
            path=args[-1];digest=f.pin.combined_sha256 if path.endswith(l.ledger.active.NAME) else l.ledger.j.digest(f.intent.encode()) if path.endswith('intent.json') else self.result['phase_sha256'] if path.endswith(l.ledger._phase_name(8)) else self.proof
            return digest+'  '+path+'\n'
        self.ssh=SimpleNamespace(read=read)
    def terminal(self):
        with patch.object(l.launch,'_cluster'),patch.object(l.launch,'_check_code'):return l._terminal(self.ssh,self.f.pin,self.f.store,self.server,self.parent)
    def test_exact_terminal_file_after_source_no_pending(self):
        result=self.terminal();self.assertTrue(result.backup_authenticated);self.assertFalse(result.restore_verified);self.assertTrue((self.local/'terminal.json').is_file())
    def test_pending_or_changed_phase_no_terminal(self):
        self.pending=True
        with self.assertRaises(l.ledger.q.QuiesceError):self.terminal()
        self.assertFalse((self.local/'terminal.json').exists());self.pending=False;self.phase+=b' '
        with self.assertRaises(l.ledger.q.QuiesceError):self.terminal()
        self.assertFalse((self.local/'terminal.json').exists())
if __name__=='__main__':unittest.main()
