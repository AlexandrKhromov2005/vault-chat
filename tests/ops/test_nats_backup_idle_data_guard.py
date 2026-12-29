from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import unittest
from scripts.vps import nats_backup_idle_data_guard as g
from tests.ops.test_nats_backup_idle_media import Tests as MediaTests
from tests.ops.test_cnpg_nats_active_profile import record,REPLICAS

class Tests(unittest.TestCase):
    def setUp(self):
        f=MediaTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f
        self.intent=f.intent;self.h=f.h;self.phase=f.digest;self.marker=b'fixture';self.cluster=SimpleNamespace(ROOT=g.ledger.ROOT,kubectl=lambda *a,**kw:None)
        r=replace(record('approved-real-provider'),cluster_uid=f.intent.cluster_uid,deployed_commit=f.intent.deployed_commit)
        self.value=g.ledger.active.CombinedProfile(r,'7'*64,'8'*64,'9'*64,REPLICAS,'5'*64,'6'*64)
        self.database={'status':'healthy','clusters':[1,2,3,4]};self.data=object();self.media=f.identity;self.tls=(('rpc','uid','rv'),);self.reads=0
        tr=f.f.t
        def snap(*args,**kwargs):
            self.reads+=1;return self.database
        def patcher(obj,n,**kw):
            p=patch.object(obj,n,**kw);p.start();self.addCleanup(p.stop)
        patcher(g.ledger,'_guard',side_effect=lambda *a,**kw:self.value)
        patcher(g.ledger.private,'_read',side_effect=lambda *a,**kw:self.marker)
        patcher(g.ledger.cnpg,'parse_active_profile',return_value='profile')
        patcher(g.db,'_guard_database_runtime',side_effect=snap)
        patcher(g.combined,'require_only_reviewed_nats_and_no_siem')
        patcher(tr,'_cluster',create=True,return_value=None)
        patcher(tr,"volumes",create=True,return_value=b"{}")
        patcher(g.storage,'verify_fresh_ha',side_effect=lambda **kw:self.data)
        patcher(g.ledger.active.identity,'verify_live',return_value=r)
        patcher(g.target,'_tls_material',return_value={'private':'fixture'})
        patcher(g.target,'_secret_receipt',side_effect=lambda *a:self.tls)
    def capture(self):return g.capture(intent=self.intent,handle=self.h,cluster=self.cluster,source=[],ha=[],expected_previous_sha256=self.phase,timeout=180)
    def test_exact_stopped_storage_and_tls_bracket(self):
        r=self.capture();self.assertEqual(self.reads,2);self.assertEqual(r.media_identity,self.media);self.assertFalse(r.backup_authorized)
        self.assertEqual(r.phase_sha256,self.phase);self.assertEqual(self.f.events,[])
    def test_durable_phase_or_scope_invalid_before_reads(self):
        self.phase='f'*64
        with self.assertRaises(g.q.QuiesceError):self.capture()
        self.phase=self.f.digest;self.value=replace(self.value,runtime=replace(self.value.runtime,scope='synthetic-fixture'))
        with self.assertRaises(g.q.QuiesceError):self.capture()
        self.assertEqual(self.reads,0)
    def test_database_or_tls_identity_drift(self):
        for obj,name,values in ((g.db,'_guard_database_runtime',[{'a':1},{'a':2}]),(g.target,'_secret_receipt',[(('a','1','2'),),(('a','1','3'),)])):
            with self.subTest(name=name),patch.object(obj,name,side_effect=values),self.assertRaises(g.q.QuiesceError):self.capture()
    def test_minio_not_running_or_replaced(self):
        self.f.state='PAUSED'
        with self.assertRaises(g.q.QuiesceError):self.capture()
        self.f.state='RUNNING'
        with patch.object(g.media,'observe',side_effect=[self.media,replace(self.media,container_id='containerd://'+'f'*64)]),self.assertRaises(g.q.QuiesceError):self.capture()
    def test_replaced_controller_refused(self):
        rows=list(self.intent.deployments);rows[-1]=replace(rows[-1],uid='00000000-0000-0000-0000-000000000199');self.intent=replace(self.intent,deployments=tuple(rows))
        with self.assertRaises(g.q.QuiesceError):self.capture()
        self.assertEqual(self.reads,0)

if __name__=='__main__':unittest.main()
