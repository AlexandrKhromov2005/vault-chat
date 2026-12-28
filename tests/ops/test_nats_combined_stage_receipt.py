import json,unittest,uuid
from dataclasses import replace
from scripts.vps import nats_combined_stage_receipt as m,nats_cutover_journal as j,nats_quiesce as q
from tests.ops.test_cnpg_nats_runtime_identity import RuntimeIdentityTests

class StageReceiptTests(unittest.TestCase):
    def fixture(self):
        r,a,journal=RuntimeIdentityTests().fixture();i=journal.identity
        handoff=dict(backup_id='20261227T170858Z',checkpoint_sha256=r.checkpoint_sha256,journal_sha256=j.digest(journal.encode()),base_manifest_sha256='a'*64,source_commit=i.deployed_commit,source_cluster_uid=i.cluster_uid,artifacts=7,activation=False,restore_verified=False)
        restored={x:dict(fingerprint='b'*64,sequence='c'*64,members=3) for x in ('auth','chat','media','calls')}
        return dict(journal=journal,handoff=handoff,scope=r.scope,target_uid=r.cluster_uid,restored=restored,media_hashes={'object':'d'*64},media_count=1,storage=a['observation'])
    def test_exact_verified_component_receipt(self):
        x=self.fixture();raw=m.bind(**x);v=json.loads(raw);self.assertEqual(raw,m.bind(**x));self.assertEqual(v['restored_domains'],x['restored']);self.assertEqual(len(v['active_stores']),3);self.assertFalse(v['activation']);self.assertFalse(v['restore_verified'])
    def test_refuse_wrong_handoff_or_counts_and_source_reuse(self):
        x=self.fixture();h=x['handoff'];i=x['journal'].identity
        for change in (dict(target_uid=i.cluster_uid),dict(handoff=dict(h,journal_sha256='0'*64)),dict(handoff=dict(h,source_commit='0'*40)),dict(handoff=dict(h,artifacts=6)),dict(handoff=dict(h,activation=True)),dict(media_count=2),dict(restored=dict(x['restored'],auth={'fingerprint':'b'*64,'sequence':'c'*64,'members':2})),dict(restored={}),dict(media_hashes={'object':'bad'})):
            with self.assertRaises(q.QuiesceError):m.bind(**dict(x,**change))
