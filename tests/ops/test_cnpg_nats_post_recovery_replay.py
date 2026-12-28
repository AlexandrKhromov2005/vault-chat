import json,unittest,uuid
from dataclasses import asdict,replace
from datetime import timedelta
from scripts.vps import cnpg_nats_post_recovery_replay as m,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_cnpg_nats_active_profile import record
from tests.ops.test_nats_combined_recovery_replay import RecoveryReplayTests

class NewReplayTests(unittest.TestCase):
    def fixture(self):
        x=RecoveryReplayTests().fixture();b=x['baseline'];old=record();stores=tuple(replace(s,uid=str(uuid.UUID(int=9000+i)),volume_uid=str(uuid.UUID(int=9100+i)),volume='new-'+str(i)) for i,s in enumerate(old.active_stores))
        doc=dict(version=1,kind='post-containment-fresh-recovery-stage',scope=old.scope,source_cluster_uid=old.cluster_uid,target_cluster_uid=b.cluster_uid,
            source_commit=old.deployed_commit,backup_id='20261228T095802Z',record_sha256=j.digest(old.encode()),checkpoint_sha256='1'*64,receipt_sha256='2'*64,attempt_sha256='3'*64,intent_sha256='4'*64,
            restored_domains={name:dict(fingerprint='5'*64,sequence='6'*64,members=3) for name in ('auth','chat','media','calls')},database_members_verified=12,
            media_objects=2,media_hashes_sha256='7'*64,active_stores=[asdict(s) for s in stores],reviewed_replicas={a.name:a.replicas if a.name!='gateway' else 3 for a in b.capture.apps},
            applications_zero=True,edge_fenced=True,activation=False,restore_verified=False)
        raw=m.canonical._canonical(doc);pins=dict(record=old,record_sha256=doc['record_sha256'],checkpoint_sha256=doc['checkpoint_sha256'],receipt_sha256=doc['receipt_sha256'],attempt_sha256=doc['attempt_sha256'])
        stage=m.verified_stage(raw=raw,expected_sha256=j.digest(raw),**pins)
        for k in ('journal','checkpoint_sha256','scope'):x.pop(k)
        return x|{'stage':stage},doc,pins
    def test_exact_new_replay_and_stage_pins(self):
        x,doc,pins=self.fixture();v=json.loads(m.accept(**x));self.assertEqual(v['stage_sha256'],x['stage'].sha256);self.assertEqual(v['old_provider_calls'],0);self.assertEqual(v['new_provider_calls'],1);self.assertFalse(v['activation']);self.assertFalse(v['restore_verified'])
        for field in ('record_sha256','checkpoint_sha256','receipt_sha256','attempt_sha256'):
            raw=m.canonical._canonical(doc)
            with self.subTest(field=field),self.assertRaises(q.QuiesceError):m.verified_stage(raw=raw,expected_sha256=j.digest(raw),**dict(pins,**{field:'0'*64}))
    def test_wrong_cluster_scope_reused_storage_or_apps(self):
        x,doc,pins=self.fixture();old=pins['record']
        for change in (dict(target_cluster_uid=old.cluster_uid),dict(scope='approved-real-provider'),dict(active_stores=[asdict(s) for s in old.active_stores]),dict(applications_zero=False),dict(database_members_verified=11)):
            raw=m.canonical._canonical(dict(doc,**change))
            with self.subTest(change=change),self.assertRaises(q.QuiesceError):m.verified_stage(raw=raw,expected_sha256=j.digest(raw),**pins)
        b=x['baseline'];a=x['positive'];c=a.capture
        for bad in (replace(a,cluster_uid=old.cluster_uid),replace(a,old_mark_expiry=a.old_mark_expiry+timedelta(seconds=1)),replace(a,accepted_provider_calls=0),replace(a,new_mark_count=0),replace(a,capture=replace(c,cursor=replace(c.cursor,last=3))),replace(a,capture=replace(c,auth=replace(c.auth,restart_count=1))),replace(a,capture=replace(c,metrics=replace(c.metrics,auth_push_signals_retried=1)))):
            with self.subTest(bad=bad),self.assertRaises(q.QuiesceError):m.accept(**dict(x,positive=bad))
        with self.assertRaises(q.QuiesceError):m.accept(**dict(x,stage=replace(x['stage'],replicas=tuple((name,2 if name=='chat' else count) for name,count in x['stage'].replicas))))
