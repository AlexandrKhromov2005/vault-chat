from dataclasses import asdict
import json,unittest
from datetime import datetime,timezone,timedelta
from scripts.vps import cnpg_nats_post_backup_verify as m,nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_cnpg_nats_active_profile import record

class BackupVerifyTests(unittest.TestCase):
    def fixture(self):
        value=record();now=datetime.now(timezone.utc);topology=q.expected_topology('ha');bid=now.strftime('%Y%m%dT%H%M%SZ')
        rows=[dict(pod=pod,pvc=store.pvc,pvc_uid=store.uid,volume=store.volume) for pod,store in zip(topology.broker_pods,value.active_stores,strict=True)]
        doc=dict(version=1,kind='post-containment-clean-drain-backup-candidate',scope=value.scope,cluster_uid=value.cluster_uid,
            runtime_identity_sha256=j.digest(value.encode()),attempt_sha256='1'*64,source_commit=value.deployed_commit,
            old_checkpoint_sha256=value.checkpoint_sha256,base_backup_id=bid,base_manifest_sha256='2'*64,base_archive_bytes=123,
            watermark=dict(stream_created=now.isoformat(),consumer_created=now.isoformat(),first=4,last=3,delivered_consumer=3,delivered_stream=3,ack_consumer=3,ack_stream=3),
            broker_inventory=dict(topology=asdict(topology),services=[],brokers=rows),media_identity={},backup_started=now,backup_finished=now+timedelta(seconds=30),activation=False,restore_verified=False)
        raw=m.canonical._canonical(doc);return raw,dict(record=value,expected_sha256=j.digest(raw),attempt_sha256='1'*64,backup_id=bid,manifest_sha256='2'*64,archive_bytes=123)
    def test_exact_fresh_backup_identity(self):
        raw,args=self.fixture();self.assertEqual(m.validate(raw,**args)['base_backup_id'],args['backup_id'])
        for field in ('expected_sha256','attempt_sha256','manifest_sha256'):
            with self.subTest(field=field),self.assertRaises(q.QuiesceError):m.validate(raw,**dict(args,**{field:'0'*64}))
    def test_recomputed_digest_does_not_authorize_wrong_scope_or_watermark(self):
        for field,change in (('activation',True),('restore_verified',True),('cluster_uid','wrong'),('scope','approved-real-provider'),('old_checkpoint_sha256','0'*64)):
            raw,args=self.fixture();doc=json.loads(raw);doc[field]=change;altered=m.canonical._canonical(doc)
            with self.subTest(field=field),self.assertRaises(q.QuiesceError):m.validate(altered,**dict(args,expected_sha256=j.digest(altered)))
        for field in ('ack_stream','first','delivered_consumer'):
            raw,args=self.fixture();doc=json.loads(raw);doc['watermark'][field]=9;altered=m.canonical._canonical(doc)
            with self.subTest(field=field),self.assertRaises(q.QuiesceError):m.validate(altered,**dict(args,expected_sha256=j.digest(altered)))
        raw,args=self.fixture();doc=json.loads(raw);doc['broker_inventory']['brokers'][0]['pvc_uid']='different';altered=m.canonical._canonical(doc)
        with self.assertRaises(q.QuiesceError):m.validate(altered,**dict(args,expected_sha256=j.digest(altered)))
