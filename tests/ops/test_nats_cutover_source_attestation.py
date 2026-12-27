import json,unittest,uuid,tempfile
from pathlib import Path
from dataclasses import replace
from datetime import timedelta
from unittest.mock import patch
from scripts.vps import nats_cutover_source_attestation as a,nats_cutover_journal as j,nats_quiesce as q,cnpg_activation
from tests.ops.test_nats_backup_checkpoint import Checkpoint
from tests.ops.test_nats_cutover_operations import fixture
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture

class SourceAttestationTests(unittest.TestCase):
    def setUp(self):
        c=Checkpoint();c.setUp();self.addCleanup(c.doCleanups);before=c.capture();c.clock.sleep(121);start=c.clock.now();c.clock.sleep(2);finish=c.clock.now();after=c.capture();c.clock.sleep(2);now=c.clock.now()
        _,_,storage,jr,_=fixture();producer=c.f._producer;ev=producer.evidence
        originals={t.name:t for t in (*ev.stopped,ev.preserved_auth)};targets={}
        for k,name in enumerate(j.DEPLOYMENTS):
            old=originals[name];targets[name]=replace(old,uid=str(uuid.UUID(int=600+k)),original_pods=tuple(q.PodIdentity(pod.name,str(uuid.UUID(int=700+100*k+n))) for n,pod in enumerate(old.original_pods)))
        stops=tuple(replace(x,deployment_uid=targets[x.deployment_name].uid,stopped_pods=targets[x.deployment_name].original_pods) for x in ev.shutdown_receipts)
        producer._evidence=replace(ev,stopped=tuple(targets[n] for n in q.STOP_ORDER),preserved_auth=targets['auth'],shutdown_receipts=stops)
        stop=c.f.evidence;auth=targets['auth'];ident=replace(stop.preflight.identity,deployment_uid=auth.uid,pod_name=auth.original_pods[0].name,pod_uid=auth.original_pods[0].uid)
        c.f.evidence=replace(stop,preflight=replace(stop.preflight,target=auth,identity=ident),runtime_exit=replace(stop.runtime_exit,identity=ident))
        before=replace(before,inventory=storage.topology);after=replace(after,inventory=storage.topology)
        x,*_=fresh_fixture();root=Path('/not-real')/start.strftime('%Y%m%dT%H%M%SZ');receipt={'version':1,'backup_id':root.name,'verified_at':int(now.timestamp()),'manifest_sha256':'a'*64,'archive_bytes':123,'authenticated_files':list(a.backup.FILES),'cnpg_active':True,'plaintext_sha256':{k:'b'*64 for k in a.backup.PLAINTEXT_FILES}};text=json.dumps(receipt,sort_keys=True)
        states=[q.DeploymentState(q.NAMESPACE,n,targets[n].uid,0,(),True) for n in j.DEPLOYMENTS]
        self.args=dict(cluster_uid=jr.identity.cluster_uid,deployed_commit='a'*40,marker=x['cnpg_marker_raw'],profile=x['profile'],source=x['source'],target=x['target'],data=x['data'],jobs=x['jobs'],reviewed_source_sha256=a.render.digest(x['source']),reviewed_target_sha256=a.render.digest(x['target']),before=before,after=after,started=start,finished=finish,now=now,storage_evidence=storage,states=states,backup_directory=root,receipt_text=text,operation_id='1'*32,siem_namespace_absence=b'{"apiVersion":"v1","kind":"NamespaceList","metadata":{},"items":[]}')
        self.verified=cnpg_activation.BackupReceipt('1'*32,'a'*64,123)
    def test_namespace_absence_requires_complete_unpaginated_result(self):
        for metadata in ({'continue':'next'},{'remainingItemCount':1},{'remainingItemCount':False},{'remainingItemCount':None}):
            import json
            raw=json.dumps({'apiVersion':'v1','kind':'NamespaceList','metadata':metadata,'items':[]}).encode()
            with self.assertRaises((a.q.QuiesceError,a.j.JournalError)):a._namespace_absent(raw)
        a._namespace_absent(b'{"apiVersion":"v1","kind":"NamespaceList","metadata":{"remainingItemCount":0},"items":[]}')
    def test_exact_typed_bracket_and_receipt(self):
        with patch.object(a.backup,'verify_receipt',return_value=self.verified) as verify:
            out=a.build(**self.args);verify.assert_called_once()
        self.assertEqual(out.prepared.phase,'prepared');self.assertEqual(out.checkpoint.backup_sha256,j.digest(self.args['receipt_text'].encode()));self.assertEqual(out.checkpoint.watermark.last,8);self.assertEqual(out.sha256,j.digest(out.private_evidence))
    def test_persist_attestation_before_exact_journal_and_checkpoint(self):
        from scripts.vps import nats_cutover_checkpoint as durable
        with patch.object(a.backup,'verify_receipt',return_value=self.verified):out=a.build(**self.args)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);calls=[]
            def write(directory,old,new,**kwargs):
                self.assertEqual((root/j.SOURCE_ATTESTATION_NAME).read_bytes(),out.private_evidence);calls.append(new.phase)
            with patch.object(a,'_initial_guard'),patch.object(a.backup,'verify_receipt',return_value=self.verified),patch.object(a.locked,'SourceTransport'),patch.object(a,'_fresh_source'),patch.object(j,'write_at',side_effect=write),patch.object(durable,'write_once') as ck,patch.object(durable,'read',return_value=out.checkpoint):
                final=a.persist(root=root,lock_fd=8,attestation=out,backup_directory=self.args['backup_directory'],operation_id=self.args['operation_id'])
                self.assertEqual(calls,['prepared','applications_quiesced']);self.assertEqual(final.evidence[-1],('applications_quiesced',out.checkpoint.digest()));ck.assert_called_once()
                with self.assertRaises(FileExistsError):a.persist(root=root,lock_fd=8,attestation=out,backup_directory=self.args['backup_directory'],operation_id=self.args['operation_id'])
                self.assertEqual(calls,['prepared','applications_quiesced'])

    def test_reject_stale_wrong_profile_siem_or_unquiesced(self):
        for changed in ({'siem_namespace_absence':b'{"apiVersion":"v1","kind":"NamespaceList","metadata":{},"items":[{"metadata":{"name":"vault-siem"}}]}'},{'receipt_text':self.args['receipt_text'].replace('true','false')},{'started':self.args['started']+timedelta(seconds=30)},{'states':[replace(self.args['states'][0],replicas=1),*self.args['states'][1:]]},{'reviewed_source_sha256':'0'*64}):
            with patch.object(a.backup,'verify_receipt',return_value=self.verified):
                with self.assertRaises((q.QuiesceError,ValueError)):a.build(**{**self.args,**changed})

if __name__=='__main__':unittest.main()
