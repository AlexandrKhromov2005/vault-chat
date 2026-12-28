import json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from scripts.vps import cnpg_nats_active_profile as m,nats_cutover_storage as s,nats_quiesce as q,nats_cutover_journal as j

def record(scope='synthetic-fixture',marker='a'*64):
    names=sorted(q.expected_topology('ha').pvcs)
    stores=tuple(s.RetainedClaim(name,'00000000-0000-0000-0000-%012d'%(i+1),'volume-'+str(i),'00000000-0000-0000-0000-%012d'%(i+10)) for i,name in enumerate(names))
    return m.identity.RuntimeIdentity(1,m.identity.KIND,scope,'fresh-recovery',
        '00000000-0000-0000-0000-000000000099','1'*40,marker,'b'*64,'c'*64,'d'*64,'e'*64,stores,None)

REPLICAS=tuple((name,3 if name=='gateway' else 1) for name in sorted(j.DEPLOYMENTS))

class ActiveProfileTests(unittest.TestCase):
    def test_roundtrip_requires_explicit_fixture_scope(self):
        value=m.CombinedProfile(record(),'2'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'6'*64);raw=value.encode()
        self.assertEqual(value,m.decode(raw,scope='synthetic-fixture'))
        with self.assertRaises(q.QuiesceError):m.decode(raw)
        with self.assertRaises(q.QuiesceError):m.decode(raw+b'\n',scope='synthetic-fixture')
        with self.assertRaises(q.QuiesceError):m.CombinedProfile(record(),'d'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'6'*64)
        with self.assertRaises(q.QuiesceError):m.CombinedProfile(record(),'2'*64,'3'*64,'4'*64,REPLICAS[:-1],'5'*64,'6'*64)
        with self.assertRaises(q.QuiesceError):m.CombinedProfile(record(),'2'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'5'*64)
        doc=json.loads(raw);doc.pop('jobs_render_sha256')
        with self.assertRaises(q.QuiesceError):m.decode(m.private._canonical(doc),scope='synthetic-fixture')
    def test_wrong_nested_scope_or_digest(self):
        value=m.CombinedProfile(record(),'2'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'6'*64);doc=json.loads(value.encode())
        doc['scope']='approved-real-provider'
        with self.assertRaises(q.QuiesceError):m.decode(m.private._canonical(doc))
        doc['scope']='synthetic-fixture';doc['runtime_identity_sha256']='0'*64
        with self.assertRaises(q.QuiesceError):m.decode(m.private._canonical(doc),scope='synthetic-fixture')
    def test_require_exact_profile_and_no_pending(self):
        marker=b'cnpg fixture';value=m.CombinedProfile(record(marker=j.digest(marker)),'2'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'6'*64)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.assertIsNone(m.read(root,scope='synthetic-fixture'));(root/m.NAME).touch()
            with patch.object(m.private,'_read',side_effect=lambda r,n,l:value.encode() if n==m.NAME else marker),patch.object(m.active,'parse_active_profile'),patch.object(m.nats_profile,'marker_enabled',return_value=True):
                self.assertEqual(value,m.read(root,scope='synthetic-fixture'))
                for pending in (j.COMBINED_EDGE_START_ATTEMPT_NAME,'.env.cnpg-transition'):
                    (root/pending).touch()
                    with self.assertRaises((q.QuiesceError,j.JournalError)):m.read(root,scope='synthetic-fixture')
                    (root/pending).unlink()
            with patch.object(m.private,'_read',side_effect=lambda r,n,l:value.encode() if n==m.NAME else b'wrong'),patch.object(m.active,'parse_active_profile'),patch.object(m.nats_profile,'marker_enabled',return_value=True):
                with self.assertRaises(q.QuiesceError):m.read(root,scope='synthetic-fixture')

class GuardTests(unittest.TestCase):
    def exercise(self,mode='ok'):
        from types import SimpleNamespace
        from scripts.vps import (
            cnpg_activation_entry as entry,cnpg_runtime as db,
            cnpg_nats_combined_runtime as combined,nats_cutover_locked_target as target,
            nats_quiesce_read as observe,nats_cutover_storage as storage,
        )
        value=m.CombinedProfile(record(),'2'*64,'3'*64,'4'*64,REPLICAS,'5'*64,'6'*64)
        states=[]
        for i,(name,count) in enumerate(REPLICAS):
            if mode=='replicas' and name=='gateway':count=2
            states.append(q.DeploymentState(q.NAMESPACE,name,'uid-'+name,count,
                tuple(q.PodIdentity(name+'-'+str(k),'pod-'+name+'-'+str(k)) for k in range(count)),
                not (mode=='not-ready' and name=='auth')))
        inventory=SimpleNamespace(snapshot=SimpleNamespace(states=tuple(states)))
        tr=SimpleNamespace(read_list=lambda *a,**kw:b'{}',volumes=lambda **kw:b'{}')
        expected=SimpleNamespace(active=(1,2,3))
        changed=SimpleNamespace(active=(1,2,4))
        storages=[expected,changed if mode=='changed' else expected]
        with tempfile.TemporaryDirectory() as d,patch.object(entry,'require_lock'),patch.object(m,'read',return_value=value),patch.object(m.private,'_read',return_value=b'fixture marker'),patch.object(m.active,'parse_active_profile',return_value='profile'),patch.object(entry,'secure_read',return_value=('0'*40 if mode=='revision' else value.runtime.deployed_commit).encode()),patch.object(db,'_kubectl_get_json',return_value={'metadata':{'uid':value.runtime.cluster_uid}}),patch.object(db,'_guard_database_runtime',return_value={'ca_configmaps':['fixture']}),patch.object(combined,'require_only_reviewed_nats_and_no_siem'),patch.object(target,'TargetTransport',return_value=tr),patch.object(observe,'collect_inventory',return_value=inventory),patch.object(storage,'verify_fresh_ha',side_effect=storages),patch.object(m.identity,'verify_live',return_value=value.runtime),patch.object(target,'_tls_material',return_value={'fixture':'not-real'}),patch.object(target,'_secret_receipt',return_value=(('secret','uid','rv'),)):
            args=dict(root=Path(d),kubectl=lambda *a,**kw:None,source=[],ha=[],scope='synthetic-fixture')
            if mode=='ok':
                result=m.guard(**args);self.assertEqual(result['broker_count'],3);self.assertEqual(result['replicas']['gateway'],3);self.assertFalse(result['activation_performed'])
            else:
                with self.assertRaises(q.QuiesceError):m.guard(**args)
    def test_exact_ready_runtime(self):self.exercise()
    def test_refuses_revision_replica_readiness_and_storage_drift(self):
        for mode in ('revision','replicas','not-ready','changed'):
            with self.subTest(mode=mode):self.exercise(mode)

class LegacyGuardTests(unittest.TestCase):
    def test_normal_path_blocks_partial_or_dangling_combined_marker(self):
        from scripts.vps import cluster
        with tempfile.TemporaryDirectory() as d,patch.object(cluster,'ROOT',Path(d)):
            marker=Path(d)/m.NAME
            cluster._require_no_pending_cnpg()
            marker.touch()
            with self.assertRaises(RuntimeError):cluster._require_no_pending_cnpg()
            marker.unlink();marker.symlink_to(Path(d)/'absent')
            with self.assertRaises(RuntimeError):cluster._require_no_pending_cnpg()
