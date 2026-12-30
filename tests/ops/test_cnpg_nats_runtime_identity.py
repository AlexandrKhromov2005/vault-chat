import copy,json,unittest,uuid
from dataclasses import replace
from scripts.vps import cnpg_nats_runtime_identity as m,nats_cutover_journal as j,nats_cutover_storage as s,nats_quiesce as q
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture
from tests.ops.test_nats_cutover_storage import data,run,wrapped

def uid(i):return str(uuid.UUID(int=i))

def observe(fresh=True):
    o,p=data('ha')
    # Existing parser fixtures use readable dummy UIDs. Give this durable
    # identity test actual UUIDs in the claim and PV fields.
    for i,c in enumerate(o['claims']):
        old=c['metadata']['uid'];new=uid(600+i)
        c['metadata']['uid']=new
        for pv in p:
            if pv['spec']['claimRef']['uid']==old:
                pv['spec']['claimRef']['uid']=new;pv['metadata']['uid']=uid(700+i)
    return s.verify_fresh_ha(pvs=json.dumps({'apiVersion':'v1','kind':'List','items':p}),**wrapped(o))

class RuntimeIdentityTests(unittest.TestCase):
    def fixture(self):
        x,*_=fresh_fixture()
        journal=x['journal'].advance('ha_clients_staged','d'*64)
        obs=observe()
        record=m.bind(journal=journal,scope='synthetic-fixture',origin='fresh-recovery',
                      cluster_uid=uid(999),checkpoint_sha256='e'*64,recovery_receipt_sha256='f'*64,observation=obs)
        args=dict(scope='synthetic-fixture',cluster_uid=record.cluster_uid,deployed_commit=record.deployed_commit,
            marker_raw=x['cnpg_marker_raw'],source=x['source'],ha=x['target'],observation=obs)
        return record,args,journal

    def test_roundtrip_and_restart_does_not_change_storage(self):
        r,a,_=self.fixture();raw=r.encode()
        self.assertEqual(m.decode(raw,expected_sha256=j.digest(raw)),r)
        self.assertEqual(m.verify_live(r,**a),r)
        obs=a['observation'];pods=tuple(replace(x,pod_uid=uid(800+i),container_id='containerd://replacement'+str(i),restart_count=1) for i,x in enumerate(obs.topology.brokers))
        self.assertEqual(m.verify_live(r,**dict(a,observation=replace(obs,topology=replace(obs.topology,brokers=pods)))),r)

    def test_identity_and_scope_drift_refused(self):
        r,a,_=self.fixture()
        for change in (dict(scope='approved-real-provider'),dict(cluster_uid=uid(9999)),dict(deployed_commit='0'*40),
                       dict(marker_raw=a['marker_raw']+b' '),dict(ha=a['source'])):
            with self.assertRaises((q.QuiesceError,m.render.RenderError)):m.verify_live(r,**dict(a,**change))
        obs=a['observation'];replacement=replace(obs.active[0],volume_uid=uid(9999))
        with self.assertRaises(q.QuiesceError):m.verify_live(r,**dict(a,observation=replace(obs,active=(replacement,*obs.active[1:]))))

    def test_strict_digest_and_schema(self):
        r,_,_=self.fixture();raw=r.encode()
        with self.assertRaises(q.QuiesceError):m.decode(raw,expected_sha256='0'*64)
        for bad in (raw+b' ',raw.replace(b'"version":1',b'"version":1,"version":1'),
                    raw.replace(b'"version":1',b'"version":true')):
            with self.assertRaises(q.QuiesceError):m.decode(bad,expected_sha256=j.digest(bad))
        for bad in (dict(retained_original=r.active_stores[0]),dict(active_stores=(r.active_stores[0],)*3),
                    dict(origin='migration')):
            with self.assertRaises(q.QuiesceError):replace(r,**bad)

    def test_migration_binds_exact_original_retained_store(self):
        r,a,journal=self.fixture();i=journal.identity;f=a['observation']
        old=s.RetainedClaim(s.OLD,i.standalone_pvc_uid,i.standalone_volume,i.standalone_volume_uid)
        observation=s.StorageEvidence(f.topology,old,f.active)
        values=dict(journal=journal,scope=r.scope,origin='migration',cluster_uid=i.cluster_uid,
                    checkpoint_sha256='e'*64,recovery_receipt_sha256='f'*64,observation=observation)
        migrated=m.bind(**values)
        self.assertEqual(migrated.retained_original,old)
        self.assertEqual(m.verify_live(migrated,**dict(a,cluster_uid=i.cluster_uid,observation=observation)),migrated)
        with self.assertRaises(q.QuiesceError):
            m.bind(**dict(values,observation=replace(observation,original=replace(old,volume_uid=uid(9999)))))

    def test_migration_cannot_adopt_fresh_observation_or_reverse(self):
        r,a,journal=self.fixture()
        kwargs=dict(journal=journal,scope=r.scope,cluster_uid=journal.identity.cluster_uid,
                      checkpoint_sha256='e'*64,recovery_receipt_sha256='f'*64,observation=a['observation'])
        with self.assertRaises(q.QuiesceError):m.bind(origin='migration',**kwargs)
        with self.assertRaises(q.QuiesceError):m.bind(origin='fresh-recovery',**kwargs)
