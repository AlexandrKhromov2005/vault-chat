import copy,json,unittest,uuid
from dataclasses import replace
from scripts.vps import cnpg_nats_combined_runtime as m,nats_cutover_journal as j,nats_quiesce as q
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture


class CombinedRuntimeCandidate(unittest.TestCase):
    def fixture(self):
        x,*_=fresh_fixture();journal=x['journal'].advance('ha_clients_staged','d'*64)
        return dict(journal=journal,marker_raw=x['cnpg_marker_raw'],data=x['data'],source=x['source'],ha=x['target'],jobs=x['jobs'])

    def test_exact_candidate_has_no_apply_or_active_marker(self):
        x=self.fixture();result=m.candidate(**x)
        self.assertTrue(result['stage_only']);self.assertFalse(result['activation']);self.assertNotIn('apply',result)
        self.assertEqual(result['nats_profile'],'ha');self.assertEqual(result['cnpg_profile']['nats_profile'],'standalone')
        streams=result['candidate_streams'];app=json.loads(streams['app'])['items']
        names={(o['kind'],o['metadata']['name']) for o in app}
        self.assertIn(('StatefulSet','nats-ha-a'),names);self.assertNotIn(('StatefulSet','nats'),names)
        self.assertEqual(len(result['omitted_pending_ca_configmaps']),4)
        auth=next(o for o in app if o['kind']=='Deployment' and o['metadata']['name']=='auth')
        env=m.render.env(auth);self.assertEqual([e['value'] for e in env if e['name']=='AUTH_PUSH_NATS_REPLICAS'],['3'])
        self.assertIn('auth-postgres-ha-rw',[e['value'] for e in env if e['name']=='AUTH_DATABASE_URL'][0])
        self.assertEqual(result,m.candidate(**x))

    def test_refuse_marker_and_reviewed_render_drift(self):
        x=self.fixture()
        with self.assertRaises(q.QuiesceError):m.candidate(**dict(x,marker_raw=x['marker_raw']+b' '))
        bad=copy.deepcopy(x['ha']);next(o for o in bad if o['kind']=='StatefulSet' and o['metadata']['name']=='nats-ha-a')['spec']['replicas']=2
        with self.assertRaises(m.render.RenderError):m.candidate(**dict(x,ha=bad))

    def test_require_exact_replacement_workloads(self):
        journal=self.fixture()['journal'];states=[]
        for i,d in enumerate(journal.identity.deployments):
            pods=tuple(q.PodIdentity(d.name+'-new-'+str(n),str(uuid.UUID(int=5000+i*100+n))) for n in range(d.replicas))
            states.append(q.DeploymentState(q.NAMESPACE,d.name,d.uid,d.replicas,pods,True))
        self.assertEqual(len(m.require_apps_ready(journal,states)),5)
        for bad in (replace(states[0],ready=False),replace(states[0],replicas=0,pods=()),replace(states[0],uid=str(uuid.UUID(int=999))),
                    replace(states[0],pods=tuple(q.PodIdentity(*p) for p in journal.identity.deployments[0].pods))):
            with self.assertRaises(q.QuiesceError):m.require_apps_ready(journal,[bad,*states[1:]])

    def test_fresh_recovery_requires_all_new_deployment_and_pod_ids(self):
        journal=self.fixture()['journal'];states=[]
        for i,d in enumerate(journal.identity.deployments):
            pods=tuple(q.PodIdentity(d.name+'-fresh-'+str(n),str(uuid.UUID(int=7000+i*100+n))) for n in range(d.replicas))
            states.append(q.DeploymentState(q.NAMESPACE,d.name,str(uuid.UUID(int=9000+i)),d.replicas,pods,True))
        self.assertEqual(len(m.require_recovered_apps_ready(journal,states)),5)
        for bad in (replace(states[0],uid=journal.identity.deployments[0].uid),
                    replace(states[0],uid=states[1].uid),
                    replace(states[0],ready=False),
                    replace(states[0],pods=tuple(q.PodIdentity(*p) for p in journal.identity.deployments[0].pods)),
                    replace(states[0],uid=states[1].pods[0].uid)):
            with self.assertRaises(q.QuiesceError):m.require_recovered_apps_ready(journal,[bad,*states[1:]])

    def test_inventory_must_contain_only_reviewed_broker_and_no_siem(self):
        x=self.fixture();ha=x['ha'];objects=[o for o in ha if o['kind'] in ('Deployment','StatefulSet','DaemonSet','Service','NetworkPolicy','ConfigMap')]+list(m.target._base_policies().values())
        def kube_with(items,siem=False,partial=False):
            def kube(*args,**kwargs):
                if args[:3]==('get','namespace','vault-siem'):
                    return json.dumps({'apiVersion':'v1','kind':'Namespace','metadata':{'name':'vault-siem'}}) if siem else ''
                return json.dumps({'apiVersion':'v1','kind':'List','metadata':{'continue':'page2'} if partial else {},'items':items})
            return kube
        m.require_only_reviewed_nats_and_no_siem(kube_with(objects),ha)
        bad_policy=copy.deepcopy(objects);next(o for o in bad_policy if o['kind']=='NetworkPolicy' and o['metadata']['name']=='nats')['spec']['ingress']=[{}]
        rogue={'kind':'NetworkPolicy','metadata':{'namespace':'vault-chat','name':'unreviewed-ingress'},'spec':{'podSelector':{},'policyTypes':['Ingress'],'ingress':[{}]}}
        for items,siem,partial in ((objects,True,False),(objects,False,True),(bad_policy,False,False),(objects+[rogue],False,False),
            ([o for o in objects if o['metadata']['name']!='nats-ha-a'],False,False),
            (objects+[{'kind':'StatefulSet','metadata':{'namespace':'vault-chat','name':'nats'}}],False,False),
            (objects+[{'kind':'Service','metadata':{'namespace':'other','name':'nats-ha-evil'}}],False,False)):
            with self.assertRaises(q.QuiesceError):m.require_only_reviewed_nats_and_no_siem(kube_with(items,siem,partial),ha)


class RuntimePreflightRaceTests(unittest.TestCase):
    def setUp(self):
        from contextlib import ExitStack
        from unittest.mock import patch, Mock
        from types import SimpleNamespace
        from scripts.vps import cnpg_activation_entry as entry
        from tests.ops.test_cnpg_nats_runtime_identity import RuntimeIdentityTests
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        record,a,journal=RuntimeIdentityTests().fixture();obs=a.pop('observation')
        a.pop('cluster_uid');a.pop('deployed_commit')
        self.args=dict(root='/synthetic',record=record,journal=journal,kubectl=Mock(),**a)
        states=[]
        for i,d in enumerate(journal.identity.deployments):
            pods=tuple(q.PodIdentity(d.name+'-fresh-'+str(n),str(uuid.UUID(int=7000+i*100+n))) for n in range(d.replicas))
            states.append(q.DeploymentState(q.NAMESPACE,d.name,str(uuid.UUID(int=9000+i)),d.replicas,pods,True))
        def mock(obj,name,**kw):return self.stack.enter_context(patch.object(obj,name,**kw))
        self.lock=mock(entry,'require_lock')
        self.revision=mock(entry,'secure_read',return_value=record.deployed_commit.encode())
        self.pending=mock(m,'_pending_runtime',return_value=('intent','restore'))
        self.db=mock(m.runtime,'_guard_database_runtime',return_value={'ready':12})
        self.policy=mock(m,'require_only_reviewed_nats_and_no_siem')
        self.uid=mock(m.runtime,'_kubectl_get_json',return_value={'metadata':{'uid':record.cluster_uid}})
        self.tr=mock(m.target,'TargetTransport')
        self.apps=mock(m.read,'collect_inventory',return_value=SimpleNamespace(snapshot=SimpleNamespace(states=tuple(states))))
        self.stores=mock(m.storage,'verify_fresh_ha',return_value=obs)
        self.material=mock(m.target,'_tls_material',return_value={'route':{'tls.crt':b'fixture'}})
        self.secrets=mock(m.target,'_secret_receipt',return_value=(('route','uid','1'),))

    def test_exact_double_observation_stays_read_only(self):
        result=m.read_runtime_candidate(**self.args)
        self.assertFalse(result['activation']);self.assertEqual(result['broker_count'],3)
        for mock in (self.pending,self.db,self.policy,self.uid,self.apps,self.stores,self.material,self.secrets,self.revision):
            self.assertEqual(mock.call_count,2)

    def test_refuse_secret_identity_drift(self):
        self.secrets.side_effect=[(('route','uid','1'),),(('route','uid','2'),)]
        with self.assertRaisesRegex(q.QuiesceError,'TLS material or live Secret identity changed'):
            m.read_runtime_candidate(**self.args)

    def test_refuse_private_tls_material_drift(self):
        self.material.side_effect=[{'route':{'tls.crt':b'fixture'}},{'route':{'tls.crt':b'replacement'}}]
        with self.assertRaisesRegex(q.QuiesceError,'TLS material or live Secret identity changed'):
            m.read_runtime_candidate(**self.args)

    def test_refuse_durable_pending_drift(self):
        self.pending.side_effect=[('intent','restore'),('replacement','restore')]
        with self.assertRaisesRegex(q.QuiesceError,'durable pending runtime changed'):
            m.read_runtime_candidate(**self.args)

    def test_refuse_database_guard_drift(self):
        self.db.side_effect=[{'ready':12},{'ready':11}]
        with self.assertRaisesRegex(q.QuiesceError,'database runtime changed'):
            m.read_runtime_candidate(**self.args)

    def test_refuse_revision_drift(self):
        self.revision.side_effect=[self.args['record'].deployed_commit.encode(),b'0'*40]
        with self.assertRaisesRegex(q.QuiesceError,'deployed revision changed'):
            m.read_runtime_candidate(**self.args)


class PendingRecoveryTests(unittest.TestCase):
    def test_exact_fresh_pending_only(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from unittest.mock import patch
        from scripts.vps import cnpg_activation as activation, cnpg_activation_entry as entry
        from tests.ops.test_cnpg_nats_runtime_identity import RuntimeIdentityTests
        record,a,journal=RuntimeIdentityTests().fixture();profile=m.active.parse_active_profile(a['marker_raw'])
        intent={'backup_id':'20261227T170858Z','checkpoint_sha256':record.checkpoint_sha256,
                'target_cluster_uid':record.cluster_uid,'operation_id':'a'*32}
        pending=activation.TransitionJournal(operation_id=intent['operation_id'],phase='restore',**profile.as_dict())
        def encoded(obj):return json.dumps(obj,sort_keys=True).encode()+b'\n'
        with TemporaryDirectory() as tmp,patch.object(entry,'require_lock'),patch.object(entry,'secure_read',return_value=encoded(intent)) as read,patch.object(activation,'read_transition_journal',return_value=pending) as jr:
            root=Path(tmp)
            self.assertEqual(m._pending_runtime(root,record,journal,profile),(encoded(intent),pending))
            for bad in (dict(intent,target_cluster_uid=journal.identity.cluster_uid),dict(intent,checkpoint_sha256='0'*64),
                        dict(intent,backup_id='invalid'),dict(intent,operation_id='b'*32),dict(intent,unexpected=True)):
                read.return_value=encoded(bad)
                with self.assertRaises(q.QuiesceError):m._pending_runtime(root,record,journal,profile)
            read.return_value=encoded(intent);jr.return_value=replace(pending,phase='operator')
            with self.assertRaises(q.QuiesceError):m._pending_runtime(root,record,journal,profile)
            jr.return_value=pending;read.return_value=b'{"backup_id":"one","backup_id":"two"}'
            with self.assertRaises(q.QuiesceError):m._pending_runtime(root,record,journal,profile)
            read.return_value=encoded(intent)
            for name in ('.env.cnpg','.env.cluster','.env.nats_ha',j.JOURNAL_NAME,j.NEXT_NAME):
                path=root/name;path.symlink_to(root/'missing')
                with self.assertRaises(q.QuiesceError):m._pending_runtime(root,record,journal,profile)
                path.unlink()
