"""Synthetic CNPG fixtures plus independently reviewed broker-only render."""
import copy,json,unittest
from pathlib import Path
from scripts.vps import cnpg_nats_stage_render as c
from tests.ops.test_cnpg_operational_profile import fixture,stage_profile,active_profile

BROKERS=Path(__file__).parent/'fixtures'/'nats_stage_brokers.json'

def make():
    data,apps,jobs=fixture();render=json.loads(BROKERS.read_text());common=[x for x in apps if (x['kind'],x['metadata']['name'],c.NS) not in c.REMOVE|{c.NATS,('ConfigMap','nats-config',c.NS)}]
    auth=next(x for x in common if x['kind']=='Deployment' and x['metadata']['name']=='auth');c.env(auth).append({'name':'AUTH_PUSH_NATS_URL','value':'tls://nats:4222'})
    source=common+render['source'];target=copy.deepcopy(common)+render['target'];auth=next(x for x in target if x['kind']=='Deployment' and x['metadata']['name']=='auth');c.env(auth).append({'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'})
    return data,source,target,jobs

def run(data,source,target,jobs,profile=None):
    return c.compose(profile or stage_profile(),data,source,target,jobs,source_reviewed=c.digest(source),target_reviewed=c.digest(target))

class StageRender(unittest.TestCase):
    def test_exact_broker_render_and_cnpg_tls(self):
        plan=run(*make());self.assertFalse(plan['activation']);self.assertTrue(plan['stage_only']);items=c.objects(plan['app']['items']);self.assertIn(('StatefulSet','nats-ha-a',c.NS),items);self.assertNotIn(('StatefulSet','nats',c.NS),items)
        env=c.env(items[c.AUTH]);self.assertEqual([x for x in env if x['name']=='AUTH_PUSH_NATS_REPLICAS'],[{'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'}]);self.assertEqual([x['value'] for x in env if x['name']=='AUTH_DATABASE_URL'],['postgres://auth_app:$(RUNTIME_DB_PASSWORD)@auth-postgres-ha-rw.vault-cnpg-auth.svc.cluster.local:5432/auth_db?sslmode=verify-full&sslrootcert=/etc/vault-db-ca/ca.crt'])
    def test_tampered_broker_recomputed_digest_does_not_authorize(self):
        for change in ('hostnetwork','acl','metricspolicy','image','claim'):
            data,source,target,jobs=make()
            if change=='hostnetwork':next(x for x in target if x['kind']=='StatefulSet' and x['metadata']['name']=='nats-ha-a')['spec']['template']['spec']['hostNetwork']=True
            elif change=='acl':next(x for x in target if x['kind']=='ConfigMap' and x['metadata']['name'].startswith('nats-ha-config-'))['data']['nats.conf']+='\nauthorization { users: [] }\n'
            elif change=='metricspolicy':next(x for x in target if x['kind']=='NetworkPolicy' and x['metadata']['name']=='nats-ha-metrics')['spec']['ingress']=[{}]
            elif change=='image':next(x for x in target if x['kind']=='StatefulSet' and x['metadata']['name']=='nats-ha-b')['spec']['template']['spec']['containers'][0]['image']='nats:latest'
            else:next(x for x in target if x['kind']=='StatefulSet' and x['metadata']['name']=='nats-ha-c')['spec']['volumeClaimTemplates'][0]['spec']['storageClassName']='local-path'
            with self.subTest(change=change),self.assertRaises(c.RenderError):run(data,source,target,jobs)
    def test_unrelated_resource_mutation_extra_resource_and_active_profile(self):
        for kind in ('chat','auth','extra'):
            data,source,target,jobs=make()
            if kind=='extra':target.append({'apiVersion':'v1','kind':'Secret','metadata':{'name':'unreviewed','namespace':c.NS},'data':{}})
            else:next(x for x in target if x['kind']=='Deployment' and x['metadata']['name']==kind)['spec']['replicas']=99
            with self.subTest(kind=kind),self.assertRaises(c.RenderError):run(data,source,target,jobs)
        with self.assertRaises(c.RenderError):run(*make(),profile=active_profile())
    def test_wrong_digest(self):
        data,a,b,jobs=make()
        with self.assertRaises(c.RenderError):c.compose(stage_profile(),data,a,b,jobs,source_reviewed='0'*64,target_reviewed=c.digest(b))
