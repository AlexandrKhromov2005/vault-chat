"""Pure creation request guards; never invoke Kubernetes or mutate a marker."""
import copy
from dataclasses import replace
import json
import unittest
import uuid
from scripts.vps import nats_cutover_operations as op, nats_cutover_journal as j
from scripts.vps import cnpg_nats_stage_render as c, nats_quiesce as q
from tests.ops.test_nats_cutover_operations import fixture, stopped, kwargs
from tests.ops.test_cnpg_nats_stage_render import make, stage_profile


def listing(items=(), *, continuation=None):
    doc={'apiVersion':'v1','kind':'List','items':list(items)}
    if continuation is not None:doc['metadata']={'continue':continuation}
    return json.dumps(doc)


def prepared():
    old,pvs,ev,journal,states=fixture();old=stopped(old)
    old['statefulsets']=[];old['services']=[];old['slices']=[]
    data,source,target,jobs=make();profile=stage_profile()
    marker=json.dumps(profile.as_dict(),sort_keys=True).encode()+b'\n'
    identity=replace(journal.identity,cnpg_marker_sha256=j.digest(marker),
        standalone_render_sha256=c.digest(source),ha_render_sha256=c.digest(target))
    journal=j.Journal(identity)
    for phase in j.PHASES[1:6]:journal=journal.advance(phase,'1'*64)
    return dict(journal=journal,states=states,cluster_uid=identity.cluster_uid,
        deployed_commit=identity.deployed_commit,cnpg_marker_raw=marker,profile=profile,
        data=data,source=source,target=target,jobs=jobs,configmaps=listing(),networkpolicies=listing(),**kwargs(old,pvs))


class TargetCreate(unittest.TestCase):
    def test_exact_broker_only_post_requests_policy_first_and_no_delete(self):
        x=prepared();reqs=op.create_ha_broker_requests(**x)
        target=c.objects(x['target']);cm=c.cm_key(target,r'nats-ha-config-[a-z0-9]{10}')
        expected=c.ADD|{cm,c.NATS}
        self.assertEqual(len(reqs),10)
        self.assertEqual({(r.body['kind'],r.body['metadata']['name'],c.NS) for r in reqs},expected)
        self.assertEqual([r.body['kind'] for r in reqs],['NetworkPolicy']*3+['ConfigMap']+['Service']*3+['StatefulSet']*3)
        for r in reqs:
            self.assertEqual(r.method,'POST');self.assertEqual(r.body,target[(r.body['kind'],r.body['metadata']['name'],c.NS)])
            self.assertIn('/namespaces/vault-chat/',r.path);self.assertNotIn('persistentvolume',r.path)
        # Returned copies cannot alter the caller's reviewed input.
        reqs[0].body['spec'].clear();self.assertTrue(x['target'])
        self.assertEqual(c.digest(x['target']),x['journal'].identity.ha_render_sha256)

    def test_identity_phase_profile_and_stopped_application_guards(self):
        for field,value in [('cluster_uid',str(uuid.UUID(int=900))),('deployed_commit','f'*40),('cnpg_marker_raw',b'{}')]:
            with self.subTest(field=field):
                x=prepared();x[field]=value
                with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)
        x=prepared();x['journal']=j.Journal(x['journal'].identity)
        with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)
        x=prepared();x['states']=[replace(x['states'][0],replicas=1),*x['states'][1:]]
        with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)
        x=prepared();x['profile']=None
        with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)

    def test_retained_identity_and_inactive_store(self):
        x=prepared();p=json.loads(x['pvs']);p['items'][0]['metadata']['uid']=str(uuid.UUID(int=999));x['pvs']=json.dumps(p)
        with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)
        x=prepared();old,_,_,_,_=fixture();x['services']=listing(old['services'])
        with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)

    def test_reject_partial_or_conflicting_inventory(self):
        for field in ('configmaps','networkpolicies','services','pvs'):
            with self.subTest(field=field):
                x=prepared();doc=json.loads(x[field]);doc['metadata']={'continue':'opaque'};x[field]=json.dumps(doc)
                with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)
        for field,kind in [('configmaps','ConfigMap'),('networkpolicies','NetworkPolicy')]:
            with self.subTest(field=field):
                x=prepared();target=c.objects(x['target']);keys=c.ADD|{c.cm_key(target,r'nats-ha-config-[a-z0-9]{10}')};obj=copy.deepcopy(target[next(k for k in sorted(keys) if k[0]==kind)]);obj['metadata']['uid']=str(uuid.UUID(int=991));x[field]=listing([obj])
                with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)

    def test_target_tampering_with_changed_journal_hash_still_rejected(self):
        x=prepared();next(o for o in x['target'] if o['kind']=='StatefulSet' and o['metadata']['name']=='nats-ha-a')['spec']['template']['spec']['hostNetwork']=True
        with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)
        ident=replace(x['journal'].identity,ha_render_sha256=c.digest(x['target']));jr=j.Journal(ident)
        for phase in j.PHASES[1:6]:jr=jr.advance(phase,'1'*64)
        x['journal']=jr
        with self.assertRaises(q.QuiesceError):op.create_ha_broker_requests(**x)


if __name__=='__main__':unittest.main()
