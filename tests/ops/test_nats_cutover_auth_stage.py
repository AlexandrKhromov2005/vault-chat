"""A preconditioned, one-field Auth client stage remains at zero replicas."""
import copy
from datetime import timedelta
from dataclasses import replace
import json
import unittest
from scripts.vps import nats_cutover_operations as op,nats_cutover_journal as j
from scripts.vps import cnpg_nats_stage_render as c,cnpg_operational_profile as cnpg,nats_quiesce as q
from tests.ops.test_nats_cutover_target_create import prepared,listing
from tests.ops.test_nats_cutover_operations import fixture,kwargs
from tests.ops.test_nats_cutover_storage import data


def ready():
    x=prepared();jr=x['journal']
    old,pvs,_,_,_=fixture();ha,hap=data('ha',old=old['claims'][0]);oldpv=next(p for p in pvs if p['metadata']['name']==jr.identity.standalone_volume)
    hap=[oldpv if p['metadata']['name']==jr.identity.standalone_volume else p for p in hap]
    x.update(kwargs(ha,hap));x.pop('configmaps');x.pop('networkpolicies')
    plan=cnpg.build_operational_plan(x['profile'],x['data'],x['source'],x['jobs']);auth=c.objects(plan['app']['items'])[c.AUTH]
    auth['metadata'].update(uid=next(d.uid for d in jr.identity.deployments if d.name=='auth'),resourceVersion='21');auth['spec']['replicas']=0
    x['observed']=auth;x['source_spec_dryrun']=copy.deepcopy(auth['spec'])
    from scripts.vps import nats_cutover_target_ready as tr
    from tests.ops.test_nats_cutover_target_ready import NOW,observations
    raw={k:x[k] for k in ('services','statefulsets','pods','claims','slices','pvs')}
    receipt=tr.verify_target_ready(journal=jr,states_before=x['states'],states_after=x['states'],cluster_uid=x['cluster_uid'],deployed_commit=x['deployed_commit'],cnpg_marker_raw=x['cnpg_marker_raw'],before=raw,after=copy.deepcopy(raw),rounds=observations(),observed_at=NOW)
    x['target_ready_receipt']=receipt;x['observed_at']=NOW;x['journal']=jr.advance('ha_brokers_ready',receipt.sha256())
    return x


class AuthStage(unittest.TestCase):
    def test_patch_only_append_replica_env_and_preconditions(self):
        x=ready();req=op.stage_auth_ha_client_request(**x)
        self.assertEqual(req.method,'PATCH');self.assertEqual(req.path,'/apis/apps/v1/namespaces/vault-chat/deployments/auth')
        self.assertEqual([o['op'] for o in req.body],['test']*5+['add'])
        self.assertEqual(req.body[0]['value'],x['observed']['metadata']['uid']);self.assertEqual(req.body[1]['value'],'21');self.assertEqual(req.body[2],{'op':'test','path':'/spec/replicas','value':0})
        self.assertEqual(req.body[-1],{'op':'add','path':'/spec/template/spec/containers/0/env/-','value':{'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'}})
        self.assertEqual(x['observed']['spec']['replicas'],0)
        self.assertNotIn('AUTH_PUSH_NATS_REPLICAS',[e['name'] for e in c.env(x['observed'])])
    def test_reject_replaced_or_unquiesced_auth_and_wrong_phase(self):
        for mutate in (lambda x:x['observed']['metadata'].update(uid='replacement'),
                       lambda x:x['observed']['spec'].update(replicas=1),
                       lambda x:x.update(journal=prepared()['journal']),
                       lambda x:x.update(deployed_commit='f'*40),
                       lambda x:x.update(states=[replace(x['states'][0],replicas=1),*x['states'][1:]])):
            x=ready();mutate(x)
            with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
    def test_reject_stale_or_altered_client_environment(self):
        for mutation in ('url','already-staged','unrelated','duplicate-container','changed-image','extra-spec-field'):
            x=ready();env=c.env(x['observed']);ctr=x['observed']['spec']['template']['spec']['containers'][0]
            if mutation=='url':next(e for e in env if e['name']=='AUTH_PUSH_NATS_URL')['value']='nats://nats:4222'
            elif mutation=='already-staged':env.append({'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'})
            elif mutation=='unrelated':env.append({'name':'UNREVIEWED','value':'1'})
            elif mutation=='duplicate-container':x['observed']['spec']['template']['spec']['containers'].append(copy.deepcopy(ctr))
            elif mutation=='changed-image':ctr['image']='unreviewed'
            elif mutation=='extra-spec-field':x['observed']['spec']['template']['spec']['hostNetwork']=True
            with self.subTest(mutation=mutation),self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
    def test_reject_defaulted_spec_mismatch_or_missing_reviewed_field(self):
        x=ready();x['source_spec_dryrun']['template']['spec']['containers'][0]['image']='unreviewed'
        with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
        x=ready();del x['source_spec_dryrun']['template']['spec']['containers'][0]['env']
        with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
        x=ready();x['source_spec_dryrun']['template']['spec']['restartPolicy']='Always';x['observed']['spec']=copy.deepcopy(x['source_spec_dryrun'])
        self.assertEqual(op.stage_auth_ha_client_request(**x).method,'PATCH')
    def test_receipt_must_be_fresh_and_bound_to_exact_ready_journal(self):
        x=ready();x['observed_at']+=timedelta(seconds=31)
        with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
        x=ready();x['target_ready_receipt']=replace(x['target_ready_receipt'],leader='nats-ha-c-0')
        with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
        x=ready();x['target_ready_receipt']=None
        with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
        x=ready();x['journal']=prepared()['journal'].advance('ha_brokers_ready','f'*64)
        with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
        x=ready();doc=json.loads(x['pods']);doc['items'][0]['status']['containerStatuses'][0]['restartCount']+=1;x['pods']=json.dumps(doc)
        with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
    def test_refuse_missing_old_pv_or_changed_ha_endpoint(self):
        x=ready();doc=json.loads(x['pvs']);doc['items']=[p for p in doc['items'] if p['metadata']['name']!=x['journal'].identity.standalone_volume];x['pvs']=json.dumps(doc)
        with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)
        x=ready();doc=json.loads(x['slices']);doc['items'][0]['endpoints'][0]['addresses']=['10.0.0.2'];x['slices']=json.dumps(doc)
        with self.assertRaises(q.QuiesceError):op.stage_auth_ha_client_request(**x)


if __name__=='__main__':unittest.main()
