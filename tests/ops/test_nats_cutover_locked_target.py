"""Source-only regression tests for the locked target executor."""
import base64
import copy
from dataclasses import replace
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch, Mock

from scripts.vps import nats_cutover_locked_target as target, nats_cutover_operations as op
from scripts.vps import nats_cutover_journal as j, nats_quiesce as q
from scripts.vps import cnpg_nats_stage_render as render
from tests.ops.test_nats_cutover_target_create import prepared, listing


class Tests(unittest.TestCase):
    def setUp(self):
        self.x=prepared()
        self.requests=op.create_ha_broker_requests(**self.x)
        self.planned={target._key(req.body):req for req in self.requests}

    def test_base_policy_defaults_and_required_client_ingress(self):
        actual=target._base_policies()
        nats=('NetworkPolicy','nats',q.NAMESPACE)
        del actual[nats]['spec']['policyTypes']
        del actual[nats]['spec']['ingress'][0]['ports'][0]['protocol']
        target._policy_guard(actual,target._base_policies(),[{'app':'nats','broker':'nats-ha'}])
        actual.pop(nats)
        with self.assertRaises(q.QuiesceError):
            target._policy_guard(actual,target._base_policies(),[{'app':'nats','broker':'nats-ha'}])

    def test_read_only_inconsistent_snapshots_retry_but_uid_failure_does_not(self):
        state=self.x['states'];raw={key:self.x[key] for key in target.ready.INVENTORY_KEYS}
        t=Mock();t.read_list.return_value=listing()
        with patch.object(target.locked,'_inventory',side_effect=[
                q.QuiesceError('stopped application inventory changed during broker read',code='invalid_cutover_action'),
                (state,raw)]) as inventory,patch.object(target.time,'sleep'):
            states,actual=target._inventories(t,self.x['journal'],target.k.deadline(20))
            self.assertEqual(states,state);self.assertEqual(inventory.call_count,2)
            self.assertIn('configmaps',actual)
        with patch.object(target.locked,'_inventory',side_effect=q.QuiesceError('application is not exact original UID at zero',code='invalid_cutover_action')) as inventory:
            with self.assertRaises(q.QuiesceError):target._inventories(t,self.x['journal'],target.k.deadline(20))
            inventory.assert_called_once()

    def test_exact_target_transport_only_post_and_dryrun(self):
        with patch.object(target.TargetTransport,'_cluster'),patch.object(target.k,'bounded_output') as run:
            t=target.TargetTransport(self.x['journal'].identity.cluster_uid)
            req=self.requests[0];run.return_value=json.dumps(req.body).encode()
            self.assertEqual(t.post(req,dry=True,timeout=10),req.body)
            self.assertIn('--raw='+req.path+'?dryRun=All',run.call_args.args[0])
            self.assertEqual(json.loads(run.call_args.kwargs['data']),req.body)
            for bad in (replace(req,method='DELETE'),replace(req,path='/api/v1/namespaces/vault-chat/secrets'),
                        replace(req,body={**req.body,'metadata':{'name':'foreign','namespace':q.NAMESPACE}})):
                run.reset_mock()
                with self.assertRaises(q.QuiesceError):t.post(bad,dry=False,timeout=10)
                run.assert_not_called()

    def test_exact_policy_and_missing_default_deny(self):
        labels=[{'app':'nats','broker':'nats-ha','peer':'nats-ha-a'}]
        key=('NetworkPolicy','default-deny',q.NAMESPACE)
        obj={'spec':{'podSelector':{},'policyTypes':['Ingress','Egress']}}
        target._policy_guard({key:obj},{key:obj},labels)
        for actual,expected in (({}, {key:obj}),({key:obj},{}),
                                ({key:{'spec':{'podSelector':{},'ingress':[{}]}}},{key:obj})):
            with self.assertRaises(q.QuiesceError):target._policy_guard(actual,expected,labels)

    def test_target_prefix_rejects_collision_and_service_overlap(self):
        target._target_prefix({},self.planned,{}, {})
        req=self.requests[0];key=target._key(req.body)
        with self.assertRaises(q.QuiesceError):target._target_prefix({key:req.body},self.planned,{}, {})
        exposed=('Service','unreviewed',q.NAMESPACE)
        with self.assertRaises(q.QuiesceError):
            target._target_prefix({exposed:{'spec':{'selector':{'app':'nats'}}}},self.planned,{}, {})

    def test_normalized_service_only_implicit_allocated_fields(self):
        req=next(r for r in self.requests if r.body['kind']=='Service' and r.body['metadata']['name']=='nats')
        actual=copy.deepcopy(req.body);actual['spec'].update(clusterIP='10.1.1.2',clusterIPs=['10.1.1.2'],ipFamilies=['IPv4'])
        self.assertEqual(target._normalized(actual,req.body),target._normalized(req.body,req.body))
        actual['spec']['externalIPs']=['192.0.2.1']
        self.assertNotEqual(target._normalized(actual,req.body),target._normalized(req.body,req.body))

    def test_tls_secret_byte_match_and_uid_replacement(self):
        material={name:{key:(name+key).encode() for key in target.KEYS} for name in target.SECRET_NAMES}
        t=Mock()
        objects={}
        for i,name in enumerate(target.SECRET_NAMES,1):
            objects[name]={'apiVersion':'v1','kind':'Secret','type':'Opaque',
                'metadata':{'namespace':q.NAMESPACE,'name':name,'uid':f'00000000-0000-0000-0000-{i:012d}','resourceVersion':'17'},
                'data':{key:base64.b64encode(value).decode() for key,value in material[name].items()}}
        t.secret.side_effect=lambda name,**kw:objects[name]
        r=target._secret_receipt(t,material,target.k.deadline(20))
        objects['rpc-nats']['metadata']['resourceVersion']='18'
        self.assertNotEqual(target._secret_receipt(t,material,target.k.deadline(20)),r)
        objects['rpc-nats']['data']['tls.key']=base64.b64encode(b'wrong').decode()
        with self.assertRaises(q.QuiesceError):target._secret_receipt(t,material,target.k.deadline(20))

    def test_intent_record_is_durable_and_bounded(self):
        import tempfile,os
        with tempfile.TemporaryFile() as f:
            target._record(f.fileno(),{'attempt':'one'})
            f.seek(0);self.assertEqual(json.loads(f.read()),{'attempt':'one'})
            with self.assertRaises(q.QuiesceError):target._record(f.fileno(),{'too_large':'x'*9000})

class ExecutionTests(unittest.TestCase):
    def execute(self, *, fail_at=None, mutate_secret=False, nonempty=False):
        import os,tempfile,uuid
        from tests.ops.test_nats_cutover_target_ready import fixture, NOW, observations
        x=prepared();jr=x['journal']
        reqs=op.create_ha_broker_requests(**x)
        plan=op._reviewed_combined_plan(jr.identity,cluster_uid=x['cluster_uid'],
                deployed_commit=x['deployed_commit'],cnpg_marker_raw=x['cnpg_marker_raw'],
                profile=x['profile'],data=x['data'],source=x['source'],target=x['target'],jobs=x['jobs'])
        reviewed={**render.objects(plan['app']['items']),**target._base_policies()};old=render.objects(x['source'])
        oldkey=('NetworkPolicy',target.OLD_POLICY,q.NAMESPACE)
        objects={};fixed_uids={}
        for i,key in enumerate(sorted(set(reviewed)|{oldkey}),1):
            fixed_uids[key]=str(uuid.UUID(int=1000+i))
        def actual(key,body):
            obj=copy.deepcopy(body);obj['metadata'].update(uid=fixed_uids[key],resourceVersion='21');return obj
        for key,obj in {**reviewed,oldkey:old[oldkey]}.items():
            if key[0]=='NetworkPolicy' and key not in render.ADD:
                objects[key]=actual(key,obj)
        ha=fixture()['before'];ha=copy.deepcopy(ha)
        # Rebind fake controller and service UIDs to the exact create replies.
        uidmap={}
        for kind,listkey in (('StatefulSet','statefulsets'),('Service','services')):
            for item in json.loads(ha[listkey])['items']:
                key=(kind,item['metadata']['name'],q.NAMESPACE)
                uidmap[item['metadata']['uid']]=fixed_uids[key]
        def rebind(obj):
            if isinstance(obj,dict):return {key:rebind(v) for key,v in obj.items()}
            if isinstance(obj,list):return [rebind(v) for v in obj]
            return uidmap.get(obj,obj) if isinstance(obj,str) else obj
        ha={name:json.dumps(rebind(json.loads(value))) for name,value in ha.items()}
        posts=[]
        def inventories(*args):
            finished=len(posts)==10
            raw={name:(ha[name] if finished else x[name]) for name in target.ready.INVENTORY_KEYS}
            for kind,(api,key) in target.TYPES.items():
                values=[]
                for name,obj in objects.items():
                    if name[0]!=kind:continue
                    item=copy.deepcopy(obj)
                    if finished and kind=='StatefulSet':item['status']={'readyReplicas':1}
                    values.append(item)
                raw[key]=listing(values)
            return x['states'],raw
        transport=Mock()
        def post(req,*,dry,timeout):
            key=target._key(req.body)
            if dry:return copy.deepcopy(req.body)
            posts.append(key)
            if len(posts)==fail_at:raise q.QuiesceError('uncertain POST',code='transport_failed')
            obj=actual(key,req.body);objects[key]=obj;return copy.deepcopy(obj)
        transport.post.side_effect=post
        transport.remove_metrics_policy.side_effect=lambda *a,**kw:objects.pop(oldkey)
        transport.read_list.side_effect=lambda *a,**kw:listing([v for key,v in objects.items() if key[0]=='NetworkPolicy'])
        raw_rounds=observations();counter=iter(range(27))
        def monitor(identity,endpoint,*,timeout):
            n=next(counter)//9
            value=raw_rounds[n][identity.pod][endpoint]
            if nonempty and endpoint=='jsz':
                parsed=json.loads(value);parsed['messages']=1;return json.dumps(parsed)
            return value
        transport.monitor.side_effect=monitor
        secret_ids=(('rpc-nats','uid','1'),)
        def secrets(*args):
            return (('rpc-nats','uid','2'),) if mutate_secret and len(posts)>=1 else secret_ids
        with tempfile.TemporaryFile() as output:
            fd=os.dup(output.fileno())
            with patch.object(target.locked,'_guard'),patch.object(target.entry,'secure_read',return_value=x['cnpg_marker_raw']),patch.object(target.os.path,'lexists',return_value=False),patch.object(target,'TargetTransport',return_value=transport),patch.object(target,'_inventories',side_effect=inventories),patch.object(target,'_tls_material',return_value={'fixture':True}),patch.object(target,'_secret_receipt',side_effect=secrets),patch.object(target,'_intent_open',return_value=fd),patch.object(target.j,'write_at') as write,patch.object(target.time,'sleep'),patch.object(target,'datetime') as clock:
                clock.now.return_value=NOW
                kwargs={name:x[name] for name in ('profile','data','source','target','jobs')}
                if fail_at or mutate_secret or nonempty:
                    with self.assertRaises(q.QuiesceError):
                        target.run_target(root=Path('/not-a-cluster'),lock_fd=8,expected=jr,**kwargs)
                    write.assert_not_called();self.assertEqual(len(posts),fail_at or (10 if nonempty else 1))
                else:
                    updated,receipt=target.run_target(root=Path('/not-a-cluster'),lock_fd=8,expected=jr,**kwargs)
                    self.assertEqual(updated.phase,'ha_brokers_ready')
                    self.assertEqual(updated.evidence[-1],('ha_brokers_ready',receipt.sha256()))
                    self.assertEqual(len(posts),10);write.assert_called_once()
                    self.assertEqual(transport.monitor.call_count,27)
            output.seek(0)
            records=[json.loads(line) for line in output.read().splitlines()]
        self.assertEqual([r.get('done') for r in records].count('remove-old-policy'),1)
        if fail_at:
            self.assertEqual(records[-1]['attempt'],list(posts[-1]))
        elif not mutate_secret and not nonempty:
            self.assertIn('ready',records[-1])
        return transport

    def test_exact_complete_target_execution(self):self.execute()
    def test_uncertain_post_is_not_reissued_or_marked_ready(self):self.execute(fail_at=3)
    def test_changed_tls_secret_aborts_before_later_posts(self):self.execute(mutate_secret=True)
    def test_unexpected_queue_data_does_not_get_waited_away(self):self.execute(nonempty=True)


if __name__=='__main__':unittest.main()
