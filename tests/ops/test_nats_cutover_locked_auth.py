"""Revalidation preserves the original durable target receipt and stops at Auth CAS."""
import copy
from dataclasses import asdict,replace
from datetime import datetime,timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch,Mock
import os,uuid

from scripts.vps import nats_cutover_locked_auth as auth, nats_cutover_operations as op
from scripts.vps import nats_cutover_target_ready as ready,nats_cutover_storage as storage
from scripts.vps import nats_quiesce as q,nats_cutover_journal as j
from tests.ops.test_nats_cutover_auth_stage import ready as ha_fixture
from tests.ops.test_nats_cutover_target_ready import NOW,observations


def fresh_fixture(*,changed_runtime=True):
    x=ha_fixture();jr=x['journal'];prev=ready._source_checkpoint(jr);raw={k:x[k] for k in ready.INVENTORY_KEYS}
    if changed_runtime:
        pods=json.loads(raw['pods']);pods['items'][0]['status']['containerStatuses'][0]['restartCount']+=1
        raw['pods']=json.dumps(pods)
    rounds=observations()
    for round_ in rounds:
        for endpoints in round_.values():
            for endpoint,value in list(endpoints.items()):
                body=json.loads(value);body['now']=(datetime.fromisoformat(body['now'])+timedelta(seconds=10)).isoformat().replace('+00:00','Z')
                endpoints[endpoint]=json.dumps(body)
    now=NOW+timedelta(seconds=10)
    fresh=ready.verify_target_ready(journal=prev,states_before=x['states'],states_after=x['states'],
        cluster_uid=x['cluster_uid'],deployed_commit=x['deployed_commit'],cnpg_marker_raw=x['cnpg_marker_raw'],
        before=raw,after=raw,rounds=rounds,observed_at=now)
    current=storage.verify('ha',original=op._original(jr),**raw)
    return x,raw,rounds,now,fresh,current


class Revalidation(unittest.TestCase):
    def test_explicit_revalidation_allows_runtime_restart_only(self):
        x,raw,_,now,fresh,current=fresh_fixture()
        with self.assertRaises(q.QuiesceError):
            ready.require_staging_receipt(x['journal'],x['target_ready_receipt'],current,now)
        ready.require_revalidated_staging_receipt(x['journal'],x['target_ready_receipt'],fresh,current,now)
        changed={**x,**raw,'observed_at':now,'revalidated_receipt':fresh}
        request=op.stage_auth_ha_client_request(**changed)
        self.assertEqual(request.body[-1]['value'],{'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'})
        self.assertEqual(x['journal'].evidence[-1][1],x['target_ready_receipt'].sha256())

    def test_durable_service_controller_peer_or_disk_change_rejected(self):
        x,_,_,now,fresh,current=fresh_fixture()
        for index in (2,3,7,8,9,10):
            rows=list(fresh.brokers);row=list(rows[0]);row[index]='changed';rows[0]=tuple(row)
            with self.subTest(index=index),self.assertRaises(q.QuiesceError):
                ready.require_revalidated_staging_receipt(x['journal'],x['target_ready_receipt'],replace(fresh,brokers=tuple(rows)),current,now)
        with self.assertRaises(q.QuiesceError):
            ready.require_revalidated_staging_receipt(x['journal'],x['target_ready_receipt'],
                    replace(fresh,services=(('wrong','wrong'),)),current,now)
        with self.assertRaises(q.QuiesceError):
            ready.require_revalidated_staging_receipt(x['journal'],replace(x['target_ready_receipt'],leader='nats-ha-a-0'),fresh,current,now)
        with self.assertRaises(q.QuiesceError):
            ready.require_revalidated_staging_receipt(x['journal'],x['target_ready_receipt'],fresh,current,now+timedelta(seconds=31))


class IntentTests(unittest.TestCase):
    def make(self):
        x=ha_fixture();journal=x['journal']
        plan=op._reviewed_combined_plan(journal.identity,cluster_uid=x['cluster_uid'],deployed_commit=x['deployed_commit'],
                       cnpg_marker_raw=x['cnpg_marker_raw'],profile=x['profile'],data=x['data'],source=x['source'],target=x['target'],jobs=x['jobs'])
        planned=auth._planned(auth.render.objects(plan['app']['items']))
        uid=str(uuid.UUID(int=900))
        records=[{'journal':j.digest(ready._source_checkpoint(journal).encode()),
                  'old_policy_uid':uid,'requests':[j.digest(auth.locked.canonical(asdict(r))) for r in planned.values()],
                  'tls_secret_identities':[['name',str(uuid.UUID(int=10+i)),'1'] for i in range(4)]},
                 {'attempt':'remove-old-policy','request':'f'*64},{'done':'remove-old-policy','uid':uid}]
        for i,(key,req) in enumerate(planned.items()):
            records.extend([{'attempt':list(key),'request':j.digest(auth.locked.canonical(asdict(req)))},
                            {'done':list(key),'uid':str(uuid.UUID(int=100+i))}])
        receipt=x['target_ready_receipt'];records.append({'ready':receipt.sha256(),'receipt':asdict(receipt)})
        return journal,planned,records

    def test_exact_intent_and_refuse_partial(self):
        jr,planned,records=self.make()
        for mutator in (None,lambda x:x.pop(),lambda x:x[4].update(uid='wrong'),
                        lambda x:x[-1]['receipt'].update(leader='wrong')):
            rr=copy.deepcopy(records)
            if mutator:mutator(rr)
            raw=b''.join(auth.locked.canonical(r)+b'\n' for r in rr)
            with patch.object(auth.entry,'secure_read',return_value=raw):
                if mutator:
                    with self.assertRaises(q.QuiesceError):auth._target_intent(Path('/not-real'),jr,planned)
                else:
                    digest,created,receipt,tls=auth._target_intent(Path('/not-real'),jr,planned)
                    self.assertEqual(digest,j.digest(raw));self.assertEqual(len(created),10)
                    self.assertEqual(receipt.sha256(),jr.evidence[-1][1])

    def test_auth_transport_dry_run_and_patch_only(self):
        x=ha_fixture();req=op.stage_auth_ha_client_request(**x)
        with patch.object(auth.AuthTransport,'_cluster'),patch.object(auth.k,'bounded_output') as run:
            t=auth.AuthTransport(x['cluster_uid']);run.return_value=json.dumps(x['observed']).encode()
            t.patch_auth(req,timeout=10)
            self.assertEqual(run.call_args.args[0][2:7],['-n','vault-chat','patch','deployment','auth'])
            run.reset_mock()
            with self.assertRaises(q.QuiesceError):
                t.patch_auth(replace(req,path='/apis/apps/v1/namespaces/vault-chat/deployments/chat'),timeout=10)
            run.assert_not_called()


class Execution(unittest.TestCase):
    def execute(self,lost=False):
        x,raw,rounds,now,fresh,current=fresh_fixture()
        jr=x['journal'];original=x['target_ready_receipt']
        material={'rpc-nats':{'ca.pem':b'fixture-root'}}
        rpc={'ca.pem':b'fixture-root'}
        secret_ids=(('rpc-nats','uid','1'),);created={};planned=auth._planned(auth.render.objects(
            op._reviewed_combined_plan(jr.identity,cluster_uid=x['cluster_uid'],deployed_commit=x['deployed_commit'],
                cnpg_marker_raw=x['cnpg_marker_raw'],profile=x['profile'],data=x['data'],source=x['source'],target=x['target'],jobs=x['jobs'])['app']['items']))
        t=Mock();t.dryrun_declared.side_effect=lambda body,**kw:copy.deepcopy(body)
        before=x['observed'];after=copy.deepcopy(before);auth.render.env(after).append({'name':'AUTH_PUSH_NATS_REPLICAS','value':'3'})
        t.auth.side_effect=[before,after]
        if lost:t.patch_auth.side_effect=q.QuiesceError('uncertain response',code='transport_failed')
        else:t.patch_auth.return_value=after
        counter=iter(range(27))
        t.monitor.side_effect=lambda identity,endpoint,**kw:rounds[next(counter)//9][identity.pod][endpoint]
        with tempfile.TemporaryFile() as output:
            fd=os.dup(output.fileno())
            with patch.object(auth.locked,'_guard'),patch.object(auth.os.path,'lexists',return_value=False),patch.object(auth.entry,'secure_read',return_value=x['cnpg_marker_raw']),patch.object(auth,'_target_intent',return_value=('f'*64,created,original,secret_ids)),patch.object(auth,'AuthTransport',return_value=t),patch.object(auth.target,'_tls_material',return_value=material),patch.object(auth.target,'_rpc_material',return_value=rpc),patch.object(auth.target,'_secret_receipt',return_value=secret_ids),patch.object(auth,'_auth_secret',return_value=('authuid','2')),patch.object(auth,'_actual',return_value=(x['states'],raw,current)),patch.object(auth,'_intent_open',return_value=fd),patch.object(auth.j,'write_at') as write,patch.object(auth.time,'sleep'),patch.object(auth,'datetime') as clock:
                clock.now.return_value=now
                args={key:x[key] for key in ('profile','data','source','jobs')}
                if lost:
                    with self.assertRaises(q.QuiesceError):auth.run_auth_stage(root=Path('/not-real'),lock_fd=8,expected=jr,target_render=x['target'],**args)
                    write.assert_not_called()
                else:
                    result=auth.run_auth_stage(root=Path('/not-real'),lock_fd=8,expected=jr,target_render=x['target'],**args)
                    self.assertEqual(result.phase,'ha_clients_staged');write.assert_called_once()
            output.seek(0)
            if not lost:
                self.assertIn('auth_spec',json.loads(output.read()))
        t.patch_auth.assert_called_once()
        self.assertEqual(t.patch_auth.call_args.args[0].body[-1]['value']['value'],'3')

    def test_revalidate_and_stage_without_starting_apps(self):self.execute()
    def test_ambiguous_patch_not_resent_or_committed(self):self.execute(lost=True)


if __name__=='__main__':unittest.main()
