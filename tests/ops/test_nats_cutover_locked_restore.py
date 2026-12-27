"""Draft proof and reviewed source-only restore request checks; no live IO."""
import copy,unittest,uuid
from dataclasses import asdict,replace
from pathlib import Path
from unittest.mock import patch
from scripts.vps import nats_cutover_locked_restore as restore,nats_cutover_journal as j,nats_cutover_operations as op,nats_quiesce as q
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture


class SourceRestoreProof(unittest.TestCase):
    def fixture(self):
        x,_,_,_,fresh,current=fresh_fixture();prior=x['journal'].advance('ha_clients_staged','d'*64)
        # The older inventory fixture uses descriptive controller IDs. The
        # persisted K3s receipts use real UUIDs; bind both observations to them.
        ids={pod[0]:str(uuid.UUID(int=301+n)) for n,pod in enumerate(fresh.brokers)}
        def uuid_controllers(receipt):
            return replace(receipt,brokers=tuple((*row[:3],ids[row[0]],*row[4:]) for row in receipt.brokers))
        fresh=uuid_controllers(fresh);x['target_ready_receipt']=uuid_controllers(x['target_ready_receipt'])
        retained=[asdict(c) for c in current.active]
        header={'journal':j.digest(prior.encode()),'target_intent':'e'*64,'auth_intent':'f'*64,'empty_target':asdict(fresh),'retained':retained}
        pending=prior.advance('rollback_pending',j.digest(restore.locked.canonical(header)))
        _,_,_,target_plan=restore._plan(pending,x['cnpg_marker_raw'],x['profile'],x['data'],x['source'],x['target'],x['jobs'])
        created={key:str(uuid.UUID(int=101+n)) for n,key in enumerate(target_plan)}
        for pod in fresh.brokers:created[('StatefulSet',pod[0].removesuffix('-0'),q.NAMESPACE)]=pod[3]
        auth_uid=next(d.uid for d in prior.identity.deployments if d.name=='auth')
        attempts=['restore-auth-source-spec',*(['scale',name] for name in restore.storage.HA.statefulsets),*(['delete',*key] for key in reversed(tuple(target_plan)))]
        records=[header]
        for n,action in enumerate(attempts):
            uid=auth_uid if n==0 else created[('StatefulSet',action[1],q.NAMESPACE)] if n<4 else created[tuple(action[1:])]
            records.extend([{'attempt':action,'request':'a'*64},{'done':action,'uid':uid}])
        records.append({'target_removed':j.digest(restore.locked.canonical({'journal':j.digest(pending.encode()),'original':asdict(op._original(pending)),'retained':retained}))})
        return x,pending,records,current.active,target_plan,created,auth_uid

    def test_exact_complete_teardown_required(self):
        x,pending,records,retained,target_plan,created,auth_uid=self.fixture()
        for mutate in (None,lambda r:r.pop(),lambda r:r[4].update(uid='wrong'),lambda r:r[5].update(attempt=['scale','nats']),lambda r:r[4].update(uid=str(uuid.UUID(int=777))),lambda r:r[10].update(uid=str(uuid.UUID(int=778))),lambda r:r[-1].update(target_removed='0'*64),lambda r:r[0]['retained'].pop()):
            observed=copy.deepcopy(records)
            if mutate:mutate(observed)
            raw=b''.join(restore.locked.canonical(r)+b'\n' for r in observed)
            with patch.object(restore.entry,'secure_read',return_value=raw),patch.object(restore.auth,'_target_intent',return_value=('e'*64,created,x['target_ready_receipt'],())),patch.object(restore.reverse,'_auth_receipt',return_value=('f'*64,{'auth_uid':auth_uid})):
                if mutate:
                    with self.assertRaises(q.QuiesceError):restore._removed_proof(Path('/not-real'),pending,target_plan)
                else:self.assertEqual(restore._removed_proof(Path('/not-real'),pending,target_plan),(j.digest(raw),retained))

    def test_exact_recreate_plan_has_four_source_resources_only(self):
        x,pending,_,_,_,_,_=self.fixture()
        old,cm,plan,_=restore._plan(pending,x['cnpg_marker_raw'],x['profile'],x['data'],x['source'],x['target'],x['jobs'])
        self.assertEqual(len(plan),4);self.assertEqual(set(plan),restore.render.REMOVE|{restore.render.NATS})
        self.assertNotIn(cm,plan);self.assertTrue(all(req.method=='POST' and req.body==old[key] for key,req in plan.items()))
        key=restore.render.NATS;req=plan[key]
        with patch.object(restore.RestoreTransport,'_cluster'),patch.object(restore.k,'bounded_output') as run:
            t=restore.RestoreTransport(x['cluster_uid']);run.return_value=b'{}'
            t.post_source(req,dry=True,timeout=10)
            self.assertTrue(any('dryRun=All' in arg for arg in run.call_args.args[0]))
            run.reset_mock()
            with self.assertRaises(q.QuiesceError):t.post_source(replace(req,body={**req.body,'metadata':{'name':'foreign','namespace':q.NAMESPACE}}),dry=False,timeout=10)
            run.assert_not_called()


if __name__=='__main__':unittest.main()
