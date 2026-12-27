import copy
import fcntl
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from dataclasses import replace
from datetime import timedelta

from scripts.vps import (nats_cutover_gateway_plan as m, nats_cutover_provider_intent as intent,
                         nats_cutover_resume_plan as plan, nats_quiesce as q)
from tests.ops import test_nats_cutover_provider_intent as fixtures
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture
from tests.ops import test_nats_cutover_internal_receipt as internal


class GatewayPlanTests(unittest.TestCase):
    def fixture(self):
        args, after = fixtures.ProviderIntentTests().args()
        journal = args['journal']
        reviewed = {x.name: {'apiVersion':'apps/v1', 'kind':'Deployment',
                    'metadata':{'name':x.name, 'namespace':q.NAMESPACE},
                    'spec':{'replicas':0, 'template': {'fixture':x.name}}}
                    for x in journal.identity.deployments}
        defaults = {n:copy.deepcopy(o['spec']) for n,o in reviewed.items()}
        observed = copy.deepcopy(reviewed)
        for x in journal.identity.deployments:
            observed[x.name]['metadata'].update(uid=x.uid, resourceVersion='42')
            if x.name in plan.ORDER:
                observed[x.name]['spec']['replicas'] = x.replicas
        signal = args['challenge'].signal_id
        return dict(**args, after=after, puback_signal=signal,
                    persisted_intent=intent.intent(**args),
                    persisted_proof=intent.accepted(**args, after=after, puback_signal=signal),
                    current=replace(after, observed_at=after.observed_at+timedelta(seconds=1)),
                    now=after.observed_at+timedelta(seconds=2), expected_scope='synthetic-fixture',
                    reviewed=reviewed, defaults=defaults, observed=observed)

    def test_exact_cas_and_no_mutation(self):
        x = self.fixture()
        observed = copy.deepcopy(x['observed'])
        req = m.next_gateway_request(**x)
        old = next(d for d in x['journal'].identity.deployments if d.name=='gateway')
        self.assertEqual(req.path, plan.PATH+'gateway')
        self.assertEqual(req.body, [
            {'op':'test','path':'/metadata/uid','value':old.uid},
            {'op':'test','path':'/metadata/resourceVersion','value':'42'},
            {'op':'test','path':'/spec','value':x['defaults']['gateway']},
            {'op':'replace','path':'/spec/replicas','value':old.replicas}])
        self.assertEqual(x['observed'], observed)
        self.assertEqual(x['journal'].phase, 'ha_clients_staged')
        # A naturally aged provider may be unknown, never false/regressed;
        # the accepted timestamp and every other fresh capture field stay exact.
        self.assertEqual(m.next_gateway_request(**dict(x,current=replace(x['current'],provider_ready=None))),req)
        req.body[2]['value']['replicas'] = 999
        self.assertEqual(x['observed'], observed)

    def test_reject_synthetic_in_real_scope_tampered_receipt_and_stale(self):
        x = self.fixture()
        variants = [dict(expected_scope='approved-real-provider'),
                    dict(expected_scope=None),
                    dict(persisted_intent=x['persisted_intent']+b' '),
                    dict(persisted_proof=x['persisted_proof']+b' '),
                    dict(puback_signal='f'*64),
                    dict(now=x['now']+timedelta(seconds=31)),
                    dict(current=replace(x['current'], observed_at=x['before'].observed_at))]
        for delta in variants:
            with self.subTest(delta=list(delta)), self.assertRaises(q.QuiesceError):
                m.next_gateway_request(**dict(x,**delta))

    def test_reject_intervening_provider_queue_and_spec_drift(self):
        x = self.fixture(); cur=x['current']
        for changed in (replace(cur,sent=cur.sent+1), replace(cur,mark_count=0),
                        replace(cur,cursor=replace(cur.cursor,last=cur.cursor.last+1)),
                        replace(cur,auth=replace(cur.auth,restart_count=1)),
                        replace(cur,provider_success=None),replace(cur,provider_ready=False)):
            with self.assertRaises(q.QuiesceError):
                m.next_gateway_request(**dict(x,current=changed))
        for name in ('gateway','auth','chat'):
            live=copy.deepcopy(x['observed']);live[name]['spec']['replicas']+=1
            with self.assertRaises(q.QuiesceError):
                m.next_gateway_request(**dict(x,observed=live))


    @unittest.skipUnless(os.geteuid()==0, 'root-private evidence test')
    def test_locked_proof_is_actual_private_file_and_lock(self):
        x=self.fixture(); rows,_=internal.InternalReceiptTests().fixture(); source,*_=fresh_fixture()
        journal=x['journal']; receipt=x['receipt']
        with TemporaryDirectory() as path:
            root=Path(path)
            for name,data in (('.env.cnpg',source['cnpg_marker_raw']),
                ('DEPLOYED_COMMIT',(journal.identity.deployed_commit+'\n').encode()),
                (m.j.JOURNAL_NAME,journal.encode()),
                (m.j.CLIENT_RESUME_INTENT_NAME,internal.InternalReceiptTests().enc(rows)),
                (m.j.PROVIDER_INTENT_NAME,x.pop('persisted_intent')),
                (m.j.PROVIDER_PROOF_NAME,x.pop('persisted_proof'))):
                f=root/name;f.write_bytes(data);f.chmod(0o600)
            fd=os.open(root/'.vps.lock',os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                self.assertEqual(m.locked_gateway_request(root=root,lock_fd=fd,**x).path,plan.PATH+'gateway')
                with self.assertRaises((q.QuiesceError,m.j.JournalError)):
                    m.locked_gateway_request(root=root,lock_fd=-1,**x)
                f=root/m.j.PROVIDER_PROOF_NAME;f.chmod(0o644)
                with self.assertRaises(q.QuiesceError):
                    m.locked_gateway_request(root=root,lock_fd=fd,**x)
                f.chmod(0o600);f.write_bytes(b'{}\n')
                with self.assertRaises(q.QuiesceError):
                    m.locked_gateway_request(root=root,lock_fd=fd,**x)
            finally:os.close(fd)


if __name__ == '__main__':
    unittest.main()
