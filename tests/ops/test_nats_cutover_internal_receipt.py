import copy,unittest,uuid
from dataclasses import asdict
from scripts.vps import nats_cutover_internal_receipt as r,nats_cutover_journal as j,nats_cutover_resume_plan as p,nats_quiesce as q
from tests.ops.test_nats_cutover_locked_auth import fresh_fixture

class InternalReceiptTests(unittest.TestCase):
    def fixture(self):
        x,_,_,_,fresh,_=fresh_fixture();journal=x['journal'].advance('ha_clients_staged','d'*64);cp=dict(journal.evidence)['applications_quiesced']
        rpc=[[name,str(uuid.UUID(int=700+i)),'1'] for i,name in enumerate(('rpc-auth','rpc-chat','rpc-calls','rpc-media'))];provider=[str(uuid.UUID(int=710)),'1','b'*64]
        header={'journal':j.digest(journal.encode()),'checkpoint':cp,'target_intent':'e'*64,'auth_intent':'f'*64,'fresh_empty':asdict(fresh),'rpc':rpc,'provider':provider,'order':list(p.ORDER)}
        rows=[header];states=[];originals={x.name:x for x in journal.identity.deployments}
        for i,name in enumerate(p.ORDER):
            orig=originals[name];pods=[{'name':name+'-new-'+str(n),'uid':str(uuid.UUID(int=800+i*100+n))} for n in range(orig.replicas)]
            rows.extend([{'attempt':name,'request':'a'*64},{'done':name,'uid':orig.uid,'pods':pods}]);states.append({'namespace':q.NAMESPACE,'name':name,'uid':orig.uid,'replicas':orig.replicas,'pods':pods,'ready':True})
        states.append({'namespace':q.NAMESPACE,'name':'gateway','uid':originals['gateway'].uid,'replicas':0,'pods':[],'ready':True})
        final={'journal':header['journal'],'checkpoint':cp,'resumed':list(p.ORDER),'gateway_zero':True,'states':states,'provider_verified':False};rows.append({'internal_ready':j.digest(r.locked.canonical(final)),**final})
        args={'journal':journal,'checkpoint_sha256':cp,'target_intent_sha256':'e'*64,'auth_intent_sha256':'f'*64,'original_ready':x['target_ready_receipt']}
        return rows,args
    def enc(self,rows):return b''.join(r.locked.canonical(x)+b'\n' for x in rows)
    def test_exact_complete_receipt(self):
        rows,args=self.fixture();raw=self.enc(rows);out=r.parse(raw,**args);self.assertEqual(out.sha256,rows[-1]['internal_ready']);self.assertEqual(out.intent_sha256,j.digest(raw));self.assertEqual(len(out.states),5);self.assertEqual(next(x for x in out.states if x.name=='gateway').replicas,0)
    def test_tamper_incomplete_or_false_provider_rejected(self):
        rows,args=self.fixture()
        for mutate in (lambda x:x.pop(),lambda x:x[1].update(attempt='gateway'),lambda x:x[2].update(uid=str(uuid.UUID(int=99))),lambda x:x[0].update(checkpoint='0'*64),lambda x:x[-1].update(provider_verified=True),lambda x:x[-1]['states'][0].update(replicas=0)):
            bad=copy.deepcopy(rows);mutate(bad)
            with self.assertRaises((q.QuiesceError,ValueError)):r.parse(self.enc(bad),**args)

if __name__=='__main__':unittest.main()
