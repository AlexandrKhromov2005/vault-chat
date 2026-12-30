import datetime,json,unittest
from unittest.mock import patch
from scripts.vps import nats_quiesce as q,nats_quiesce_read as r,nats_quiesce_inventory as inv
from tests.ops.test_nats_quiesce_stop import make_target,make_identity,make_cri_document,STOP_AT
from tests.ops.test_nats_quiesce_evidence import chat_metrics_text,auth_metrics_text,chat_values,auth_values,receipt_text
from tests.ops.test_nats_quiesce_app_receipts import receipt as app_receipt
from tests.ops.test_nats_ha_migration import raw_payload
from scripts.vps.nats_quiesce_backend import Backend

class Clock:
    def __init__(self):self.current=STOP_AT;self.m=100.0
    def now(self):return self.current
    def monotonic(self):return self.m
    def sleep(self,sec):self.current+=datetime.timedelta(seconds=sec);self.m+=sec

class Watch:
    def __init__(self,owner,ident):self.owner=owner;self.ident=ident;self.closed=False
    def finish(self,*,timeout):
        name=self.ident.deployment_name;stamp=self.owner.stopped[name]+datetime.timedelta(milliseconds=500)
        if name=='chat':return [receipt_text(time=stamp.isoformat(),dropped_total=0,events_failed_total=0,event_encoding_failures_total=0,signals_stored_total=0,signals_lost_total=0,signal_encoding_failures_total=0)]
        x=app_receipt(name);x['time']=stamp.isoformat();return [json.dumps(x)]
    def close(self):self.closed=True

class ExitWatch:
    def __init__(self,owner,ident):self.owner=owner;self.ident=ident;self.closed=False
    def finish(self,*,timeout):return self.owner.wait_cri_exit(self.ident,timeout=timeout)
    def close(self):self.closed=True

class Transport:
    def __init__(self,clock):
        self.clock=clock; self.states={};self.containers={};self.versions={};self.serial=0;self.stopped={};self.patches=[];self.watches=[];self.unclean=None;self.provider=True
        for name in q.FIXED_DEPLOYMENTS:
            t=make_target(name);self.states[name]=q.DeploymentState(q.NAMESPACE,name,t.uid,t.replicas,t.original_pods,True);self.versions[name]=1;self.containers[name]=self.ids(t)
    def ids(self,t):
        out=[]
        for p in t.original_pods:
            self.serial+=1;out.append(make_identity(deployment_name=t.name,deployment_uid=t.uid,pod_name=p.name,pod_uid=p.uid,container_name=t.name,container_id='containerd://'+f'{self.serial:064x}'))
        return out
    def snap(self,*args,**kwargs):
        return r.ReadInventory(inv.InventorySnapshot(tuple(self.states.values()),tuple(x for group in self.containers.values() for x in group)),tuple(r.DeploymentVersion(name,s.uid,str(self.versions[name]),s.replicas) for name,s in self.states.items()))
    def read_metrics(self,identity,*,timeout):
        if identity.deployment_name=='chat':return chat_metrics_text(values={k:0 for k in chat_values()})
        values={**r._HEALTH_BOOLS,**{k:self.clock.now().timestamp()-1 for k in r._HEALTH_TIMES}}
        if not self.provider:values['vault_push_provider_ready']=0
        return auth_metrics_text(values={k:0 for k in auth_values()})+''.join(f'# TYPE {k} gauge\n{k} {v}\n' for k,v in values.items())
    def watch_receipt(self,ident,*,timeout):
        w=Watch(self,ident);self.watches.append(w);return w
    def scale_patch(self,namespace,name,ops,*,timeout):
        s=self.states[name];assert ops[0]['value']==s.uid and ops[1]['value']==str(self.versions[name]) and ops[2]['value']==s.replicas
        n=ops[3]['value'];self.patches.append((name,n));self.versions[name]+=1
        if n==0:
            self.stopped[name]=self.clock.now();self.states[name]=q.DeploymentState(q.NAMESPACE,name,s.uid,0,(),True); self.containers[name]=[];self.clock.sleep(1)
        else:
            pods=tuple(q.PodIdentity(f'{name}-new-{i}',f'uid-{name}-new-{i}') for i in range(n));self.states[name]=q.DeploymentState(q.NAMESPACE,name,s.uid,n,pods,True);self.containers[name]=self.ids(q.DeploymentTarget(q.NAMESPACE,name,s.uid,n,pods))
    def watch_exit(self,ident,*,timeout):
        w=ExitWatch(self,ident);self.watches.append(w);return w
    def wait_cri_exit(self,identity,*,timeout):
        name=identity.deployment_name;stamp=self.stopped[name]+datetime.timedelta(seconds=1);doc=make_cri_document(identity,finishedAt=stamp.isoformat().replace('+00:00','Z'))
        if self.unclean==name:doc['status'].update(exitCode=255,reason='Unknown')
        return json.dumps(doc)
    def observe(self,transport,topology,*,timeout,monotonic,now):
        data=raw_payload();data['now']=now().isoformat().replace('+00:00','Z');return q.NatsObservation(True,topology,now(),{'nats-0':json.dumps(data)})

class Tests(unittest.TestCase):
    def setUp(self):
        self.clock=Clock();self.t=Transport(self.clock);self.b=Backend(self.t,monotonic=self.clock.monotonic,now=self.clock.now,sleep=self.clock.sleep)
        for name,value in [('read.collect_inventory',self.t.snap),('broker.observe',self.t.observe)]:
            patcher=patch('scripts.vps.nats_quiesce_backend.'+name,side_effect=value);patcher.start();self.addCleanup(patcher.stop)
    def test_exact_full_quiesce_and_resume(self):
        h=q.quiesce(self.b,topology='standalone',timeout=90,clock=self.clock)
        self.assertEqual(h.stopped_names,q.STOP_ORDER);self.assertEqual(self.t.patches,[(x,0) for x in q.STOP_ORDER]);self.assertEqual(0,self.b.chat_final.chat_event_queue_pending)
        result=h.resume(self.b,timeout=90,clock=self.clock);self.assertEqual(result.resumed,tuple(reversed(q.STOP_ORDER)));self.assertTrue(all(w.closed for w in self.t.watches))
    def test_unclean_exit_rolls_back(self):
        self.t.unclean='media'
        with self.assertRaises(q.QuiesceError) as caught:q.quiesce(self.b,topology='standalone',timeout=90,clock=self.clock)
        self.assertEqual(caught.exception.code,'forced_exit');self.assertEqual(self.t.states['media'].replicas,1);self.assertEqual(self.t.states['gateway'].replicas,3);self.assertTrue(all(w.closed for w in self.t.watches))
    def test_provider_not_ready_does_not_scale(self):
        self.t.provider=False
        with self.assertRaises(q.QuiesceError):q.quiesce(self.b,topology='standalone',timeout=90,clock=self.clock)
        self.assertEqual(self.t.patches,[])


    def test_idle_provider_after_graceful_stops_is_unknown_but_bound_to_preflight(self):
        from scripts.vps import nats_quiesce_auth_preflight as final
        accepted=self.clock.now()-datetime.timedelta(seconds=1)
        original_read=self.t.read_metrics;original_scale=self.t.scale_patch
        state={'failed':False}
        def metrics(identity,*,timeout):
            if identity.deployment_name=='chat':return original_read(identity,timeout=timeout)
            values={**r._HEALTH_BOOLS,**{k:self.clock.now().timestamp()-1 for k in r._HEALTH_TIMES}}
            values['vault_push_provider_last_success_timestamp_seconds']=accepted.timestamp()
            if (self.clock.now()-accepted).total_seconds()>30:
                values.update(vault_push_provider_ready=0,vault_push_provider_fresh=0,vault_push_provider_unknown=1)
            if state['failed']:
                values.update(vault_push_provider_ready=0,vault_push_provider_fresh=1,vault_push_provider_unknown=0,
                              vault_push_provider_last_success_timestamp_seconds=0)
            return auth_metrics_text(values={k:0 for k in auth_values()})+''.join(f'# TYPE {k} gauge\n{k} {v}\n' for k,v in values.items())
        def slow_scale(namespace,name,ops,*,timeout):
            original_scale(namespace,name,ops,timeout=timeout)
            if ops[3]['value']==0:self.clock.sleep(9)
        self.t.read_metrics=metrics;self.t.scale_patch=slow_scale
        h=q.quiesce(self.b,topology='standalone',timeout=120,clock=self.clock)
        self.assertEqual(h.evidence.provider_preflight.last_success,accepted)
        proof=final.prepare(self.b,h,timeout=90,clock=self.clock)
        self.assertIsNone(proof.provider_ready)
        self.assertEqual(proof.provider_last_success,accepted)
        # An ordinary readiness query cannot use a past provider acceptance.
        with self.assertRaises(q.QuiesceError):self.b.consumer_health(q.NAMESPACE,timeout=20)
        state['failed']=True
        with self.assertRaises(q.QuiesceError):final.prepare(self.b,h,timeout=90,clock=self.clock)
        self.assertEqual(self.t.patches,[(x,0) for x in q.STOP_ORDER])

if __name__=='__main__':unittest.main()
