from dataclasses import asdict
from datetime import timedelta
import copy,json,socket,threading,unittest
from unittest.mock import patch
from scripts.vps import nats_backup_idle_abort_channel as ch
from tests.ops.test_nats_backup_idle_abort_edge_store import Tests as EdgeTests
from tests.ops.test_nats_backup_idle_abort_store import PhaseThreeTests
from tests.ops.test_nats_backup_idle_abort_media import Tests as MediaTests
from tests.ops.test_nats_backup_idle_observer import Tests as ObserverTests
from tests.ops.test_nats_cutover_edge_fence import uid

class SSH:
    user='root'
    def __init__(self,parent):self.p=parent;self.replicas=0;self.rv='19';self.ready=True;self.uid=parent.intent.edge_uid;self.cluster_uid=parent.intent.cluster_uid;self.spec_change={};self.services=copy.deepcopy(parent.f.s.services);self.fail_reads=0;self.attempts=0;self.generation=2;self.pod_uid=uid(9400);self.pod_ready=True;self.partial=False
    def command(self,args):return args
    def bounded(self,args,*,timeout,limit):
        assert 0<timeout<=12 and limit==2*1024*1024
        if args[:4]==['k3s','kubectl','get','namespace']:
            self.attempts+=1
            if self.fail_reads:self.fail_reads-=1;raise ch.q.QuiesceError('fixture read failed',code='transport_failed')
            return json.dumps({'apiVersion':'v1','kind':'Namespace','metadata':{'name':'kube-system','uid':self.cluster_uid,'resourceVersion':'5'}}).encode()
        if args==['k3s','kubectl','get','services','-A','-o','json']:return json.dumps(self.services).encode()
        if args==['k3s','kubectl','-n',ch.edge.edge.EDGE,'get','deployments,pods','-o','json']:
            dep=json.loads(self.read(['k3s','kubectl','-n',ch.edge.edge.EDGE,'get','deployment','haproxy','-o','json']))
            pods=[{'apiVersion':'v1','kind':'Pod','metadata':{'name':'haproxy-fixture','namespace':ch.edge.edge.EDGE,'uid':self.pod_uid,'resourceVersion':'44','labels':{'app':'haproxy'}},'status':{'phase':'Running','conditions':[{'type':'Ready','status':'True' if self.pod_ready else 'False'}]}}] if self.replicas else []
            return json.dumps({'apiVersion':'v1','kind':'List','metadata':{'continue':'page2'} if self.partial else {},'items':[dep,*pods]}).encode()

        return self.read(args).encode()
    def read(self,args):
        if args[:4]==['k3s','kubectl','get','namespace']:return self.cluster_uid
        assert args==['k3s','kubectl','-n',ch.edge.edge.EDGE,'get','deployment','haproxy','-o','json']
        return json.dumps({'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':'haproxy','namespace':ch.edge.edge.EDGE,'uid':self.uid,'resourceVersion':self.rv,'generation':self.generation},
            'spec':dict(self.p.baseline.spec(),replicas=self.replicas,**self.spec_change),'status':{'observedGeneration':self.generation if self.ready else self.generation-1,**{key:self.replicas if self.ready else 0 for key in ('replicas','readyReplicas','availableReplicas','updatedReplicas')}}})

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):ObserverTests.setUpClass()
    @classmethod
    def tearDownClass(cls):ObserverTests.tearDownClass()
    def setUp(self):
        f=EdgeTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;ob=ObserverTests();ob.setUp();self.addCleanup(ob.doCleanups);self.ob=ob.observer
        self.ob._probe.probe_id=f.store.pin.probe_id;self.ob._probe.challenge=ch.edge.real.Challenge(**f.challenge);self.ob._probe._prepared=self.ob._probe._fenced=True
        a,b=socket.socketpair();self.addCleanup(a.close);self.addCleanup(b.close);self.client=ch.Client(ch.rpc.Channel(a.fileno(),a.fileno()),session='f'*64,probe_id=f.store.pin.probe_id)
        self.ssh=SSH(f);bounded=patch.object(ch.k,'bounded_output',side_effect=self.ssh.bounded);bounded.start();self.addCleanup(bounded.stop);pt=patch.object(ch.observer.transport,'PinnedSsh',SSH);pt.start();self.addCleanup(pt.stop)
        self.server=ch.Server(ch.rpc.Channel(b.fileno(),b.fileno()),session='f'*64,pin=f.pin,probe=self.ob,credentials=ob.f.credentials,evidence=f.store,ssh=self.ssh,initial_negative=f.negative())
        pt=patch.object(self.ob,'observe_fence',side_effect=f.negative);pt.start();self.addCleanup(pt.stop)
    def call(self,fn):
        errors=[]
        def serve():
            try:self.server.serve_one()
            except BaseException as e:errors.append(e)
        t=threading.Thread(target=serve);t.start()
        try:return fn()
        finally:t.join(5);self.assertFalse(t.is_alive());self.assertEqual(errors,[])
    def attempts(self,rv='19'):
        f=self.f;rows=f.reads()
        with patch.object(ch.observer,'read_gateway',side_effect=rows):
            actual=[self.call(lambda pod=ch.q.PodIdentity(n,u):self.client.direct_reader(pod)) for n,u in f.pods]
        d=f.store.digests;raw=f.f.doc(ch.store.EDGE_ATTEMPT,recovery_sha256=d[ch.store.RECOVERED],phase_sha256=f.pin.phase_sha256,fence_sha256=dict(f.pin.original.prefix)[ch.store.store.KINDS[3]],challenge_sha256=ch.j.digest(ch.private._canonical(f.challenge)),direct_reads=[asdict(x) for x in actual],request=asdict(ch.edge.real._request(f.intent.edge_uid,rv,dict(f.baseline.spec(),replicas=0),1)),backup_authenticated=False)
        return self.call(lambda:self.client.retain(raw))
    def open(self):self.ssh.replicas=1;self.ssh.rv='20'
    def test_exact_pinned_source_cas_and_public_receipt(self):
        f=self.f;attempt=self.attempts();self.open()
        outside=f.outside()
        with patch.object(self.ob,'confirm_external',return_value=outside):self.assertEqual(self.call(lambda:self.client.outside_read(tuple(u for _,u in f.pods))),outside)
        d=f.store.digests;raw=f.f.doc(ch.store.EDGE_REOPENED,attempt_sha256=attempt,recovery_sha256=d[ch.store.RECOVERED],phase_sha256=f.pin.phase_sha256,edge_uid=f.intent.edge_uid,edge_rv='20',outside=asdict(outside),backup_authenticated=False,edge_reopened=True)
        h=self.call(lambda:self.client.retain(raw));result=ch.reopen.Reopened(h,d[ch.store.RECOVERED],f.pin.phase_sha256);self.call(lambda:self.client.finish(result));self.assertTrue(self.server.finished);self.assertEqual(self.server.terminal,asdict(result))
    def _confirmed_public(self):
        attempt=self.attempts();self.open();return attempt,self._fresh_public()
    def _fresh_public(self):
        f=self.f;outside=f.outside()
        with patch.object(self.ob,'confirm_external',return_value=outside):self.assertEqual(self.call(lambda:self.client.outside_read(tuple(u for _,u in f.pods))),outside)
        return outside
    def _reopened_receipt(self,attempt,outside):
        f=self.f;d=f.store.digests;return f.f.doc(ch.store.EDGE_REOPENED,attempt_sha256=attempt,recovery_sha256=d[ch.store.RECOVERED],phase_sha256=f.pin.phase_sha256,edge_uid=f.intent.edge_uid,edge_rv=self.ssh.rv,outside=asdict(outside),backup_authenticated=False,edge_reopened=True)
    def test_status_only_rv_change_keeps_positive_identity(self):
        attempt,outside=self._confirmed_public();self.ssh.rv='22'
        self.call(lambda:self.client.retain(self._reopened_receipt(attempt,outside)))
        self.assertIn(ch.store.EDGE_REOPENED,self.f.store.digests)
    def test_generation_reverted_spec_or_replaced_pod_needs_new_positive(self):
        attempt,outside=self._confirmed_public();self.ssh.rv='22';self.ssh.generation=4
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(self._reopened_receipt(attempt,outside)))
        self.assertNotIn(ch.store.EDGE_REOPENED,self.f.store.digests);outside=self._fresh_public();self.ssh.pod_uid=uid(9401);self.ssh.rv='23'
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(self._reopened_receipt(attempt,outside)))
        self.assertNotIn(ch.store.EDGE_REOPENED,self.f.store.digests);outside=self._fresh_public()
        self.call(lambda:self.client.retain(self._reopened_receipt(attempt,outside)))
    def test_actual_unready_or_partial_pod_list_cannot_bind_positive_receipt(self):
        attempt,outside=self._confirmed_public()
        for field in ('pod_ready','partial'):
            old=getattr(self.ssh,field);setattr(self.ssh,field,not old)
            with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(self._reopened_receipt(attempt,outside)))
            self.assertNotIn(ch.store.EDGE_REOPENED,self.f.store.digests);setattr(self.ssh,field,old)
    def test_failed_later_public_read_cannot_reuse_previous_observation(self):
        attempt,outside=self._confirmed_public()
        with patch.object(self.ob,'confirm_external',side_effect=OSError('fixture TLS unavailable')):
            with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.outside_read(tuple(u for _,u in self.f.pods)))
        self.assertIsNone(self.server.outside_identity);self.assertIsNone(self.server.outside)
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(self._reopened_receipt(attempt,outside)))
    def test_public_identity_change_during_durable_receipt_never_acks(self):
        attempt,outside=self._confirmed_public();actual=self.f.store.retain
        def retain(*args,**kw):
            value=actual(*args,**kw);self.ssh.pod_uid=uid(9401);return value
        with patch.object(self.f.store,'retain',side_effect=retain),self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):
            self.call(lambda:self.client.retain(self._reopened_receipt(attempt,outside)))
        self.assertIn(ch.store.EDGE_REOPENED,self.f.store.digests);self.assertFalse(self.server.finished)

    def test_refused_durable_receipt_never_finishes_even_after_same_pod_recovers(self):
        attempt,outside=self._confirmed_public();actual=self.f.store.retain
        def retain(*args,**kw):
            value=actual(*args,**kw);self.ssh.pod_ready=False;return value
        with patch.object(self.f.store,'retain',side_effect=retain),self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):
            self.call(lambda:self.client.retain(self._reopened_receipt(attempt,outside)))
        self.assertIn(ch.store.EDGE_REOPENED,self.f.store.digests);self.assertIsNone(self.server.reopened_ack);self.ssh.pod_ready=True
        result=ch.reopen.Reopened(self.f.store.digests[ch.store.EDGE_REOPENED],self.f.store.digests[ch.store.RECOVERED],self.f.pin.phase_sha256)
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.finish(result))
        self.assertFalse(self.server.finished)
        # Failure to authorize finish must not prevent the exact retained stop.
        f=self.f;raw=f.f.doc(ch.store.CONTAIN_ATTEMPT,reopen_sha256=attempt,request=asdict(ch.edge.real._request(f.intent.edge_uid,'20',f.baseline.spec(),0)),backup_authenticated=False)
        stop=self.call(lambda:self.client.retain(raw));self.ssh.replicas=0;self.ssh.rv='21';negative=self.call(self.client.outside_observer)
        raw=f.f.doc(ch.store.CONTAINED,attempt_sha256=stop,outside=asdict(negative),backup_authenticated=False);self.call(lambda:self.client.retain(raw));self.assertTrue(f.store.failed)

    def test_terminal_still_requires_exact_confirmed_ready_pod(self):
        attempt,outside=self._confirmed_public();h=self.call(lambda:self.client.retain(self._reopened_receipt(attempt,outside)))
        result=ch.reopen.Reopened(h,self.f.store.digests[ch.store.RECOVERED],self.f.pin.phase_sha256);self.ssh.pod_uid=uid(9401)
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.finish(result))
        self.assertFalse(self.server.finished)
    def test_raw_outside_mismatch_already_rejected_by_store(self):
        attempt,outside=self._confirmed_public();fake=self.f.outside()
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(self._reopened_receipt(attempt,fake)))
        self.assertNotIn(ch.store.EDGE_REOPENED,self.f.store.digests)
    def test_positive_fence_diagnostic_not_negative_authorization(self):
        positive=ch.edge.real.m.OutsideFence(self.f.store.pin.probe_id,ch.private._now(),True)
        with patch.object(self.ob,'observe_fence',return_value=positive):
            self.assertEqual(self.call(self.client.outside_observer),positive)
            with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.attempts()
        self.assertNotIn(ch.store.EDGE_ATTEMPT,self.f.store.digests)

    def test_independent_remote_version_drift_and_forbidden_method(self):
        self.ssh.rv='30'
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.attempts()
        self.assertNotIn(ch.store.EDGE_ATTEMPT,self.f.store.digests)
        for method in ('baseline','offhost','accept'):
            with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.client.call(method,{})
    def test_actual_containment_fence_requires_exact_new_observation(self):
        f=self.f;h=self.attempts();self.open();raw=f.f.doc(ch.store.CONTAIN_ATTEMPT,reopen_sha256=h,request=asdict(ch.edge.real._request(f.intent.edge_uid,'20',f.baseline.spec(),0)),backup_authenticated=False)
        attempt=self.call(lambda:self.client.retain(raw));self.ssh.replicas=0;self.ssh.rv='21'
        negative=self.call(self.client.outside_observer);raw=f.f.doc(ch.store.CONTAINED,attempt_sha256=attempt,outside=asdict(negative),backup_authenticated=False)
        self.call(lambda:self.client.retain(raw));self.assertTrue(f.store.failed)
        with self.assertRaises(ch.store.q.QuiesceError):f.store.verify_reopened()
    def test_post_attempt_observer_negative_required_and_live_rv_may_advance(self):
        f=self.f;opened=self.attempts();old=f.negative();self.open();outside=f.outside()
        with patch.object(self.ob,'confirm_external',return_value=outside):self.call(lambda:self.client.outside_read(tuple(u for _,u in f.pods)))
        d=f.store.digests;raw=f.f.doc(ch.store.EDGE_REOPENED,attempt_sha256=opened,recovery_sha256=d[ch.store.RECOVERED],phase_sha256=f.pin.phase_sha256,edge_uid=f.intent.edge_uid,edge_rv='20',outside=asdict(outside),backup_authenticated=False,edge_reopened=True)
        self.call(lambda:self.client.retain(raw));self.ssh.rv='21'
        raw=f.f.doc(ch.store.CONTAIN_ATTEMPT,reopen_sha256=opened,request=asdict(ch.edge.real._request(f.intent.edge_uid,'20',f.baseline.spec(),0)),backup_authenticated=False)
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(raw))
        raw=f.f.doc(ch.store.CONTAIN_ATTEMPT,reopen_sha256=opened,request=asdict(ch.edge.real._request(f.intent.edge_uid,'21',f.baseline.spec(),0)),backup_authenticated=False)
        attempt=self.call(lambda:self.client.retain(raw));self.assertIsNone(self.server.last_negative);self.ssh.replicas=0;self.ssh.rv='22'
        raw=f.f.doc(ch.store.CONTAINED,attempt_sha256=attempt,outside=asdict(old),backup_authenticated=False)
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(raw))
        # Even a pre-attempt observation received on the later fence RPC must
        # not make the Store accept it; this synthetic transport returns old.
        with patch.object(self.ob,'observe_fence',return_value=old):self.call(self.client.outside_observer)
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(raw))
        self.assertNotIn(ch.store.CONTAINED,f.store.digests)
        negative=self.call(self.client.outside_observer);raw=f.f.doc(ch.store.CONTAINED,attempt_sha256=attempt,outside=asdict(negative),backup_authenticated=False)
        self.call(lambda:self.client.retain(raw));self.assertTrue(f.store.failed)

    def test_partial_rollout_can_retain_only_exact_containment_not_exposure(self):
        f=self.f;h=self.attempts();self.open();self.ssh.ready=False;self.ssh.fail_reads=2
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.outside_read(tuple(u for _,u in f.pods)))
        raw=f.f.doc(ch.store.CONTAIN_ATTEMPT,reopen_sha256=h,request=asdict(ch.edge.real._request(f.intent.edge_uid,'20',f.baseline.spec(),0)),backup_authenticated=False)
        attempt=self.call(lambda:self.client.retain(raw));self.assertEqual(self.ssh.attempts,4);self.assertEqual(attempt,ch.j.digest(raw));self.assertNotIn(ch.store.EDGE_REOPENED,f.store.digests)
        self.ssh.replicas=0;self.ssh.rv='21'
        negative=self.call(self.client.outside_observer);raw=f.f.doc(ch.store.CONTAINED,attempt_sha256=attempt,outside=asdict(negative),backup_authenticated=False)
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(raw))
        self.assertNotIn(ch.store.CONTAINED,f.store.digests)
        self.ssh.ready=True;self.call(lambda:self.client.retain(raw));self.assertTrue(f.store.failed)
    def test_containment_rejects_changed_pin_service_or_request_without_retention(self):
        f=self.f;h=self.attempts();self.open();raw=f.f.doc(ch.store.CONTAIN_ATTEMPT,reopen_sha256=h,request=asdict(ch.edge.real._request(f.intent.edge_uid,'20',f.baseline.spec(),0)),backup_authenticated=False)
        for field,value in (('uid',f.intent.cluster_uid),('rv','21'),('cluster_uid',f.intent.edge_uid),('spec_change',{'minReadySeconds':99}),('services',{'apiVersion':'v1','kind':'List','items':[]})):
            with self.subTest(field=field):
                old=getattr(self.ssh,field);setattr(self.ssh,field,value);self.ssh.attempts=0
                with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(lambda:self.client.retain(raw))
                self.assertNotIn(ch.store.CONTAIN_ATTEMPT,f.store.digests);self.assertLessEqual(self.ssh.attempts,2);setattr(self.ssh,field,old)
class PhaseSSH:
    user='root'
    def __init__(self,parent,baseline):self.p=parent;self.baseline=baseline
    def command(self,args):return args
    def read(self,args):
        if args[:4]==['k3s','kubectl','get','namespace']:return self.p.i.cluster_uid
        assert args==['k3s','kubectl','-n',ch.edge.edge.EDGE,'get','deployment','haproxy','-o','json']
        return json.dumps({'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':'haproxy','namespace':ch.edge.edge.EDGE,'uid':self.p.i.edge_uid,'resourceVersion':'19','generation':2},
            'spec':dict(self.baseline.spec(),replicas=0),'status':{'observedGeneration':2,**{key:0 for key in ('replicas','readyReplicas','availableReplicas','updatedReplicas')}}})

class PhaseThreeChannelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):ObserverTests.setUpClass()
    @classmethod
    def tearDownClass(cls):ObserverTests.tearDownClass()
    def setUp(self):
        f=PhaseThreeTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f;ob=ObserverTests();ob.setUp();self.addCleanup(ob.doCleanups);self.ob=ob.observer
        self.ob._probe.probe_id=f.f.pin.probe_id;self.ob._probe.challenge=ch.edge.real.Challenge(**f.f.pin.challenge);self.ob._probe._prepared=self.ob._probe._fenced=True
        a,b=socket.socketpair();self.addCleanup(a.close);self.addCleanup(b.close);self.client=ch.Client(ch.rpc.Channel(a.fileno(),a.fileno()),session='f'*64,probe_id=f.f.pin.probe_id)
        baseline,_=ch.store.history._history(f.pin.original,f.store.original_docs);self.ssh=PhaseSSH(f,baseline)
        media=MediaTests();media.setUp();self.addCleanup(media.doCleanups);self.media=media;media.cluster_uid=media.namespace=f.i.cluster_uid
        # Replace fixture transport with this exact phase channel's pinned SSH;
        # bounded_output is still the actual observer parser's fixed read mock.
        for obj,n,kw in ((ch.observer.transport,'PinnedSsh',{'new':PhaseSSH}),(self.ob,'observe_fence',{'side_effect':self.negative})):
            pt=patch.object(obj,n,**kw);pt.start();self.addCleanup(pt.stop)
        self.server=ch.Server(ch.rpc.Channel(b.fileno(),b.fileno()),session='f'*64,pin=f.pin,probe=self.ob,credentials=ob.f.credentials,evidence=f.store,ssh=self.ssh,initial_negative=self.negative())
    def negative(self):return ch.edge.real.m.OutsideFence(self.f.f.pin.probe_id,ch.private._now(),False)
    def call(self,raw):
        errors=[]
        def serve():
            try:self.server.serve_one()
            except BaseException as e:errors.append(e)
        t=threading.Thread(target=serve);t.start()
        try:return self.client.retain(raw)
        finally:t.join(5);self.assertFalse(t.is_alive());self.assertEqual(errors,[])
    def test_running_without_resume_observed_for_each_app_and_recovered(self):
        f=self.f;self.media.status='PAUSED';first=f.app(f.order[0])
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(first)
        self.assertNotIn(ch.store.APP+'-'+f.order[0],f.store.digests)
        self.media.status='RUNNING';self.call(first)
        for n in f.order[1:]:self.call(f.app(n))
        raw=f.recovered();self.media.status='PAUSED'
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(raw)
        self.assertNotIn(ch.store.RECOVERED,f.store.digests);self.media.status='RUNNING';h=self.call(raw)
        self.assertEqual(f.store.verify_recovered(),h);self.assertNotIn(ch.store.MEDIA,f.store.digests);self.assertGreaterEqual(self.media.counts['pods'],12)
    def test_paused_to_running_requires_actual_exact_media_cas_state(self):
        f=self.f;raw=f.media();self.media.status='RUNNING'
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(raw)
        self.media.status='PAUSED';self.call(raw);first=f.app(f.order[0])
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(first)
        self.media.status='RUNNING';self.call(first);self.assertIn(ch.store.MEDIA,f.store.digests);self.assertIn(ch.store.APP+'-'+f.order[0],f.store.digests)
    def test_media_freshness_rechecked_after_retention_before_ack(self):
        f=self.f;self.media.status='RUNNING';raw=f.app(f.order[0]);actual=f.store.retain;now=ch.private._now;late=False
        def retain(*args,**kw):
            nonlocal late
            digest=actual(*args,**kw);late=True;return digest
        def clock():return now()+timedelta(seconds=40) if late else now()
        with patch.object(f.store,'retain',side_effect=retain),patch.object(ch.private,'_now',side_effect=clock):
            with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(raw)
        self.assertTrue(late);self.assertIn(ch.store.APP+'-'+f.order[0],f.store.digests)
        self.assertNotIn(ch.store.RECOVERED,f.store.digests)

    def test_replaced_minio_never_acknowledges_phase_three_app(self):
        f=self.f;self.media.status='RUNNING';self.media.fixture['pods'][0]['status']['containerStatuses'][0]['containerID']='containerd://'+'f'*64
        with self.assertRaises((ch.store.q.QuiesceError,ch.rpc.t.probe.ProbeError)):self.call(f.app(f.order[0]))
        self.assertNotIn(ch.store.APP+'-'+f.order[0],f.store.digests)
if __name__=='__main__':unittest.main()
