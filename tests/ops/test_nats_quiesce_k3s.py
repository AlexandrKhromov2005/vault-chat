import io,json,unittest
from unittest.mock import patch
from scripts.vps import nats_quiesce as q,nats_quiesce_broker as broker
from tests.ops.test_nats_quiesce_stop import make_identity,make_cri_document
from scripts.vps.nats_quiesce_k3s import K3sTransport,DirectLogWatch

CLUSTER='00000000-0000-0000-0000-111111111111'
DEP='00000000-0000-0000-0000-222222222222'
POD='00000000-0000-0000-0000-333333333333'

def cluster():return json.dumps({'kind':'Namespace','metadata':{'name':'kube-system','uid':CLUSTER}}).encode()
class FakeProc:
    def __init__(self,data):self.stdout=io.BytesIO(data)
    def poll(self):return 0

class Tests(unittest.TestCase):
    def make(self):
        with patch('scripts.vps.nats_quiesce_k3s.bounded_output',return_value=cluster()):return K3sTransport(CLUSTER,k3s='/trusted/k3s')
    def test_explicit_cluster_uid_required(self):
        with patch('scripts.vps.nats_quiesce_k3s.bounded_output',return_value=cluster()):
            with self.assertRaises(q.QuiesceError):K3sTransport(DEP)
        with self.assertRaises(q.QuiesceError):K3sTransport('unknown')
    def test_scope_and_exact_patch(self):
        t=self.make();ops=[{'op':'test','path':'/metadata/uid','value':DEP},{'op':'test','path':'/metadata/resourceVersion','value':'12'},{'op':'test','path':'/spec/replicas','value':1},{'op':'replace','path':'/spec/replicas','value':0}]
        with patch('scripts.vps.nats_quiesce_k3s.bounded_output') as run:
            with self.assertRaises(q.QuiesceError):t.read_list('secrets','vault-chat',timeout=10)
            with self.assertRaises(q.QuiesceError):t.read_list('pods','other',timeout=10)
            with self.assertRaises(q.QuiesceError):t.scale_patch('vault-chat','auth',ops,timeout=10)
            with self.assertRaises(q.QuiesceError):t.scale_patch('vault-chat','media',ops[:-1],timeout=10)
            run.assert_not_called()
        with patch('scripts.vps.nats_quiesce_k3s.bounded_output',side_effect=[cluster(),b'deployment.apps/media\n']) as run:
            t.scale_patch('vault-chat','media',ops,timeout=10);self.assertEqual(json.loads(run.call_args.kwargs['data']),ops);self.assertEqual(run.call_args.args[0][-2:],['-o','name'])
    def test_actual_log_filter_only_expected_messages(self):
        i=make_identity(deployment_name='media',container_name='media'); unrelated=b'{"msg":"private-message-sentinel"}\n';expected=b'{"msg":"media producers drained"}\n';w=DirectLogWatch(FakeProc(unrelated+expected),i)
        self.assertEqual(w.finish(timeout=2),(expected,));w.close()
    def test_cri_projection_never_returns_runtime_secret(self):
        t=self.make();i=make_identity(deployment_name='media',container_name='media');doc=make_cri_document(i);doc['info']={'config':{'env':{'password':'synthetic-secret'}}}
        with patch('scripts.vps.nats_quiesce_k3s.bounded_output',side_effect=[cluster(),json.dumps(doc).encode()]):out=t.wait_cri_exit(i,timeout=10)
        self.assertNotIn('secret',out);self.assertEqual(json.loads(out)['status']['exitCode'],0)
    def test_direct_broker_fixed_loopback(self):
        t=self.make();i=broker.Broker('nats','sts','nats-0','pod','containerd://'+'a'*64,0,'data-nats-0','pvc','vol')
        with patch.object(t,'_pod') as pod,patch('scripts.vps.nats_quiesce_k3s.bounded_output',return_value=b'{}') as run:
            self.assertEqual(t.read_broker(i,timeout=10),b'{}');self.assertEqual(pod.call_count,2);self.assertEqual(run.call_args.args[0][-1],broker.JSZ_PATH)
        for name in ('nats-ha-a','nats-ha-b','nats-ha-c'):
            ha=broker.Broker(name,'sts',name+'-0','pod','containerd://'+'a'*64,0,'data-'+name+'-0','pvc','vol')
            with patch.object(t,'_pod') as pod,patch('scripts.vps.nats_quiesce_k3s.bounded_output',return_value=b'{}') as run:
                self.assertEqual(t.read_broker(ha,timeout=10),b'{}');self.assertEqual(pod.call_count,2);self.assertEqual(run.call_args.args[0][-1],broker.HA_JSZ_PATH)

    def test_auth_only_patch_and_log_scope(self):
        t=self.make();ops=[{'op':'test','path':'/metadata/uid','value':DEP},{'op':'test','path':'/metadata/resourceVersion','value':'12'},{'op':'test','path':'/spec/replicas','value':1},{'op':'replace','path':'/spec/replicas','value':0}]
        with patch('scripts.vps.nats_quiesce_k3s.bounded_output',side_effect=[cluster(),b'deployment.apps/auth\n']) as run:
            t.scale_final_auth_patch('vault-chat',ops,timeout=10)
            self.assertIn('auth',run.call_args.args[0]);self.assertEqual(json.loads(run.call_args.kwargs['data']),ops)
        i=make_identity(deployment_name='auth',container_name='auth')
        with self.assertRaises(q.QuiesceError):t.watch_exit(i,timeout=10)
        with self.assertRaises(q.QuiesceError):t.watch_receipt(i,timeout=10)
        with self.assertRaises(q.QuiesceError):t.watch_final_auth_exit(make_identity(),timeout=10)
        with self.assertRaises(q.QuiesceError):t.watch_final_auth_receipt(make_identity(),timeout=10)
        w=DirectLogWatch(FakeProc(b'{"msg":"unrelated-sentinel"}\n{"msg":"auth push workers drained"}\n'),i)
        self.assertEqual(len(w.finish(timeout=2)),1);w.close()
    def test_prearmed_cri_watch_requires_running_and_projects_only_status(self):
        from scripts.vps.nats_quiesce_k3s import DirectExitWatch,deadline
        import threading
        i=make_identity(deployment_name='media',container_name='media')
        gate=threading.Event()
        def fake(*args,**kwargs):
            if not gate.is_set():return json.dumps(make_cri_document(i,state='CONTAINER_RUNNING')).encode()
            doc=make_cri_document(i);doc['info']={'config':{'env':{'password':'synthetic-secret'}}}
            return json.dumps(doc).encode()
        with patch('scripts.vps.nats_quiesce_k3s.bounded_output',side_effect=fake):
            w=DirectExitWatch('/trusted/k3s',i,deadline(5))
            try:
                w.await_ready(timeout=2);gate.set()
                out=w.finish(timeout=2);self.assertEqual(json.loads(out)['status']['exitCode'],0);self.assertNotIn('secret',out)
            finally:w.close()
        with patch('scripts.vps.nats_quiesce_k3s.bounded_output',return_value=json.dumps(make_cri_document(i)).encode()):
            w=DirectExitWatch('/trusted/k3s',i,deadline(2))
            with self.assertRaises(q.QuiesceError):w.await_ready(timeout=.2)
            w.close()

if __name__=='__main__':unittest.main()
