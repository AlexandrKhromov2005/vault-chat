import json,unittest
from datetime import datetime,timezone,timedelta
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import cnpg_nats_post_quiesce as m,nats_cutover_journal as j,nats_quiesce as q
from tests.ops.test_cnpg_nats_active_profile import record

class QuiesceProofTests(unittest.TestCase):
    def test_external_probe_exact_scope_and_freshness(self):
        now=datetime.now(timezone.utc);value=record();doc=dict(version=1,kind='post-containment-external-negative',scope=value.scope,
            cluster_uid=value.cluster_uid,stop_sha256='1'*64,observed_at=now.isoformat(),endpoint='synthetic-loopback:24443',
            tls_reachable=False,probe_id='2'*64,activation=False)
        raw=m.post.edge.private._canonical(doc);self.assertEqual(m.probe(raw,j.digest(raw),value,'1'*64,probe_id='2'*64,now=now),doc)
        for fields in (dict(tls_reachable=True),dict(cluster_uid='wrong'),dict(stop_sha256='0'*64),dict(endpoint='production'),
                       dict(observed_at=(now-timedelta(seconds=60)).isoformat()),dict(scope='approved-real-provider'),dict(probe_id='3'*64)):
            bad=m.post.edge.private._canonical(dict(doc,**fields))
            with self.subTest(fields=fields),self.assertRaises(q.QuiesceError):m.probe(bad,j.digest(bad),value,'1'*64,probe_id='2'*64,now=now)
        with self.assertRaises(q.QuiesceError):m.probe(raw,'0'*64,value,'1'*64,probe_id='2'*64,now=now)
    def test_guarded_transport_refuses_different_recovered_uid_or_pods(self):
        value=record();uid='00000000-0000-0000-0000-000000000099';pod=q.PodIdentity('auth-1','00000000-0000-0000-0000-000000000100');state=q.DeploymentState(q.NAMESPACE,'auth',uid,1,(pod,),True)
        zero=q.DeploymentState(q.NAMESPACE,'auth',uid,0,(),True)
        calls=[];guard=lambda:calls.append('guard')
        def ops(before,after,uid):return [dict(value=uid),dict(value='123'),dict(value=before),dict(value=after)]
        with patch.object(m.target.TargetTransport,'__init__',return_value=None),patch.object(m.target.TargetTransport,'_scale_patch') as scale,patch.object(m.observe,'collect_inventory',return_value=SimpleNamespace(snapshot=SimpleNamespace(states=(state,)))) as collect:
            tr=m.GuardedTransport(value.cluster_uid,guard=guard,states=(state,));tr._scale_patch(q.NAMESPACE,'auth',ops(1,0,uid),timeout=10,auth_only=True);scale.assert_called_once()
            with self.assertRaises(q.QuiesceError):tr._scale_patch(q.NAMESPACE,'auth',ops(1,0,'wrong'),timeout=10,auth_only=True)
            collect.return_value=SimpleNamespace(snapshot=SimpleNamespace(states=(q.DeploymentState(q.NAMESPACE,'auth',uid,1,(q.PodIdentity('auth-new','other'),),True),)))
            with self.assertRaises(q.QuiesceError):tr._scale_patch(q.NAMESPACE,'auth',ops(1,0,uid),timeout=10,auth_only=True)
            collect.return_value=SimpleNamespace(snapshot=SimpleNamespace(states=(zero,)));tr._scale_patch(q.NAMESPACE,'auth',ops(0,1,uid),timeout=10,auth_only=True)
            self.assertEqual(scale.call_count,2);self.assertEqual(len(calls),4)
