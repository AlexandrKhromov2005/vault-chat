"""HA leader-specific observations only: no cluster I/O."""
import json
from datetime import datetime, timezone, timedelta
import unittest
from scripts.vps import nats_ha_migration as m


def rounds():
    at=datetime(2026, 12, 25, 6, 45, 0, tzinfo=timezone.utc)
    result=[]
    for i in range(3):
        data={}
        for idx,pod in enumerate(m.HA_PODS):
            def cluster(leader,group):
                # followers can include themselves instead of other follower
                peers=[p for p in m.HA_PODS if p!=pod] if pod==leader else [pod,leader]
                return {'leader':leader,'name':'vault-nats-ha','raft_group':group,
                        'replicas':[{'name':p,'current':pod==leader or p==leader} for p in peers]}
            stream={'name':m.STREAM_NAME,'state':{'messages':0,'consumer_count':1},
                    'cluster':cluster(m.HA_PODS[2],'stream'),
                    'consumer_detail':[{'name':m.CONSUMER_NAME,'stream_name':m.STREAM_NAME,
                      'num_pending':0,'num_ack_pending':0,'num_redelivered':0,
                      'cluster':cluster(m.HA_PODS[1],'consumer')} ]}
            data[pod]={'server_id':'N'+chr(65+idx)*55,
                      'now':(at+timedelta(seconds=i*2)).isoformat().replace('+00:00','Z'),
                      'accounts':1,'total':1,'streams':1,'consumers':1,'messages':0,
                      'account_details':[{'name':'$G','stream_detail':[stream]}]}
        result.append(data)
    return at+timedelta(seconds=5),result


def verify(at, samples):
    return m.verify_ha_drain_checks([{k:json.dumps(v) for k,v in x.items()} for x in samples], observed_at=at)


def stream(samples,i,pod):
    return samples[i][pod]['account_details'][0]['stream_detail'][0]


class HADrain(unittest.TestCase):
    def test_leader_specific_views(self):
        at,samples=rounds()
        self.assertEqual(verify(at,samples),{'status':'drained','drained':True,'checks':3,'brokers':3})
    def test_nonzero_consumer(self):
        at,samples=rounds()
        stream(samples,1,m.HA_PODS[1])['consumer_detail'][0]['num_ack_pending']=1
        self.assertFalse(verify(at,samples)['drained'])
    def test_unhealthy_leader_view(self):
        for val in ({'current':False},{'lag':2},{'offline':True}):
            at,samples=rounds()
            stream(samples,1,m.HA_PODS[2])['cluster']['replicas'][0].update(val)
            with self.assertRaises(m.NatsMigrationError):verify(at,samples)
    def test_consumer_leader_unhealthy(self):
        at,samples=rounds()
        stream(samples,1,m.HA_PODS[1])['consumer_detail'][0]['cluster']['replicas'][0]['current']=False
        with self.assertRaises(m.NatsMigrationError):verify(at,samples)
    def test_duplicate_server_change_and_missing_peer(self):
        for kind in ('duplicate','changed','missing'):
            at,samples=rounds()
            if kind=='duplicate':samples[0][m.HA_PODS[0]]['server_id']=samples[0][m.HA_PODS[1]]['server_id']
            elif kind=='changed':samples[2][m.HA_PODS[0]]['server_id']='N'+'D'*55
            else:del samples[0][m.HA_PODS[0]]
            with self.assertRaises(m.NatsMigrationError):verify(at,samples)
    def test_stale_replayed_or_disagreeing_round(self):
        for kind in ('stale','replayed','disagree','missing_cluster'):
            at,samples=rounds()
            if kind=='stale':at+=timedelta(seconds=90)
            elif kind=='replayed':samples[2]=samples[1]
            elif kind=='disagree':stream(samples,1,m.HA_PODS[0])['cluster']['leader']=m.HA_PODS[0]
            else:del stream(samples,0,m.HA_PODS[0])['cluster']
            with self.assertRaises(m.NatsMigrationError):verify(at,samples)
