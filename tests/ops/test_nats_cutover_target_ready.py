"""Synthetic route/raft observations for the empty pre-client HA cluster."""
import copy
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import json
import unittest
from scripts.vps import nats_cutover_target_ready as ready,nats_quiesce as q
from tests.ops.test_nats_cutover_auth_stage import ready as ha_fixture
from tests.ops.test_nats_cutover_target_create import prepared

NOW=datetime(2026,12,27,0,0,tzinfo=timezone.utc)
PODS=('nats-ha-a-0','nats-ha-b-0','nats-ha-c-0')
IDS={n:'N'+c*55 for n,c in zip(PODS,'ABC')}
PEERS={n:'peer-'+c for n,c in zip(PODS,'abc')}
LEADER=PODS[1]
URLS=[n+'.nats-ha-peer.vault-chat.svc.cluster.local:6222' for n in PODS]


def observations():
    rounds=[]
    for i in range(3):
        stamp=(NOW-timedelta(seconds=5-2*i)).isoformat().replace('+00:00','Z');rr={}
        for n in PODS:
            others=[p for p in PODS if p!=n];routes=[]
            for k,peer in enumerate(others):
                common={'remote_name':peer,'remote_id':IDS[peer],'did_solicit':True,'is_configured':True}
                routes.extend([dict(common,rid=2*k+1),dict(common,rid=2*k+2,account='$SYS')])
            route={'now':stamp,'server_name':n,'server_id':IDS[n],'num_routes':4,'routes':routes}
            var={'now':stamp,'server_name':n,'server_id':IDS[n],'routes':4,'tls_required':True,
                 'cluster':{'name':'vault-chat-push','cluster_port':6222,'pool_size':1,'tls_required':True,'tls_verify':True,'urls':URLS,'tls_cert_not_after':'2027-01-01T00:00:00Z'}}
            meta={'name':'vault-chat-push','cluster_size':3,'quorum_needed':2,'leader':LEADER,'peer':PEERS[LEADER],
                  'pending':0,'pending_infos':0,'pending_requests':0,'replicas':[{'name':p,'peer':PEERS[p],'current':n==LEADER or p==LEADER,'active':1 if n==LEADER or p==LEADER else 0} for p in others]}
            js={'now':stamp,'server_id':IDS[n],'streams':0,'consumers':0,'messages':0,'meta_cluster':meta}
            rr[n]={k:json.dumps(v) for k,v in [('routez',route),('varz',var),('jsz',js)]}
        rounds.append(rr)
    return rounds


def fixture():
    x=ha_fixture();raw={k:x[k] for k in ('services','statefulsets','pods','claims','slices','pvs')};j=prepared()['journal']
    return {'journal':j,'states_before':x['states'],'states_after':x['states'],'cluster_uid':j.identity.cluster_uid,
            'deployed_commit':j.identity.deployed_commit,'cnpg_marker_raw':x['cnpg_marker_raw'],
            'before':raw,'after':copy.deepcopy(raw),'rounds':observations(),'observed_at':NOW}


def mutate(x,round_=0,pod=PODS[0],endpoint='routez',fn=lambda d:None):
    d=json.loads(x['rounds'][round_][pod][endpoint]);fn(d);x['rounds'][round_][pod][endpoint]=json.dumps(d)


class TargetReady(unittest.TestCase):
    def test_exact_ready_quorum_and_peer_mesh_with_normal_follower_views(self):
        x=fixture();receipt=ready.verify_target_ready(**x);self.assertEqual(receipt.leader,LEADER);self.assertEqual(len(receipt.brokers),3);self.assertEqual(len(receipt.round_digests),3);self.assertEqual(len(receipt.sha256()),64);self.assertEqual(receipt.sha256(),ready.verify_target_ready(**fixture()).sha256())
    def test_reject_incomplete_wrong_or_stale_route_mesh(self):
        checks=[('routez',lambda d:d['routes'][0].update(remote_id=IDS[PODS[0]])),('routez',lambda d:d['routes'][0].update(account='wrong')),('routez',lambda d:d['routes'][0].update(remote_name='unknown')),('routez',lambda d:d['routes'].pop()),('routez',lambda d:d.update(now='2025-01-01T00:00:00Z')),('varz',lambda d:d['cluster'].update(tls_verify=False)),('varz',lambda d:d['cluster'].update(urls=URLS[:2])),('varz',lambda d:d['cluster'].update(tls_required=False)),('jsz',lambda d:d.update(streams=1)),('jsz',lambda d:d['meta_cluster'].update(pending=1)),('jsz',lambda d:d['meta_cluster'].update(leader='unknown'))]
        for endpoint,fn in checks:
            with self.subTest(endpoint=endpoint,fn=fn):
                x=fixture();mutate(x,endpoint=endpoint,fn=fn)
                with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)
        x=fixture();mutate(x,round_=1,fn=lambda d:d['routes'][0].update(rid=99))
        with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)
    def test_varz_specific_root_bound_does_not_weaken_nested_or_other_endpoints(self):
        x=fixture();mutate(x,endpoint='varz',fn=lambda d:d.update({f'extra_{i}':0 for i in range(67-len(d))}));ready.verify_target_ready(**x)
        for endpoint,fn in [('varz',lambda d:d.update({f'extra_{i}':0 for i in range(97-len(d))})),('varz',lambda d:d.update(extra={str(i):0 for i in range(65)})),('routez',lambda d:d.update({f'extra_{i}':0 for i in range(65-len(d))}))]:
            x=fixture();mutate(x,endpoint=endpoint,fn=fn)
            with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)
        x=fixture();raw=x['rounds'][0][PODS[0]]['varz'];x['rounds'][0][PODS[0]]['varz']=raw[:-1]+',"server_id":"duplicate"}'
        with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)
    def test_leader_must_see_both_current_and_no_leadership_change(self):
        x=fixture();mutate(x,pod=LEADER,endpoint='jsz',fn=lambda d:d['meta_cluster']['replicas'][0].update(current=False))
        with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)
        x=fixture();mutate(x,endpoint='jsz',fn=lambda d:d['meta_cluster']['replicas'][0].update(peer='contradiction'))
        with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)
    def test_reject_changed_broker_storage_marker_apps_or_wrong_journal_phase(self):
        x=fixture();doc=json.loads(x['after']['pods']);doc['items'][0]['status']['containerStatuses'][0]['restartCount']+=1;x['after']['pods']=json.dumps(doc)
        with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)
        for key,value in [('cluster_uid','wrong'),('deployed_commit','f'*40),('cnpg_marker_raw',b'{}')]:
            x=fixture();x[key]=value
            with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)
        x=fixture();x['states_after']=[replace(x['states_after'][0],replicas=1),*x['states_after'][1:]]
        with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)
        x=fixture();x['journal']=ha_fixture()['journal']
        with self.assertRaises(q.QuiesceError):ready.verify_target_ready(**x)


if __name__=='__main__':unittest.main()
