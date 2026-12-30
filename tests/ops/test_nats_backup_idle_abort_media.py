"""Synthetic independent pinned reads; no SSH or K3s transport invoked."""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime,timezone,timedelta
import json,unittest
from unittest.mock import patch
from scripts.vps import nats_backup_idle_abort_media as m
from tests.ops.test_nats_ha_media_capture import fixture,check,uid


class SSH:
    user='root'
    def command(self,args):return args


class Tests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixture();self.original=check(self.fixture);self.cluster_uid=uid(90);self.calls=[];self.status='RUNNING';self.namespace=self.cluster_uid;self.counts={};self.partial=False;self.duplicate=False
        self.req=m.Requirement(self.cluster_uid,'1'*64,'2'*64,'3'*64,self.original,'RUNNING');self.ssh=SSH()
        p=patch.object(m.transport,'PinnedSsh',SSH);p.start();self.addCleanup(p.stop);p=patch.object(m.k,'bounded_output',side_effect=self.read);p.start();self.addCleanup(p.stop)
    def read(self,args,*,timeout,limit):
        self.calls.append(args);self.assertGreater(timeout,0);self.assertLessEqual(timeout,20);self.assertEqual(limit,m.media.broker.MAX_LIST_BYTES)
        if args==['k3s','ctr','-n','k8s.io','tasks','list']:
            row=self.original.container_id.removeprefix('containerd://')+' 123 '+self.status+'\n'
            return ('TASK PID STATUS\n'+row+(row if self.duplicate else '')).encode()
        self.assertEqual(args[:2],['k3s','kubectl']);idx=args.index('get');kind=args[idx+1];self.counts[kind]=self.counts.get(kind,0)+1
        self.assertEqual(args[-2:],['-o','json'])
        if kind=='namespace':return json.dumps({'apiVersion':'v1','kind':'Namespace','metadata':{'name':'kube-system','uid':self.namespace,'resourceVersion':'5'}}).encode()
        if kind=='nodes':return json.dumps({'apiVersion':'v1','kind':'List','items':[self.fixture['node']]}).encode()
        if kind=='storageclass':return json.dumps(self.fixture['storage_class']).encode()
        group={'pods':'pods','statefulsets':'statefulsets','persistentvolumeclaims':'claims','persistentvolumes':'pvs'}[kind]
        if kind!='persistentvolumes':self.assertEqual(args[2:4],['-n',m.media.NAMESPACE])
        meta={'continue':'page2'} if kind=='pods' and self.partial else {}
        return json.dumps({'apiVersion':'v1','kind':'List','metadata':meta,'items':self.fixture[group]}).encode()
    def test_exact_runtime_status_two_independent_identity_brackets(self):
        proof=m.observe(ssh=self.ssh,expected=self.req);m.require_observation(self.req,proof);self.assertEqual(proof.identity,self.original);self.assertEqual(proof.status,'RUNNING');self.assertEqual(self.counts['pods'],2)
        self.assertEqual(self.calls.count(['k3s','ctr','-n','k8s.io','tasks','list']),2);self.assertTrue(all('get' in args or args[-1]=='list' for args in self.calls))
    def test_pod_running_does_not_make_paused_container_running(self):
        self.status='PAUSED';self.assertEqual(self.fixture['pods'][0]['status']['phase'],'Running')
        with self.assertRaisesRegex(m.q.QuiesceError,'runtime task not in required state'):m.observe(ssh=self.ssh,expected=self.req)
        exact=m.observe(ssh=self.ssh,expected=replace(self.req,status='PAUSED'));self.assertEqual(exact.status,'PAUSED')
    def test_wrong_cluster_pvc_identity_partial_list_or_duplicate_task_refused(self):
        original=deepcopy(self.fixture)
        for change in (lambda:setattr(self,'namespace',uid(91)),lambda:self.fixture['pods'][0]['status']['containerStatuses'][0].update(containerID='containerd://'+'f'*64),
            lambda:self.fixture['pvs'][0]['spec']['claimRef'].update(uid=uid(999)),lambda:setattr(self,'partial',True),lambda:setattr(self,'duplicate',True)):
            self.fixture=deepcopy(original);self.namespace=self.cluster_uid;self.partial=self.duplicate=False;change()
            with self.assertRaises(m.q.QuiesceError):m.observe(ssh=self.ssh,expected=self.req)
    def test_identity_change_or_status_change_during_bracket_refused(self):
        original=self.read
        def change(args,**kw):
            result=original(args,**kw)
            if args==['k3s','ctr','-n','k8s.io','tasks','list']:self.status='PAUSED'
            return result
        with patch.object(m.k,'bounded_output',side_effect=change),self.assertRaises(m.q.QuiesceError):m.observe(ssh=self.ssh,expected=self.req)
        self.status='RUNNING'
        def identity_change(args,**kw):
            result=original(args,**kw)
            if args==['k3s','ctr','-n','k8s.io','tasks','list']:self.fixture['pods'][0]['status']['containerStatuses'][0]['restartCount']=1
            return result
        with patch.object(m.k,'bounded_output',side_effect=identity_change),self.assertRaises(m.q.QuiesceError):m.observe(ssh=self.ssh,expected=self.req)
    def test_observation_bound_to_receipt_and_freshness(self):
        proof=m.observe(ssh=self.ssh,expected=self.req)
        with self.assertRaises(m.q.QuiesceError):m.require_observation(replace(self.req,receipt_sha256='4'*64),proof)
        with self.assertRaises(m.q.QuiesceError):m.require_observation(self.req,replace(proof,observed_at=datetime(2000,1,1,tzinfo=timezone.utc)))

    def test_slow_trailing_cluster_check_does_not_refresh_task_observation(self):
        now=datetime.now(timezone.utc)
        with patch.object(m.private,'_now',side_effect=[now,now,now+timedelta(seconds=40)]),self.assertRaisesRegex(m.q.QuiesceError,'freshness bound'):m.observe(ssh=self.ssh,expected=self.req)

if __name__=='__main__':unittest.main()
