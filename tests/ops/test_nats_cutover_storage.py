import copy
import json
import unittest
from scripts.vps import nats_cutover_storage as s,nats_quiesce as q
from tests.ops.test_nats_quiesce_broker import fixture,wrapped,obj


def data(kind, *, old=None):
    _,o=fixture(kind)
    for i,p in enumerate(o['pods']):
        p['spec']['containers'].append({'name':'nats-exporter','image':s.EXPORTER})
        p['status']['podIPs']=[{'ip':f'10.0.0.{i+1}'}]
    for sl in o['slices']:
        sl['addressType']='IPv4'
        for i,ep in enumerate(sl['endpoints']):ep['addresses']=[f'10.0.0.{i+1}']
    if old is not None:o['claims'].append(copy.deepcopy(old))
    pvs=[]
    for claim in o['claims']:
        meta=claim['metadata'];pv=claim['spec']['volumeName']
        pvs.append({'apiVersion':'v1','kind':'PersistentVolume','metadata':{'name':pv,'uid':'UID-'+pv},'spec':{'storageClassName':'vault-retain','accessModes':['ReadWriteOnce'],'persistentVolumeReclaimPolicy':'Retain','claimRef':{'name':meta['name'],'uid':meta['uid'],'namespace':q.NAMESPACE}},'status':{'phase':'Bound'}})
    return o,pvs


def run(stage,o,pvs,original=None):
    return s.verify(stage,original=original,pvs=json.dumps({'apiVersion':'v1','kind':'List','items':pvs}),**wrapped(o))


class Tests(unittest.TestCase):
    def test_prepare_ha_and_rollback(self):
        o,p=data('standalone');result=run('prepare',o,p)
        ha,hap=data('ha',old=o['claims'][0]);h=run('ha',ha,hap,result.original)
        self.assertEqual(len(h.active),3);self.assertEqual(h.original,result.original)
        self.assertEqual(run('rollback',o,p,result.original).original,result.original)
    def test_refuse_deletable_claim_or_wrong_pv(self):
        mutations=[lambda o,p:o['statefulsets'][0]['spec'].update(persistentVolumeClaimRetentionPolicy={'whenScaled':'Delete'}),lambda o,p:o['claims'][0]['metadata'].update(ownerReferences=[{'name':'nats'}]),lambda o,p:p[0]['spec'].update(persistentVolumeReclaimPolicy='Delete'),lambda o,p:p[0]['spec']['claimRef'].update(uid='wrong'),lambda o,p:o['pods'][0]['spec']['containers'][1].update(image='latest')]
        for mutate in mutations:
            o,p=data('standalone');mutate(o,p)
            with self.assertRaises(q.QuiesceError):run('prepare',o,p)
    def test_refuse_overlap_replaced_or_misdirected(self):
        o,p=data('standalone');original=run('prepare',o,p).original
        mutations=[lambda o,p:o['claims'][-1]['metadata'].update(uid='replacement'),lambda o,p:p[-1]['metadata'].update(uid='replacement-pv'),lambda o,p:o['statefulsets'].append(obj('StatefulSet','nats','apps/v1',spec={'replicas':0},status={'replicas':0})),lambda o,p:o['pods'][0]['spec']['volumes'].append({'name':'old','persistentVolumeClaim':{'claimName':s.OLD}}),lambda o,p:o['slices'][0]['endpoints'][0].update(addresses=['10.0.0.2']),lambda o,p:o['slices'][0]['endpoints'].append(copy.deepcopy(o['slices'][0]['endpoints'][0]))]
        for mutate in mutations:
            ha,hap=data('ha',old=o['claims'][0]);mutate(ha,hap)
            with self.assertRaises(q.QuiesceError):run('ha',ha,hap,original)
    def test_refuse_partial_inventory(self):
        o,p=data('standalone');raw=wrapped(o);doc=json.loads(raw['claims']);doc['metadata']={'continue':'next'};raw['claims']=json.dumps(doc)
        with self.assertRaises(q.QuiesceError):s.verify('prepare',pvs=json.dumps({'apiVersion':'v1','kind':'List','items':p}),**raw)

if __name__=='__main__':unittest.main()
