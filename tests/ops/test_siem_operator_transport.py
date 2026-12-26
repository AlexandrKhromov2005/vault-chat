from copy import deepcopy
from pathlib import Path
import ssl
import unittest
from scripts.vps import siem_operator_transport as t,siem_staging as staging,siem_backup_receipt as receipt

U=['00000000-0000-0000-0000-'+str(i)*12 for i in range(1,7)]
CONFIG='vault-siem-opensearch-config'
# The actual reviewed source is used, not a bypassed hash check.
CONFIG_TEXT=(Path(__file__).resolve().parents[2]/'deployments/k8s/siem-single-vps-cnpg-backup/opensearch-backup.yml').read_text() if (Path(__file__).resolve().parents[2]/'deployments/k8s/siem-single-vps-cnpg-backup/opensearch-backup.yml').exists() else None


def obj(kind,name,uid,ns='vault-siem',**data):
    m={'name':name,'uid':uid}
    if ns is not None:m['namespace']=ns
    return {'kind':kind,'metadata':m,**data}

class Fake:
    def __init__(self):
        self.calls=[]; self.objects={}
        self.objects['namespace']=obj('Namespace','kube-system',U[0],None)
        self.objects['statefulset']=obj('StatefulSet','opensearch',U[1],spec={'replicas':1},status={'readyReplicas':1})
        self.objects['pod']=obj('Pod','opensearch-0',U[2],spec={'securityContext':{'runAsNonRoot':True,'runAsUser':1000},'containers':[{'name':'opensearch','image':staging.OPENSEARCH_IMAGE,'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True},'volumeMounts':[{'name':'backup-repository','mountPath':receipt.REPOSITORY_ROOT}]}],'volumes':[{'name':'backup-repository','persistentVolumeClaim':{'claimName':staging.BACKUP_PVC_NAME}},{'name':'config','configMap':{'name':CONFIG}}]},status={'phase':'Running','conditions':[{'type':'Ready','status':'True'}],'containerStatuses':[{'name':'opensearch','ready':True,'containerID':'containerd://'+'a'*64,'restartCount':0,'state':{'running':{}}}]})
        self.objects['pod']['metadata']['ownerReferences']=[{'kind':'StatefulSet','name':'opensearch','uid':U[1],'controller':True}]
        self.objects['persistentvolumeclaim']=obj('PersistentVolumeClaim',staging.BACKUP_PVC_NAME,U[3],spec={'accessModes':['ReadWriteOnce'],'volumeName':'pv-1'},status={'phase':'Bound'})
        self.objects['configmap']=obj('ConfigMap',CONFIG,U[4],data={'opensearch.yml':CONFIG_TEXT})
    def get(self,kind,name,namespace):return deepcopy(self.objects[kind])
    def exec(self,pod,container,args,*,timeout):self.calls.append((pod,container,args))
    def stream(self,pod,container,args):self.calls.append((pod,container,args));return 'stream-marker'
    def forward_port(self):return 19200

class Tests(unittest.TestCase):
    def setUp(self):
        self.f=Fake();self.ctx=ssl.create_default_context();self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    def test_inventory_and_exact_fresh_path(self):
        x=t.OperatorTransport(self.f,self.ctx,cluster_uid=U[0],pod_uid=U[2]);loc=receipt.REPOSITORY_ROOT+'/20261226T120000Z/repository';x.prepare_empty_repository(loc);self.assertEqual('stream-marker',x.export_repository(loc));self.assertEqual(['tar','-C',loc.rsplit('/',1)[0],'-czf','-','repository'],self.f.calls[-1][2]);
        with self.assertRaises(t.TransportError):x.prepare_empty_repository(loc)
        with self.assertRaises(t.TransportError):x.export_repository(receipt.REPOSITORY_ROOT+'/20261226T120001Z/repository')
        self.f.objects['pod']['status']['containerStatuses'][0]['restartCount']=1
        with self.assertRaises(t.TransportError):x.assert_stable()
    def test_wrong_cluster_pod_and_pvc_config_rejected(self):
        for mutate in [lambda f:f.objects['namespace']['metadata'].update(uid=U[5]),lambda f:f.objects['pod']['metadata'].update(uid=U[5]),lambda f:f.objects['pod']['spec']['volumes'][0]['persistentVolumeClaim'].update(claimName='wrong'),lambda f:f.objects['configmap']['data'].update({'opensearch.yml':'path.repo: /tmp'}),lambda f:f.objects['pod']['spec']['containers'][0].update(image='wrong')]:
            f=Fake();mutate(f)
            with self.assertRaises(t.TransportError):t.OperatorTransport(f,self.ctx,cluster_uid=U[0],pod_uid=U[2])
    def test_scope_and_tls_rejected_before_io(self):
        x=t.OperatorTransport(self.f,self.ctx,cluster_uid=U[0],pod_uid=U[2]);
        with self.assertRaises(t.TransportError):x.request('DELETE','/_snapshot/vault-siem-repo-20261226t120000z')
        with self.assertRaises(t.TransportError):x.request('GET','/_cat/indices/*')
        with self.assertRaises(t.TransportError):x.request('PUT','/_snapshot/vault-siem-repo-20261226t120000z/vault-siem-20261226t120000z?wait_for_completion=true',{'indices':'*'})
        self.ctx.check_hostname=False
        with self.assertRaises(t.TransportError):t.OperatorTransport(self.f,self.ctx,cluster_uid=U[0],pod_uid=U[2])

if __name__=='__main__':unittest.main()
