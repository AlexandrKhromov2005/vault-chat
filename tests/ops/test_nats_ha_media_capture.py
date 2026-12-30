import json,unittest
from copy import deepcopy
from pathlib import Path
from scripts.vps import nats_ha_media_capture as m,nats_quiesce as q


def uid(i):return f'00000000-0000-0000-0000-{i:012d}'

def obj(kind,name,i,*,api='v1',spec=None,status=None,**meta):
    return {'apiVersion':api,'kind':kind,'metadata':{'name':name,'uid':uid(i),'namespace':m.NAMESPACE,**meta},'spec':spec or {},'status':status or {}}

def fixture():
    pod=obj('Pod','minio-0',1,labels={'app':'minio'},ownerReferences=[{'kind':'StatefulSet','name':'minio','uid':uid(2),'controller':True}],
        spec={'nodeName':'only-node','containers':[{'name':'minio','volumeMounts':[{'name':'data','mountPath':'/data'}]}],
              'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':m.CLAIM}}]},
        status={'phase':'Running','containerStatuses':[{'name':'minio','containerID':'containerd://'+'a'*64,'restartCount':0,'state':{'running':{}}}]})
    st=obj('StatefulSet','minio',2,api='apps/v1',spec={'replicas':1},status={'replicas':1})
    claim=obj('PersistentVolumeClaim',m.CLAIM,3,spec={'volumeName':'pvc-'+uid(3),'storageClassName':m.STORAGE_CLASS,'accessModes':['ReadWriteOnce']},status={'phase':'Bound'})
    pv=obj('PersistentVolume','pvc-'+uid(3),4,spec={'storageClassName':m.STORAGE_CLASS,'accessModes':['ReadWriteOnce'],
        'claimRef':{'name':m.CLAIM,'namespace':m.NAMESPACE,'uid':uid(3)},'persistentVolumeReclaimPolicy':'Retain',
        'hostPath':{'path':str(m.PV_ROOT/f'pvc-{uid(3)}_{m.NAMESPACE}_{m.CLAIM}'),'type':'DirectoryOrCreate'},
        'nodeAffinity':{'required':{'nodeSelectorTerms':[{'matchExpressions':[{'key':'kubernetes.io/hostname','operator':'In','values':['only-node']}]}]}}},status={'phase':'Bound'});pv['metadata'].pop('namespace')
    node={'apiVersion':'v1','kind':'Node','metadata':{'name':'only-node','labels':{'kubernetes.io/hostname':'only-node'}}}
    sc={'apiVersion':'storage.k8s.io/v1','kind':'StorageClass','metadata':{'name':m.STORAGE_CLASS},
        'provisioner':'rancher.io/local-path','reclaimPolicy':'Retain','volumeBindingMode':'WaitForFirstConsumer'}
    return {'pods':[pod],'statefulsets':[st],'claims':[claim],'pvs':[pv],'node':node,'storage_class':sc}

def check(f):return m.identity(**{k:json.dumps({'apiVersion':'v1','kind':'List','items':v}) if k not in ('node','storage_class') else v for k,v in f.items()})

class IdentityTests(unittest.TestCase):
    def test_exact_pvc_and_container_even_paused_not_ready(self):
        f=fixture();x=check(f);self.assertEqual(x.claim_uid,uid(3));self.assertEqual(x.volume_uid,uid(4));self.assertEqual(x.node,'only-node')
        f['pods'][0]['status']['containerStatuses'][0]['ready']=False
        self.assertEqual(x,check(f))

    def test_wrong_pvc_node_path_and_extra_mount_refused(self):
        for mutate in (
            lambda f:f['pvs'][0]['spec']['claimRef'].update(uid=uid(99)),
            lambda f:f['pvs'][0]['spec']['hostPath'].update(path='/etc'),
            lambda f:f['node']['metadata'].update(name='other'),
            lambda f:f['pods'][0]['spec']['containers'][0]['volumeMounts'][0].update(subPath='foreign'),
            lambda f:f['pods'].append(obj('Pod','another',8,spec={'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':m.CLAIM}}]})),
            lambda f:f['pvs'][0]['spec']['nodeAffinity']['required']['nodeSelectorTerms'][0]['matchExpressions'][0].update(values=['other']),
            lambda f:f['claims'][0]['spec'].update(storageClassName='other'),
            lambda f:f['pvs'][0]['spec'].update(persistentVolumeReclaimPolicy='Delete'),
            lambda f:f['storage_class'].update(provisioner='other'),
            lambda f:f['storage_class'].update(reclaimPolicy='Delete'),
        ):
            with self.subTest(mutation=mutate):
                f=fixture();mutate(f)
                with self.assertRaises(q.QuiesceError):check(f)

    def test_partial_inventory_refused(self):
        f=fixture();raw={k:json.dumps({'apiVersion':'v1','kind':'List','items':v}) if k not in ('node','storage_class') else v for k,v in f.items()}
        p=json.loads(raw['pods']);p['metadata']={'continue':'next'};raw['pods']=json.dumps(p)
        with self.assertRaises(q.QuiesceError):m.identity(**raw)

class EncryptedMediaTests(unittest.TestCase):
    def test_real_age_tar_and_exclusive_output(self):
        import io,shutil,subprocess,tarfile,tempfile
        age=shutil.which('age');keygen=shutil.which('age-keygen')
        if not age or not keygen:self.skipTest('age toolchain unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);data=root/'data';data.mkdir();sample=data/'attachment';sample.write_bytes(b'only synthetic attachment')
            key=root/'key';subprocess.run([keygen,'-o',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            recipient=subprocess.check_output([keygen,'-y',str(key)],text=True,stderr=subprocess.DEVNULL).strip()
            output=root/'media-objects.tar.gz.age';m._encrypt(data,recipient,output,30)
            ciphertext=output.read_bytes();self.assertEqual(output.stat().st_mode&0o777,0o600);self.assertNotIn(sample.read_bytes(),ciphertext)
            decrypted=subprocess.check_output([age,'-d','-i',str(key),str(output)])
            with tarfile.open(fileobj=io.BytesIO(decrypted),mode='r:gz') as archive:
                self.assertEqual(archive.extractfile('./attachment').read(),sample.read_bytes())
            with self.assertRaises(FileExistsError):m._encrypt(data,recipient,output,30)
            self.assertEqual(ciphertext,output.read_bytes())
