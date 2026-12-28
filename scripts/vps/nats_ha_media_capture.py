"""Locked HA-stage MinIO object backup for the reviewed *single-node* K3s deployment.

Read the exact bound local-path PVC, not a guessed host directory. The five
application writers must already have been drained/stopped by the reviewed
HA backend. Pause only the observed MinIO container for the encrypted tar,
resume that same container even after failure, and re-observe identity on both
sides. No external traffic, PVC mutation, pod deletion, profile marker, or
COMPLETE backup is produced here. Unsupported storage fails closed.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import subprocess
import time

from scripts.vps import (nats_backup_checkpoint as checkpoint,nats_cutover_journal as j,
    nats_cutover_locked_source as locked,nats_cutover_storage as storage,nats_quiesce as q,
    nats_quiesce_broker as broker,nats_quiesce_k3s as k)

NAMESPACE=q.NAMESPACE
CLAIM='data-minio-0'
STORAGE_CLASS='vault-retain'
PV_ROOT=Path('/var/lib/rancher/k3s/storage')
MAX_SECONDS=240


def require(value,message):
    if not value:raise q.QuiesceError(message,code='invalid_ha_media_capture')


@dataclass(frozen=True)
class Identity:
    controller_uid:str
    pod_uid:str
    container_id:str
    restart_count:int
    claim_uid:str
    volume:str
    volume_uid:str
    node:str
    path:str


def identity(*,pods,statefulsets,claims,pvs,node,storage_class):
    """Strictly select the sole MinIO data mount on the sole local K3s node."""
    for name,value in (('pods',pods),('statefulsets',statefulsets),('claims',claims),('pvs',pvs)):
        storage._list_document(value,name)
    pod_objects=broker._objects(pods,'v1','Pod');controllers=broker._objects(statefulsets,'apps/v1','StatefulSet')
    claim_objects=broker._objects(claims,'v1','PersistentVolumeClaim');vols=storage._volumes(pvs)
    require('minio-0' in pod_objects and 'minio' in controllers and CLAIM in claim_objects,'MinIO source resources missing')
    pod,meta,puid=pod_objects['minio-0'];controller,cm,cuid=controllers['minio'];claim,_,claim_uid=claim_objects[CLAIM]
    require(j.UID.fullmatch(puid) and j.UID.fullmatch(cuid) and j.UID.fullmatch(claim_uid),'invalid MinIO object identity')
    require(controller.get('spec',{}).get('replicas')==1 and controller.get('status',{}).get('replicas')==1 and
            meta.get('labels',{}).get('app')=='minio','unexpected MinIO controller/replicas')
    owners=meta.get('ownerReferences',[])
    require(len(owners)==1 and owners[0].get('kind')=='StatefulSet' and owners[0].get('name')=='minio' and
            owners[0].get('uid')==cuid and owners[0].get('controller') is True,'MinIO Pod owner differs')
    spec=pod.get('spec',{});status=pod.get('status',{});containers=spec.get('containers',[]);states=status.get('containerStatuses',[])
    require(len(containers)==len(states)==1 and containers[0].get('name')==states[0].get('name')=='minio' and
            status.get('phase')=='Running' and meta.get('deletionTimestamp') is None and
            isinstance(states[0].get('state',{}).get('running'),dict) and type(states[0].get('restartCount')) is int and
            states[0]['restartCount']>=0 and isinstance(states[0].get('containerID'),str) and k.CID.fullmatch(states[0]['containerID']),
            'MinIO container identity differs')
    mounted=[x for x in containers[0].get('volumeMounts',[]) if x.get('mountPath')=='/data']
    require(len(mounted)==1 and mounted[0].get('name')=='data' and not mounted[0].get('subPath') and not mounted[0].get('subPathExpr'),
            'MinIO data mount differs')
    volumes=[x for x in spec.get('volumes',[]) if x.get('name')=='data']
    require(len(volumes)==1 and volumes[0].get('persistentVolumeClaim',{}).get('claimName')==CLAIM,'MinIO PVC differs')
    for name,(other,_,_) in pod_objects.items():
        if name=='minio-0':continue
        require(not any(x.get('persistentVolumeClaim',{}).get('claimName')==CLAIM for x in other.get('spec',{}).get('volumes',[])),
                'another Pod mounts the MinIO data claim')
    cspec=claim.get('spec',{});volume=cspec.get('volumeName')
    require(claim.get('status',{}).get('phase')=='Bound' and isinstance(volume,str) and volume in vols,'MinIO claim is not bound')
    pv,pm,volume_uid=vols[volume];pvspec=pv.get('spec',{});ref=pvspec.get('claimRef',{})
    require(j.UID.fullmatch(volume_uid) and pm.get('deletionTimestamp') is None and not pm.get('ownerReferences') and
            pv.get('status',{}).get('phase')=='Bound' and
            all(ref.get(key)==value for key,value in {'namespace':NAMESPACE,'name':CLAIM,'uid':claim_uid}.items()) and
            cspec.get('storageClassName')==pvspec.get('storageClassName')==STORAGE_CLASS and
            pvspec.get('persistentVolumeReclaimPolicy')=='Retain' and
            cspec.get('accessModes')==pvspec.get('accessModes')==['ReadWriteOnce'],'unsupported or replaced MinIO storage profile')
    scmeta=storage_class.get('metadata',{})
    require(storage_class.get('kind')=='StorageClass' and storage_class.get('apiVersion')=='storage.k8s.io/v1' and
            scmeta.get('name')==STORAGE_CLASS and scmeta.get('deletionTimestamp') is None and
            storage_class.get('provisioner')=='rancher.io/local-path' and storage_class.get('reclaimPolicy')=='Retain' and
            storage_class.get('volumeBindingMode')=='WaitForFirstConsumer','MinIO retained local StorageClass differs')
    nodemeta=node.get('metadata',{});node_name=nodemeta.get('name');local_label=nodemeta.get('labels',{}).get('kubernetes.io/hostname')
    require(node.get('kind')=='Node' and isinstance(node_name,str) and node_name==spec.get('nodeName') and
            isinstance(local_label,str) and local_label,'MinIO not on verified local node')
    affinity=pvspec.get('nodeAffinity',{}).get('required',{}).get('nodeSelectorTerms',[])
    require(affinity==[{'matchExpressions':[{'key':'kubernetes.io/hostname','operator':'In','values':[local_label]}]}],
            'MinIO PV not pinned to the same local node')
    path=pvspec.get('hostPath',{}).get('path');expected=PV_ROOT/f'pvc-{claim_uid}_{NAMESPACE}_{CLAIM}'
    require(path==str(expected) and pvspec.get('hostPath',{}).get('type') in ('DirectoryOrCreate','Directory'),
            'unexpected local-path data directory')
    return Identity(cuid,puid,states[0]['containerID'],states[0]['restartCount'],claim_uid,volume,volume_uid,node_name,path)


def observe(transport,end):
    transport._cluster(end)
    raw=k.strict_json(k.bounded_output([transport.binary,'kubectl','get','nodes','-o','json'],timeout=min(30,k.remaining(end))))
    require(raw.get('kind') in ('List','NodeList') and not raw.get('metadata',{}).get('continue') and len(raw.get('items',[]))==1,
            'exact single-node cluster required')
    values={name:transport.read_list(kind,NAMESPACE,timeout=min(30,k.remaining(end))) for name,kind in
            (('pods','pods'),('statefulsets','statefulsets'),('claims','persistentvolumeclaims'))}
    values['pvs']=transport.volumes(timeout=min(30,k.remaining(end)))
    storage_class=k.strict_json(k.bounded_output([transport.binary,'kubectl','get','storageclass',STORAGE_CLASS,'-o','json'],timeout=min(30,k.remaining(end))))
    transport._cluster(end)
    return identity(node=raw['items'][0],storage_class=storage_class,**values)


def _task(transport,expected,action,end):
    require(action in ('pause','resume') and k.CID.fullmatch(expected.container_id),'invalid MinIO task action')
    transport._cluster(end)
    return k.bounded_output([transport.binary,'ctr','-n','k8s.io','tasks',action,expected.container_id.removeprefix('containerd://')],
                            timeout=min(20,k.remaining(end)))


def _status(transport,expected,end):
    transport._cluster(end)
    raw=k.bounded_output([transport.binary,'ctr','-n','k8s.io','tasks','list'],timeout=min(20,k.remaining(end)))
    rows=[line.split() for line in raw.decode('ascii').splitlines() if line.split() and line.split()[0]==expected.container_id.removeprefix('containerd://')]
    require(len(rows)==1 and len(rows[0])==3 and rows[0][1].isdigit(),'missing exact MinIO runtime task')
    return rows[0][2]


def encrypt_command(command,recipient,destination,timeout,*,pass_fds=()):
    """One exclusive, bounded pipe to age; no plaintext or stderr persisted."""
    require(type(timeout) in (float,int) and 0<timeout<=300,'invalid artifact producer deadline')
    out=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        producer=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            pass_fds=pass_fds,start_new_session=True)
        consumer=None;end=time.monotonic()+timeout
        try:
            consumer=subprocess.Popen(['age','--recipient',recipient],stdin=producer.stdout,stdout=out,stderr=subprocess.DEVNULL,start_new_session=True)
            producer.stdout.close()
            require(consumer.wait(timeout=max(0.1,end-time.monotonic()))==0,'artifact encryption failed')
            require(producer.wait(timeout=max(0.1,end-time.monotonic()))==0,'artifact producer failed')
            os.fsync(out);require(os.fstat(out).st_size>0,'empty encrypted archive')
        finally:
            for process in (producer,consumer):
                if process is not None and process.poll() is None:process.kill();process.wait(timeout=10)
            if producer.stdout and not producer.stdout.closed:producer.stdout.close()
    finally:os.close(out)


def _encrypt(path,recipient,destination,timeout):
    # Hold the exact directory FD. GNU tar does not dereference archive
    # symlinks, and subsequent off-host authentication rejects unsafe members.
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        require(stat.S_ISDIR(os.fstat(fd).st_mode) and Path(path).resolve()==Path(path),'unsafe MinIO source directory')
        encrypt_command(['tar','-C',f'/proc/self/fd/{fd}','-czf','-','.'],recipient,destination,timeout,pass_fds=(fd,))
    finally:os.close(fd)


def capture(*,root,lock_fd,journal,backend,handle,recipient,destination,timeout=MAX_SECONDS):
    """Actual stream under the same root lock and final Auth handle; no COMPLETE."""
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            isinstance(recipient,str) and recipient.startswith('age1') and len(recipient)<=128 and not any(x.isspace() for x in recipient) and
            type(timeout) in (int,float) and 0<timeout<=MAX_SECONDS,'invalid staged media capture')
    root=Path(root);destination=Path(destination);locked._guard(root,lock_fd,journal)
    return _capture_exact(transport=locked.SourceTransport(journal.identity.cluster_uid),
        guard=lambda:locked._guard(root,lock_fd,journal),backend=backend,handle=handle,
        recipient=recipient,destination=destination,timeout=timeout)


def _capture_exact(*,transport,guard,backend,handle,recipient,destination,timeout):
    """Internal identical MinIO task bracket; caller establishes exact scope/lock."""
    guard()
    parent=destination.parent;info=parent.stat(follow_symlinks=False)
    require(destination.name=='media-objects.tar.gz.age' and parent.is_absolute() and parent.resolve()==parent and
            stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not stat.S_IMODE(info.st_mode)&0o077,
            'private exact stage artifact directory required')
    before=checkpoint.capture(backend,handle,timeout=120)
    require(before.inventory.topology==q.expected_topology('ha'),'actual HA drain required')
    end=k.deadline(timeout)
    expected=observe(transport,end);require(_status(transport,expected,end)=='RUNNING','MinIO task not running before backup')
    # If pause is ambiguous, finally independently inspects this exact task;
    # never resume an unrelated replacement.
    try:
        _task(transport,expected,'pause',end)
        require(_status(transport,expected,end)=='PAUSED','MinIO was not actually paused')
        require(observe(transport,end)==expected,'MinIO identity changed before object capture')
        _encrypt(expected.path,recipient,destination,k.remaining(end))
        require(_status(transport,expected,end)=='PAUSED' and observe(transport,end)==expected,'MinIO changed during object capture')
    finally:
        recovery=k.deadline(60)
        require(observe(transport,recovery)==expected,'MinIO identity changed; explicit recovery required')
        status=_status(transport,expected,recovery)
        if status=='PAUSED':_task(transport,expected,'resume',recovery)
        require(_status(transport,expected,recovery)=='RUNNING','MinIO resume must be independently verified')
    after=checkpoint.capture(backend,handle,timeout=120)
    require(before.inventory==after.inventory and before.phase.identity==after.phase.identity and before.phase.watermark==after.phase.watermark,
            'HA drain or broker changed during media capture')
    guard()
    return expected
