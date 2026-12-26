"""Bound the SIEM snapshot API/export to a reviewed live Kubernetes identity.

This is an operator-side adapter; its Access implementation supplies an already
trusted Kubernetes API connection and a Pod-bound loopback port-forward. No
service discovery, automatic credential access or production selection occurs
here. Admin TLS material stays at the operator, not in Kubernetes/SSH commands.
"""
from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import re
import ssl
import subprocess
from typing import Protocol

from scripts.vps import siem_backup_receipt as receipt
from scripts.vps import siem_staging as staging

NAMESPACE = 'vault-siem'
POD = 'opensearch-0'
STATEFULSET = 'opensearch'
CONTAINER = 'opensearch'
PREPARE_SCRIPT='set -eu; test -d "$1"; test ! -L "$1"; test ! -e "$2"; test ! -L "$2"; mkdir -m700 "$2"; mkdir -m700 "$2/repository"'
MAX_RESPONSE = 4 * 1024 * 1024
UID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
CONTAINER_ID = re.compile(r'containerd://[a-f0-9]{64}\Z')


class TransportError(ValueError):
    """Sanitized refusal of an unexpected target or transport response."""


class Access(Protocol):
    def get(self, kind: str, name: str, namespace: str | None) -> dict: ...
    def exec(self, pod: str, container: str, args: list[str], *, timeout: int) -> None: ...
    def stream(self, pod: str, container: str, args: list[str]) -> subprocess.Popen: ...
    def forward_port(self) -> int: ...


@dataclass(frozen=True)
class BoundTarget:
    cluster_uid: str
    statefulset_uid: str
    pod_uid: str
    runtime_id: str
    restarts: int
    pvc_uid: str
    pvc_volume: str
    config_uid: str


def _fail(message: str):
    raise TransportError(message)


def _meta(obj, kind, name, namespace):
    if type(obj) is not dict or obj.get('kind') != kind:
        _fail('unexpected Kubernetes resource kind')
    meta=obj.get('metadata')
    if (type(meta) is not dict or meta.get('name')!=name or meta.get('namespace')!=namespace
            or meta.get('deletionTimestamp') is not None or not isinstance(meta.get('uid'),str)
            or not UID.fullmatch(meta['uid'])):
        _fail('unexpected or terminating Kubernetes resource identity')
    return meta


def _one(items, name):
    if type(items) is not list:_fail('expected bounded Kubernetes resource list')
    selected=[item for item in items if type(item) is dict and item.get('name')==name]
    if len(selected)!=1:_fail('missing or duplicate Kubernetes resource member')
    return selected[0]


def inventory(access: Access, expected_cluster_uid: str, expected_pod_uid: str) -> BoundTarget:
    """Inspect the exact backup-enabled Pod without accessing Secret objects."""
    if not isinstance(expected_cluster_uid,str) or not UID.fullmatch(expected_cluster_uid) or not isinstance(expected_pod_uid,str) or not UID.fullmatch(expected_pod_uid):
        _fail('explicit trusted cluster and Pod UIDs required')
    try:
        cluster_meta=_meta(access.get('namespace','kube-system',None),'Namespace','kube-system',None)
        if cluster_meta['uid']!=expected_cluster_uid:_fail('Kubernetes cluster UID differs from explicit target')
        sts=access.get('statefulset',STATEFULSET,NAMESPACE); sm=_meta(sts,'StatefulSet',STATEFULSET,NAMESPACE)
        if type(sts['spec'].get('replicas')) is not int or sts['spec']['replicas']!=1 or type(sts['status'].get('readyReplicas')) is not int or sts['status']['readyReplicas']!=1:
            _fail('OpenSearch StatefulSet is not ready with one reviewed member')
        pod=access.get('pod',POD,NAMESPACE); pm=_meta(pod,'Pod',POD,NAMESPACE)
        if pm['uid']!=expected_pod_uid:_fail('OpenSearch Pod UID differs from explicit target')
        owners=pm.get('ownerReferences')
        if (type(owners) is not list or len(owners)!=1 or owners[0].get('kind')!='StatefulSet'
                or owners[0].get('name')!=STATEFULSET or owners[0].get('uid')!=sm['uid']
                or owners[0].get('controller') is not True):_fail('OpenSearch Pod owner identity changed')
        spec=pod['spec']; status=pod['status']
        if spec.get('hostNetwork',False) is not False or status.get('phase')!='Running':
            _fail('unexpected OpenSearch Pod network or runtime state')
        ready=[x for x in status.get('conditions',[]) if x.get('type')=='Ready']
        if len(ready)!=1 or ready[0].get('status')!='True':_fail('OpenSearch Pod is not ready')
        opensearch=_one(spec['containers'],CONTAINER)
        if opensearch.get('image')!=staging.OPENSEARCH_IMAGE:_fail('OpenSearch image is not the reviewed pinned image')
        sec=opensearch.get('securityContext',{}); pod_sec=spec.get('securityContext',{})
        if (pod_sec.get('runAsNonRoot') is not True or pod_sec.get('runAsUser')!=1000
                or sec.get('allowPrivilegeEscalation') is not False or sec.get('readOnlyRootFilesystem') is not True):
            _fail('OpenSearch security context changed')
        cs=_one(status['containerStatuses'],CONTAINER); cid=cs.get('containerID'); restarts=cs.get('restartCount')
        if (not isinstance(cid,str) or not CONTAINER_ID.fullmatch(cid) or cs.get('ready') is not True
                or 'running' not in cs['state'] or type(restarts) is not int or restarts<0):
            _fail('OpenSearch runtime identity is not ready')
        mount=_one(opensearch['volumeMounts'],'backup-repository')
        if mount.get('mountPath')!=receipt.REPOSITORY_ROOT or mount.get('readOnly',False) is not False or 'subPath' in mount:
            _fail('OpenSearch snapshot repository mount differs from reviewed profile')
        vol=_one(spec['volumes'],'backup-repository')
        if vol.get('persistentVolumeClaim',{}).get('claimName')!=staging.BACKUP_PVC_NAME:
            _fail('OpenSearch snapshot repository is not the reviewed PVC')
        pvc=access.get('persistentvolumeclaim',staging.BACKUP_PVC_NAME,NAMESPACE); cm=_meta(pvc,'PersistentVolumeClaim',staging.BACKUP_PVC_NAME,NAMESPACE)
        volume=pvc['spec'].get('volumeName')
        if (pvc['spec'].get('accessModes')!=['ReadWriteOnce'] or pvc['status'].get('phase')!='Bound'
                or not isinstance(volume,str) or not volume or len(volume)>253):_fail('snapshot repository PVC not uniquely bound')
        config=_one(spec['volumes'],'config').get('configMap',{}).get('name')
        if not isinstance(config,str) or staging._config_map_role(config)!='opensearch':_fail('unexpected OpenSearch config identity')
        cfg=access.get('configmap',config,NAMESPACE); cmeta=_meta(cfg,'ConfigMap',config,NAMESPACE)
        staging._validate_repository_config(cfg['data']['opensearch.yml'],backup=True)
        return BoundTarget(cluster_meta['uid'],sm['uid'],pm['uid'],cid,restarts,cm['uid'],volume,cmeta['uid'])
    except (AttributeError,KeyError,TypeError,staging.SiemStagingError) as exc:
        raise TransportError('malformed or unexpected OpenSearch backup target') from exc


class OperatorTransport:
    def __init__(self, access: Access, context: ssl.SSLContext, *, cluster_uid: str, pod_uid: str):
        if not isinstance(context,ssl.SSLContext) or context.verify_mode!=ssl.CERT_REQUIRED or not context.check_hostname or context.minimum_version<ssl.TLSVersion.TLSv1_2:
            _fail('verified TLS with hostname checking is required')
        self.access=access;self.context=context;self.cluster_uid=cluster_uid;self.pod_uid=pod_uid
        self.bound=inventory(access,cluster_uid,pod_uid)
        self.port=access.forward_port()
        if type(self.port) is not int or not 1<=self.port<=65535:_fail('invalid trusted loopback forward')
        self.location=None

    def assert_stable(self):
        if inventory(self.access,self.cluster_uid,self.pod_uid)!=self.bound:
            _fail('OpenSearch target was replaced during snapshot operation')
        if self.access.forward_port()!=self.port:_fail('trusted Pod forward changed during operation')

    def request(self, method, path, body=None, *,timeout=30):
        if not isinstance(path,str) or len(path)>512:
            _fail('unexpected snapshot API request')
        if path=='/_cat/indices/vault-siem-*?format=json&h=index,pri':
            if method!='GET' or body is not None:_fail('invalid daily index request')
        else:
            match=re.fullmatch(r'/_snapshot/vault-siem-repo-([0-9]{8}t[0-9]{6}z)(.*)',path)
            if not match:_fail('unexpected snapshot API request')
            backup_id=match.group(1).upper();receipt.timestamp(backup_id); suffix=match.group(2)
            prepared=self.location==f'{receipt.REPOSITORY_ROOT}/{backup_id}/repository'
            if method=='GET' and suffix in ('','/_all') and body is None and (not suffix or prepared):pass
            elif method=='PUT' and suffix=='' and prepared and body=={'type':'fs','settings':{'location':self.location}}:pass
            elif method=='PUT' and suffix==f'/vault-siem-{backup_id.lower()}?wait_for_completion=true' and prepared and type(body) is dict:
                if set(body)!={'indices','ignore_unavailable','include_global_state','partial'} or body['ignore_unavailable'] is not False or body['include_global_state'] is not False or body['partial'] is not False or not isinstance(body['indices'],str):_fail('unexpected snapshot request body')
                receipt._validate_indices(body['indices'].split(','))
            elif method=='DELETE' and suffix=='' and prepared and body is None:pass
            else:_fail('snapshot API request exceeds capture scope')
        if not isinstance(timeout,int) or not 1<=timeout<=600:_fail('unexpected snapshot API timeout')
        self.assert_stable()
        conn=http.client.HTTPSConnection('127.0.0.1',self.port,context=self.context,timeout=timeout)
        headers={'Accept':'application/json'}; payload=None
        if body is not None:
            payload=json.dumps(body,separators=(',',':'),allow_nan=False).encode();headers['Content-Type']='application/json'
        try:
            conn.request(method,path,body=payload,headers=headers)
            response=conn.getresponse(); raw=response.read(MAX_RESPONSE+1);status=response.status
            if len(raw)>MAX_RESPONSE:_fail('snapshot API response exceeds bound')
            result=json.loads(raw,object_pairs_hook=_unique_pairs) if raw else None
        except (OSError,ValueError,http.client.HTTPException) as exc:
            raise TransportError('verified snapshot HTTPS request failed') from exc
        finally:conn.close()
        self.assert_stable()
        return status,result

    def prepare_empty_repository(self, location):
        if not isinstance(location,str) or not re.fullmatch(re.escape(receipt.REPOSITORY_ROOT)+r'/[0-9]{8}T[0-9]{6}Z/repository',location) or self.location is not None:
            _fail('unexpected or repeated snapshot directory')
        receipt.timestamp(location.split('/')[-2]); self.assert_stable()
        self.access.exec(POD,CONTAINER,['sh','-ec',PREPARE_SCRIPT,'repo',receipt.REPOSITORY_ROOT,location.rsplit('/',1)[0]],timeout=30)
        self.location=location;self.assert_stable()

    def export_repository(self, location):
        if location!=self.location or location is None:_fail('export does not match the prepared repository')
        self.assert_stable()
        return self.access.stream(POD,CONTAINER,['tar','-C',location.rsplit('/',1)[0],'-czf','-','repository'])


def _unique_pairs(pairs):
    out={}
    for key,value in pairs:
        if key in out:_fail('duplicate snapshot API response key')
        out[key]=value
    return out
