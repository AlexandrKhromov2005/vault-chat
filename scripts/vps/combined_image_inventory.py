"""Pure image inventory for a quiesced combined-profile recovery backup.

Read deployment specifications as well as running Pods: scaled-to-zero
applications must not disappear from the recovery inventory. This neither
reads the Kubernetes API nor verifies local OCI image revision labels;
those are separate checks by the live capture/restore operator.
"""
import re
from scripts.vps import combined_backup_manifest as manifest,siem_staging

APP_NAMES=('auth','calls','chat','gateway','media','minio')
TAG=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')
MAX_ENV=65536

class InventoryError(ValueError):pass

def require(ok,message):
    if not ok:raise InventoryError(message)

def app_tag(text):
    require(isinstance(text,str) and 0<len(text.encode())<=MAX_ENV and '\x00' not in text,'invalid archived application selector')
    tags=[line.split('=',1)[1] for line in text.splitlines() if line.startswith('VAULT_IMAGE_TAG=')]
    require(len(tags)==1 and TAG.fullmatch(tags[0]),'missing or ambiguous archived application selector');return tags[0]

def workload_refs(items):
    require(isinstance(items,list) and items,'missing workload inventory')
    result=set()
    for item in items:
        require(isinstance(item,dict) and isinstance(item.get('spec'),dict),'invalid workload inventory entry')
        kind=item.get('kind');spec=item['spec']
        if kind in ('Deployment','StatefulSet','DaemonSet','Job','ReplicaSet'):
            spec=spec.get('template',{}).get('spec')
        elif kind=='CronJob':spec=spec.get('jobTemplate',{}).get('spec',{}).get('template',{}).get('spec')
        else:require(kind=='Pod','unexpected workload kind')
        require(isinstance(spec,dict) and isinstance(spec.get('containers'),list) and spec['containers'],'workload missing pod template')
        for field in ('containers','initContainers','ephemeralContainers'):
            containers=spec.get(field,[]);require(isinstance(containers,list),'invalid container list')
            for c in containers:
                x=c.get('image') if isinstance(c,dict) else None
                require(isinstance(x,str) and 0<len(x)<=256 and not any(ch.isspace() for ch in x),'invalid workload image reference');result.add(x)
    return result

def validate(images,pins,tag,preview_tag=None):
    require(isinstance(images,(list,set,tuple)) and bool(images) and isinstance(tag,str) and TAG.fullmatch(tag),'invalid image inventory or app tag')
    refs=set(images);require(len(refs)==len(images),'duplicate image reference')
    require(all(isinstance(x,str) and 0<len(x)<=256 and not any(ch.isspace() for ch in x) for x in refs),'invalid image reference')
    normal={x.removeprefix('docker.io/') for x in refs}
    require(isinstance(pins,tuple) and len(pins)==2 and set(pins)<=refs,'required CNPG pins absent')
    required={manifest.PIN,siem_staging.OPENSEARCH_IMAGE,siem_staging.COLLECTOR_IMAGE,*('vault-chat/'+name+':'+tag for name in APP_NAMES)}
    if preview_tag is not None:
        require(isinstance(preview_tag,str) and TAG.fullmatch(preview_tag),'invalid preview image tag');required.add('vault-chat/preview:'+preview_tag)
    require(required<=normal,'required application, NATS, SIEM or preview image references absent');return True
