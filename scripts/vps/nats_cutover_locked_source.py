"""One bounded, journaled source-broker transition at a time.

Not a CLI or a production activation path. The coordinator must supply the
verified backup checkpoint and hold the existing host lock continuously.
An uncertain mutation leaves the old journal intact for explicit recovery.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import time

from scripts.vps import (
    cnpg_activation_entry as entry, cnpg_active_profile as active,
    nats_backup_watermark as watermark, nats_cutover_journal as j,
    nats_cutover_operations as op, nats_cutover_storage as storage,
    nats_quiesce as q, nats_quiesce_broker as broker,
    nats_quiesce_k3s as k, nats_quiesce_read as read,
)

REMOVED = ('statefulset/nats', 'service/nats-metrics', 'service/nats')
STEPS = {
    'applications_quiesced': ('standalone_stopped', None, None, ()),
    'standalone_stopped': ('standalone_controller_removed', 'StatefulSet', 'nats', REMOVED[:1]),
    'standalone_controller_removed': ('standalone_metrics_removed', 'Service', 'nats-metrics', REMOVED[:2]),
    'standalone_metrics_removed': ('standalone_resources_removed', 'Service', 'nats', REMOVED),
}
KINDS = {'statefulsets':'statefulsets', 'services':'services', 'pods':'pods',
         'claims':'persistentvolumeclaims', 'slices':'endpointslices'}


def fail(message, code='invalid_cutover_action'):
    raise q.QuiesceError(message, code=code)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


@dataclass(frozen=True)
class QuiescedCheckpoint:
    """Bind the final application-stop evidence, backup and zero watermark."""
    backup_sha256: str
    shutdown_sha256: str
    broker_identity: tuple
    watermark: watermark.Watermark

    def digest(self):
        if not (isinstance(self.backup_sha256,str) and j.SHA.fullmatch(self.backup_sha256)
                and isinstance(self.shutdown_sha256,str) and j.SHA.fullmatch(self.shutdown_sha256)
                and type(self.broker_identity) is tuple and len(self.broker_identity)==1
                and all(isinstance(x,str) and x for x in self.broker_identity)
                and type(self.watermark) is watermark.Watermark):
            fail('invalid final backup checkpoint')
        return j.digest(canonical(asdict(self)))


class SourceTransport(k.K3sTransport):
    """Fixed local Kubernetes operations, no arbitrary path or request input."""
    def volumes(self, *, timeout):
        end=k.deadline(timeout); self._cluster(end)
        return k.bounded_output([self.binary,'kubectl','get','persistentvolumes','-o','json'],
                                timeout=k.remaining(end))

    def apply_source(self, request, *, timeout):
        if type(request) is not op.Request:
            fail('reviewed source request required')
        path='/apis/apps/v1/namespaces/vault-chat/statefulsets/nats'
        services={f'/api/v1/namespaces/vault-chat/services/{name}' for name in j.SERVICES}
        body=request.body
        if request.method=='PATCH' and request.path==path:
            expected=[('test','/metadata/uid'),('test','/metadata/resourceVersion'),
                      ('test','/spec/replicas'),('replace','/spec/replicas')]
            if (type(body) is not list or len(body)!=4 or
                any(type(x) is not dict or set(x)!={'op','path','value'} or
                    (x['op'],x['path'])!=pair for x,pair in zip(body,expected)) or
                not isinstance(body[0]['value'],str) or not j.UID.fullmatch(body[0]['value']) or
                not isinstance(body[1]['value'],str) or not op.RV.fullmatch(body[1]['value']) or
                type(body[2]['value']) is not int or body[2]['value']!=1 or
                type(body[3]['value']) is not int or body[3]['value']!=0):
                fail('invalid exact standalone scale request')
            args=['-n',q.NAMESPACE,'patch','statefulset','nats','--type=json',
                  '--patch-file=/dev/stdin','-o','name']
        elif request.method=='DELETE' and request.path in {path,*services}:
            pre=body.get('preconditions') if type(body) is dict else None
            if (type(pre) is not dict or set(pre)!={'uid','resourceVersion'} or
                not isinstance(pre['uid'],str) or not j.UID.fullmatch(pre['uid']) or
                not isinstance(pre['resourceVersion'],str) or not op.RV.fullmatch(pre['resourceVersion']) or
                body!={'apiVersion':'v1','kind':'DeleteOptions','preconditions':pre,
                       'propagationPolicy':'Foreground'}):
                fail('invalid exact standalone delete request')
            args=['delete','--raw='+request.path,'-f','-']
        else:
            fail('source mutation outside fixed resource scope')
        end=k.deadline(timeout); self._cluster(end)
        k.bounded_output([self.binary,'kubectl',*args],timeout=k.remaining(end),
                         limit=k.MAX_OBJECT,data=canonical(body))
        self._cluster(end)


def _guard(root, lock_fd, expected):
    if os.geteuid()!=0 or not isinstance(expected,j.Journal):
        fail('root operation lock and durable journal required')
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(d)
        if info.st_uid!=0 or stat.S_IMODE(info.st_mode)&0o022:
            fail('unsafe operation directory')
        j._require_lock(d,lock_fd,0)
        try:os.stat(j.NEXT_NAME,dir_fd=d,follow_symlinks=False)
        except FileNotFoundError:pass
        else:fail('interrupted journal write requires explicit recovery')
        if j.read_at(root)!=expected:fail('durable journal changed')
        marker=entry.secure_read(root/'.env.cnpg',active.MAX_MARKER_BYTES,private=True)
        if j.digest(marker)!=expected.identity.cnpg_marker_sha256:
            fail('active CNPG marker changed')
        active.parse_active_profile(marker)
        if entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()!=expected.identity.deployed_commit:
            fail('deployed source revision changed')
    finally:os.close(d)


def _inventory(transport, expected, end):
    before=read.collect_inventory(transport,timeout=min(30,k.remaining(end)))
    op.require_applications_stopped(expected,before.snapshot.states)
    raw={name:transport.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(end)))
         for name,kind in KINDS.items()}
    raw['pvs']=transport.volumes(timeout=min(30,k.remaining(end)))
    after=read.collect_inventory(transport,timeout=min(30,k.remaining(end)))
    op.require_applications_stopped(expected,after.snapshot.states)
    if before.versions!=after.versions:
        fail('stopped application inventory changed during broker read')
    return after.snapshot.states,raw


def _object(raw, key, api, kind, name):
    return broker._objects(raw[key],api,kind)[name][0]


def _verify_inactive(expected, removed, raw):
    storage.verify_standalone_inactive(original=op._original(expected),
        controller_uid=expected.identity.standalone_controller_uid,
        service_uids=expected.identity.standalone_services,removed_resources=removed,**raw)


def _expected_source_termination(transport, expected, broker_identity, end, error):
    """Only wait for the known source Pod to disappear after a successful scale.

    The general inventory parser correctly refuses terminating objects. Do
    not weaken that parser or ignore a terminating application. Read the
    full Pod list and admit only the original source broker, or its absence
    if it disappeared between lists. The next full inventory still has to
    pass, and no mutation is resent.
    """
    if (broker_identity is None or error.code!='invalid_inventory'
            or str(error)!='Pod is terminating'):
        return False
    raw=transport.read_list('pods',q.NAMESPACE,timeout=min(30,k.remaining(end)))
    obj=k.strict_json(raw)
    if (type(obj) is not dict or obj.get('kind') not in ('List','PodList')
            or type(obj.get('items')) is not list or
            obj.get('metadata',{}).get('continue')):
        return False
    seen=False
    for pod in obj['items']:
        if type(pod) is not dict or type(pod.get('metadata')) is not dict:
            return False
        meta=pod['metadata']
        if meta.get('deletionTimestamp') is None:
            continue
        owners=meta.get('ownerReferences',[])
        if (seen or pod.get('kind')!='Pod' or meta.get('namespace')!=q.NAMESPACE
            or meta.get('name')!=broker_identity.pod or meta.get('uid')!=broker_identity.pod_uid
            or type(owners) is not list or len(owners)!=1 or
            not isinstance(owners[0],dict) or owners[0].get('kind')!='StatefulSet'
            or owners[0].get('name')!='nats' or
            owners[0].get('uid')!=expected.identity.standalone_controller_uid
            or owners[0].get('controller') is not True):
            return False
        seen=True
    return True


def run_source_step(*,root:Path,lock_fd:int,expected:j.Journal,
                    checkpoint:QuiescedCheckpoint,timeout:float=120):
    """Issue at most one mutation, then persist its verified postcondition.

    On failure or lost response never resend and never infer success from
    an absent object. The pending journal blocks ordinary operations.
    """
    if (not isinstance(expected,j.Journal) or expected.phase not in STEPS or
        type(checkpoint) is not QuiescedCheckpoint or
        checkpoint.backup_sha256!=expected.identity.verified_backup_receipt_sha256 or
        dict(expected.evidence).get('applications_quiesced')!=checkpoint.digest()):
        fail('verified final backup checkpoint does not match pending journal')
    root=Path(root);end=k.deadline(timeout)
    _guard(root,lock_fd,expected)
    target=SourceTransport(expected.identity.cluster_uid)
    phase,kind,name,removed=STEPS[expected.phase]
    states,raw=_inventory(target,expected,end)
    retiring_broker=None
    if kind is None:
        evidence=storage.verify('prepare',**raw)
        retiring_broker=evidence.topology.brokers[0]
        # Re-read the exact same broker three times directly. No new queue
        # messages, sequence movement or broker replacement since backup.
        samples=[]
        for index in range(3):
            if index:
                # The strict drain verifier requires at least one full second
                # between server observations; consecutive HTTP reads alone
                # are usually much faster. Never shorten this for a timeout.
                if k.remaining(end)<1.1:
                    fail('bounded source observation interval unavailable',code='timeout')
                time.sleep(1.1)
            samples.append(target.read_broker(evidence.topology.brokers[0],
                       timeout=min(30,k.remaining(end))))
        try:
            observed=watermark.phase(samples,observed_at=datetime.now(timezone.utc),topology='standalone')
        except watermark.WatermarkError:
            fail('direct source broker watermark observation rejected',code='invalid_nats_observation')
        if (observed.identity,observed.watermark)!=(checkpoint.broker_identity,checkpoint.watermark):
            fail('source broker watermark changed since verified backup')
        states,raw=_inventory(target,expected,end)
        if storage.verify('prepare',**raw)!=evidence:
            fail('source broker or retained storage changed during checkpoint')
        req=op.scale_standalone_to_zero(expected,states,
            _object(raw,'statefulsets','apps/v1','StatefulSet','nats'),**raw)
    else:
        key,api=('statefulsets','apps/v1') if kind=='StatefulSet' else ('services','v1')
        req=op.delete_standalone_resource(expected,states,kind=kind,name=name,
            observed=_object(raw,key,api,kind,name),**raw)
    _guard(root,lock_fd,expected)
    target.apply_source(req,timeout=min(30,k.remaining(end)))
    # Poll for actual controller / EndpointSlice convergence, never reissue.
    while True:
        _guard(root,lock_fd,expected)
        try:
            states,post=_inventory(target,expected,end)
        except q.QuiesceError as error:
            if not _expected_source_termination(target,expected,retiring_broker,end,error):
                raise
            time.sleep(min(.5,k.remaining(end)));continue
        try:_verify_inactive(expected,removed,post)
        except q.QuiesceError:
            time.sleep(min(.5,k.remaining(end)));continue
        break
    _guard(root,lock_fd,expected)
    receipt=j.digest(canonical({'previous':j.digest(expected.encode()),
        'phase':phase,'request':j.digest(canonical(asdict(req))),
        'inventory':{name:j.digest(value.encode() if isinstance(value,str) else value)
                     for name,value in sorted(post.items())}}))
    updated=expected.advance(phase,receipt)
    j.write_at(root,expected,updated,lock_fd=lock_fd)
    return updated
