"""Explicit local K3s transport for the reviewed NATS quiesce backend.

No CLI, automatic target selection or migration entrypoint. A caller must
supply the expected kube-system UID after authorizing the exact cluster. Only
fixed Kubernetes metadata reads, bound direct Pod metrics/monitor reads,
exact CRI log/exit inspection and validated CAS replica patch are available.
"""
from __future__ import annotations

import http.client
import json
import math
import re
import selectors
import subprocess
import threading
import time

from scripts.vps import nats_quiesce as q,nats_quiesce_broker as broker,nats_quiesce_inventory as inv,nats_quiesce_stop as stop

MAX_OBJECT=8*1024*1024
MAX_LOG_BYTES=16*1024*1024
MAX_LOG_LINE=64*1024
MAX_RECEIPTS=4
UID=re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
POD=re.compile(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z')
CID=re.compile(r'containerd://([a-f0-9]{64})\Z')
KINDS=frozenset({'deployments','replicasets','pods','services','statefulsets','persistentvolumeclaims','endpointslices'})
MESSAGES={'gateway':('gateway transports drained',),'media':('media producers drained','media producers not drained'),
          'chat':('chat events drained','chat events not drained'),
          'auth':('auth push workers drained','auth push workers not drained')}


def fail(message,code='invalid_evidence'):
    raise q.QuiesceError(message,code=code)


def deadline(timeout):
    if isinstance(timeout,bool) or not isinstance(timeout,(int,float)) or not math.isfinite(timeout) or not 0<timeout<=q.MAX_TRANSITION_TIMEOUT_SECONDS:
        fail('invalid K3s operation deadline','timeout')
    return time.monotonic()+timeout


def remaining(end):
    t=end-time.monotonic()
    if t<=0:fail('K3s operation deadline exceeded','timeout')
    return t


def finish(proc):
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=2)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()
    if proc.stdout is not None and not proc.stdout.closed:proc.stdout.close()


def bounded_output(args,*,timeout,limit=MAX_OBJECT,data=None):
    end=deadline(timeout); proc=subprocess.Popen(args,stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                                                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
    timer=threading.Timer(timeout,proc.kill);timer.daemon=True;timer.start()
    try:
        if data is not None:
            if len(data)>65536:fail('Kubernetes patch exceeds bound')
            proc.stdin.write(data);proc.stdin.close()
        raw=proc.stdout.read(limit+1)
        if len(raw)>limit:fail('K3s response exceeds bound')
        if proc.wait(timeout=remaining(end))!=0:fail('authenticated K3s operation failed','transport_failed')
        return raw
    except (OSError,subprocess.SubprocessError) as exc:
        raise q.QuiesceError('bounded K3s operation failed',code='transport_failed') from exc
    finally:timer.cancel();finish(proc)


def strict_json(raw):
    try:return json.loads(raw,object_pairs_hook=inv._json_object_pairs,parse_constant=inv._reject_json_constant)
    except (ValueError,TypeError) as exc:raise q.QuiesceError('invalid K3s JSON',code='invalid_evidence') from exc


def validate_identity(identity):
    if not isinstance(identity,inv.ContainerIdentity) or identity.namespace!=q.NAMESPACE or identity.deployment_name not in q.FIXED_DEPLOYMENTS or identity.container_name!=identity.deployment_name or not isinstance(identity.pod_name,str) or not POD.fullmatch(identity.pod_name) or not isinstance(identity.container_id,str) or not CID.fullmatch(identity.container_id):
        fail('unexpected bound K3s application identity','unauthorized_workload')
    return identity


class DirectLogWatch:
    def __init__(self, process, identity):
        self.process=process;self.identity=identity;self.lines=[];self.failure=False;self.done=threading.Event();self.lock=threading.Lock()
        self.reader=threading.Thread(target=self._read,daemon=True);self.reader.start()

    def _read(self):
        total=0
        try:
            while True:
                line=self.process.stdout.readline(MAX_LOG_LINE+1)
                if not line:break
                total+=len(line)
                if len(line)>MAX_LOG_LINE or total>MAX_LOG_BYTES:
                    with self.lock:self.failure=True
                    break
                try:
                    x=json.loads(line)
                    if type(x) is not dict:continue
                    msg=x.get('msg');name=self.identity.deployment_name
                    if name=='calls':
                        if not isinstance(msg,str) or not msg.startswith('{'):continue
                        nested=json.loads(msg);matches=type(nested) is dict and nested.get('kind')=='calls_termination'
                    else:matches=isinstance(msg,str) and msg in MESSAGES.get(name,())
                except (ValueError,TypeError,UnicodeError):continue
                if matches:
                    with self.lock:
                        if len(self.lines)>=MAX_RECEIPTS:self.failure=True;break
                        self.lines.append(line)
        except (OSError,ValueError):
            with self.lock:self.failure=True
        finally:self.done.set()

    def finish(self,*,timeout):
        end=deadline(timeout)
        # Called only after independently observed runtime exit. The follower
        # should reach EOF; if it keeps following a dead container, collect for
        # a short bounded period then stop it, without inventing log evidence.
        self.done.wait(timeout=min(2.0,remaining(end)))
        if not self.done.is_set():
            self.process.terminate()
            self.done.wait(timeout=min(1.0,remaining(end)))
        if not self.done.is_set():fail('CRI log reader did not finish','unverified_receipt')
        with self.lock:
            if self.failure:fail('CRI log receipt collection exceeded bounds','unverified_receipt')
            return tuple(self.lines)

    def close(self):finish(self.process)


_CRI_FIELDS=('id','metadata','labels','state','exitCode','reason','message','createdAt','startedAt','finishedAt')


class DirectExitWatch:
    """Pre-arm a bounded exact-container CRI poll before requesting scale down."""
    def __init__(self,binary,identity,end):
        self.binary=binary;self.identity=identity;self.end=end
        self.ready=threading.Event();self.done=threading.Event();self.cancel=threading.Event()
        self.result=None;self.failure=None
        self.thread=threading.Thread(target=self._read,daemon=True);self.thread.start()

    def _read(self):
        cid=CID.fullmatch(self.identity.container_id).group(1)
        try:
            while not self.cancel.is_set():
                try:
                    document=strict_json(bounded_output([self.binary,'crictl','inspect',cid],timeout=min(2,remaining(self.end))))
                    status=document.get('status',{})
                    if status.get('id')!=cid:fail('CRI identity changed','unexpected_replacement')
                    state=status.get('state')
                    if state=='CONTAINER_RUNNING':self.ready.set()
                    if state in ('CONTAINER_EXITED','EXITED'):
                        if not self.ready.is_set():fail('CRI exit watcher never observed original running container','unverified_receipt')
                        self.result=json.dumps({'status':{k:status[k] for k in _CRI_FIELDS if k in status}})
                        return
                except q.QuiesceError as exc:
                    if exc.code not in ('transport_failed','timeout'):raise
                if remaining(self.end)<=0:break
                self.cancel.wait(min(.1,remaining(self.end)))
        except q.QuiesceError as exc:self.failure=exc
        except Exception:self.failure=q.QuiesceError('direct CRI observation failed',code='unverified_receipt')
        finally:self.done.set()

    def await_ready(self,*,timeout):
        if not self.ready.wait(timeout=timeout) or self.done.is_set():
            self.close();fail('direct CRI running identity not established','unverified_receipt')

    def finish(self,*,timeout):
        if not self.done.wait(timeout=timeout):fail('direct CRI exit observation timed out','unverified_receipt')
        if self.failure is not None:raise self.failure
        if self.result is None:fail('direct CRI exit observation missing','unverified_receipt')
        return self.result

    def close(self):
        self.cancel.set();self.thread.join(timeout=3)
        if self.thread.is_alive():fail('direct CRI exit watcher cleanup failed','unverified_receipt')


class K3sTransport:
    def __init__(self, cluster_uid: str, *, k3s='/usr/local/bin/k3s'):
        if not isinstance(cluster_uid,str) or not UID.fullmatch(cluster_uid):fail('explicit trusted K3s cluster UID required','unauthorized_workload')
        self.cluster_uid=cluster_uid;self.binary=k3s
        self._cluster(deadline(10))

    def _cluster(self,end):
        raw=bounded_output([self.binary,'kubectl','get','namespace','kube-system','-o','json'],timeout=min(10,remaining(end)))
        obj=strict_json(raw)
        if (type(obj) is not dict or obj.get('kind')!='Namespace' or obj.get('metadata',{}).get('name')!='kube-system' or obj.get('metadata',{}).get('uid')!=self.cluster_uid):
            fail('K3s cluster UID differs from explicit target','unauthorized_workload')

    def _pod(self,pod_name,pod_uid,container_name,container_id,restarts,end):
        if not isinstance(pod_name,str) or not POD.fullmatch(pod_name) or not isinstance(container_id,str) or not CID.fullmatch(container_id):fail('invalid runtime target','unauthorized_workload')
        self._cluster(end)
        obj=strict_json(bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'get','pod',pod_name,'-o','json'],timeout=min(10,remaining(end))))
        m=obj.get('metadata',{});status=obj.get('status',{})
        if (m.get('uid')!=pod_uid or m.get('name')!=pod_name or m.get('namespace')!=q.NAMESPACE or m.get('deletionTimestamp') is not None or status.get('phase')!='Running'):
            fail('runtime Pod differs from trusted identity','unexpected_replacement')
        found=[c for c in status.get('containerStatuses',[]) if c.get('name')==container_name]
        if len(found)!=1 or found[0].get('containerID')!=container_id or found[0].get('restartCount')!=restarts or found[0].get('ready') is not True:
            fail('runtime container differs from trusted identity','unexpected_replacement')

    def read_list(self,kind,namespace,*,timeout):
        if namespace!=q.NAMESPACE or kind not in KINDS:fail('unexpected K3s inventory scope','unauthorized_workload')
        end=deadline(timeout);self._cluster(end)
        return bounded_output([self.binary,'kubectl','-n',namespace,'get',kind,'-o','json'],timeout=remaining(end))

    def read_broker(self,identity,*,timeout):
        if not isinstance(identity,broker.Broker) or identity.pod not in set(q.expected_topology('standalone').broker_pods+q.expected_topology('ha').broker_pods):fail('unexpected broker target','unauthorized_workload')
        end=deadline(timeout);self._pod(identity.pod,identity.pod_uid,'nats',identity.container_id,identity.restart_count,end)
        path=broker.HA_JSZ_PATH if identity.pod in q.expected_topology('ha').broker_pods else broker.JSZ_PATH
        raw=bounded_output([self.binary,'kubectl','-n',q.NAMESPACE,'exec',identity.pod,'-c','nats','--','wget','-qO-',path],timeout=remaining(end),limit=broker.m.MAX_MONITORING_BYTES)
        self._pod(identity.pod,identity.pod_uid,'nats',identity.container_id,identity.restart_count,end);return raw

    def read_metrics(self,identity,*,timeout):
        identity=validate_identity(identity)
        if identity.deployment_name not in ('auth','chat'):fail('unexpected metrics target','unauthorized_workload')
        end=deadline(timeout);self._pod(identity.pod_name,identity.pod_uid,identity.container_name,identity.container_id,identity.restart_count,end)
        p=subprocess.Popen([self.binary,'kubectl','-n',q.NAMESPACE,'port-forward','--address','127.0.0.1','pod/'+identity.pod_name,':9100'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(p.stdout,selectors.EVENT_READ);line=b''
                while b'\n' not in line:
                    if not selector.select(timeout=remaining(end)):fail('metrics forward not ready','transport_failed')
                    import os
                    byte=os.read(p.stdout.fileno(),1)
                    if not byte or len(line)>=256:fail('unexpected metrics forward status','transport_failed')
                    line+=byte
            m=re.fullmatch(rb'Forwarding from 127\.0\.0\.1:([0-9]{1,5}) -> 9100\r?\n',line)
            if not m or not 1<=int(m.group(1))<=65535 or p.poll() is not None:fail('unexpected bound metrics forward','transport_failed')
            conn=http.client.HTTPConnection('127.0.0.1',int(m.group(1)),timeout=remaining(end))
            try:
                conn.request('GET','/metrics');response=conn.getresponse();raw=response.read(256*1024+1)
                if response.status!=200 or len(raw)>256*1024:fail('metrics response not successful or bounded','transport_failed')
            finally:conn.close()
            self._pod(identity.pod_name,identity.pod_uid,identity.container_name,identity.container_id,identity.restart_count,end)
            return raw
        finally:finish(p)

    def watch_receipt(self,identity,*,timeout):
        return self._watch_receipt(identity,timeout=timeout,auth_only=False)

    def watch_final_auth_receipt(self,identity,*,timeout):
        return self._watch_receipt(identity,timeout=timeout,auth_only=True)

    def _watch_receipt(self,identity,*,timeout,auth_only):
        identity=validate_identity(identity)
        if identity.deployment_name not in ((q.AUTH_DEPLOYMENT,) if auth_only else q.STOP_ORDER):fail('unexpected receipt target','unauthorized_workload')
        end=deadline(timeout);self._pod(identity.pod_name,identity.pod_uid,identity.container_name,identity.container_id,identity.restart_count,end)
        cid=CID.fullmatch(identity.container_id).group(1)
        process=subprocess.Popen([self.binary,'crictl','logs','-f',cid],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
        watch=DirectLogWatch(process,identity)
        time.sleep(min(.2,remaining(end)))
        if process.poll() is not None:watch.close();fail('direct CRI log stream not established','unverified_receipt')
        return watch

    def scale_patch(self,namespace,name,operations,*,timeout):
        return self._scale_patch(namespace,name,operations,timeout=timeout,auth_only=False)

    def scale_final_auth_patch(self,namespace,operations,*,timeout):
        return self._scale_patch(namespace,q.AUTH_DEPLOYMENT,operations,timeout=timeout,auth_only=True)

    def _scale_patch(self,namespace,name,operations,*,timeout,auth_only):
        if namespace!=q.NAMESPACE or name not in ((q.AUTH_DEPLOYMENT,) if auth_only else q.STOP_ORDER) or type(operations) is not list or len(operations)!=4:
            fail('unexpected scale patch scope','unauthorized_workload')
        expected=[('test','/metadata/uid'),('test','/metadata/resourceVersion'),('test','/spec/replicas'),('replace','/spec/replicas')]
        for op,(kind,path) in zip(operations,expected,strict=True):
            if type(op) is not dict or set(op)!={'op','path','value'} or op['op']!=kind or op['path']!=path:fail('unexpected scale CAS patch structure','unauthorized_workload')
        uid=operations[0]['value'];rv=operations[1]['value'];before=operations[2]['value'];after=operations[3]['value'];count=inv.EXPECTED_REPLICAS[name]
        if (not isinstance(uid,str) or not UID.fullmatch(uid) or not isinstance(rv,str) or not rv.isdecimal() or len(rv)>128
                or type(before) is not int or type(after) is not int or {before,after}!={0,count}):fail('invalid scale CAS values','unauthorized_workload')
        end=deadline(timeout);self._cluster(end)
        bounded_output([self.binary,'kubectl','-n',namespace,'patch','deployment',name,'--type=json','--patch-file=/dev/stdin','-o','name'],timeout=remaining(end),limit=4096,data=json.dumps(operations).encode())

    def watch_exit(self,identity,*,timeout):
        return self._watch_exit(identity,timeout=timeout,auth_only=False)

    def watch_final_auth_exit(self,identity,*,timeout):
        return self._watch_exit(identity,timeout=timeout,auth_only=True)

    def _watch_exit(self,identity,*,timeout,auth_only):
        identity=validate_identity(identity)
        if identity.deployment_name not in ((q.AUTH_DEPLOYMENT,) if auth_only else q.STOP_ORDER):fail('unexpected exit target','unauthorized_workload')
        end=deadline(timeout)
        self._pod(identity.pod_name,identity.pod_uid,identity.container_name,identity.container_id,identity.restart_count,end)
        watch=DirectExitWatch(self.binary,identity,end)
        try:watch.await_ready(timeout=min(10,remaining(end)));return watch
        except Exception:watch.close();raise

    def wait_cri_exit(self,identity,*,timeout):
        identity=validate_identity(identity)
        if identity.deployment_name not in q.STOP_ORDER:fail('unexpected exit target','unauthorized_workload')
        end=deadline(timeout);cid=CID.fullmatch(identity.container_id).group(1)
        self._cluster(end)
        while True:
            try:
                data=strict_json(bounded_output([self.binary,'crictl','inspect',cid],timeout=min(5,remaining(end))))
                status=data.get('status',{})
                if status.get('id')!=cid:fail('CRI identity changed','unexpected_replacement')
                if status.get('state') in ('CONTAINER_EXITED','EXITED'):
                    # No raw runtime env, mounts, or private credentials escape.
                    fields=('id','metadata','labels','state','exitCode','reason','message','createdAt','startedAt','finishedAt')
                    return json.dumps({'status':{k:status[k] for k in fields if k in status}})
            except q.QuiesceError as exc:
                if exc.code not in ('transport_failed','timeout'):raise
            time.sleep(min(.5,remaining(end)))
