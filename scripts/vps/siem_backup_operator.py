"""Explicit off-host native SIEM backup CLI (manual, not cron/activation).

Requires a trusted private kubeconfig/context, known cluster and current Pod
UID, operator TLS files and matching age identity. Nothing discovers or selects
a production target automatically. Creates only a fresh private encrypted local
bundle and verified receipt; external immutable transfer is separate.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
import re
import selectors
import ssl
import subprocess
import sys
import threading
import time

from scripts.vps import siem_bundle_capture as bundle
from scripts.vps import siem_bundle_verify as verify
from scripts.vps import siem_operator_transport as transport
from scripts.vps import siem_snapshot_api as snapshot


class OperatorError(ValueError):
    """Sanitized operator CLI refusal."""


def _fail(message: str):
    raise OperatorError(message)


class KubectlAccess:
    def __init__(self,kubeconfig: str,context: str,kubectl: str='kubectl'):
        if not isinstance(context,str) or not re.fullmatch(r'[A-Za-z0-9._:/@-]{1,253}',context):
            _fail('explicit Kubernetes context is required')
        self.kubeconfig=os.path.abspath(kubeconfig)
        with verify._open_private(self.kubeconfig) as f:
            self.initial=verify._fingerprint(os.fstat(f.fileno()))
        self.prefix=[kubectl,'--kubeconfig',self.kubeconfig,'--context',context]
        self.forward=None;self.port=None

    def _check_config(self):
        with verify._open_private(self.kubeconfig) as f:
            if verify._fingerprint(os.fstat(f.fileno()))!=self.initial:
                _fail('trusted kubeconfig changed during operation')

    def _run(self,args,*,timeout):
        self._check_config()
        p=subprocess.Popen([*self.prefix,*args],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
        timer=threading.Timer(timeout,p.kill);timer.daemon=True;timer.start()
        try:
            data=p.stdout.read(transport.MAX_RESPONSE+1)
            if len(data)>transport.MAX_RESPONSE or p.wait(timeout=5)!=0:
                _fail('bounded authenticated Kubernetes operation failed')
        finally:
            timer.cancel()
            if p.poll() is None:p.kill();p.wait()
            p.stdout.close()
        self._check_config();return data

    def get(self,kind,name,namespace):
        if (kind,name,namespace)!=('namespace','kube-system',None) and not (namespace==transport.NAMESPACE and kind in ('statefulset','pod','persistentvolumeclaim','configmap') and isinstance(name,str) and re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,252}',name)):
            _fail('unexpected Kubernetes metadata scope')
        args=(['-n',namespace] if namespace else [])+['get',kind,name,'-o','json']
        return json.loads(self._run(args,timeout=20),object_pairs_hook=transport._unique_pairs)

    def _exec_args(self,pod,container,args):
        if pod!=transport.POD or container!=transport.CONTAINER:
            _fail('unexpected Kubernetes exec target')
        return ['-n',transport.NAMESPACE,'exec',pod,'-c',container,'--',*args]

    def exec(self,pod,container,args,*,timeout):
        if len(args)!=6 or args[:2]!=['sh','-ec'] or args[2]!=transport.PREPARE_SCRIPT or args[3]!='repo' or args[4]!=transport.receipt.REPOSITORY_ROOT or not re.fullmatch(re.escape(transport.receipt.REPOSITORY_ROOT)+r'/[0-9]{8}T[0-9]{6}Z',args[5]):_fail('unexpected repository preparation command')
        # Only the reviewed source adapter supplies arguments. No shell is
        # invoked on this operator host or constructed from arbitrary user text.
        self._run(self._exec_args(pod,container,args),timeout=timeout)

    def stream(self,pod,container,args):
        if len(args)!=6 or args[:2]!=['tar','-C'] or args[3:]!=['-czf','-','repository'] or not re.fullmatch(re.escape(transport.receipt.REPOSITORY_ROOT)+r'/[0-9]{8}T[0-9]{6}Z',args[2]):_fail('unexpected repository export command')
        self._check_config()
        return subprocess.Popen([*self.prefix,*self._exec_args(pod,container,args)],
                                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)

    def forward_port(self):
        self._check_config()
        if self.forward is not None:
            if self.forward.poll() is not None or self.port is None:_fail('Pod forward has ended')
            return self.port
        # Kubectl allocates an available loopback port itself. A TLS-verified
        # request immediately follows; never expose or reuse a service IP.
        p=subprocess.Popen([*self.prefix,'-n',transport.NAMESPACE,'port-forward','--address','127.0.0.1',
                            'pod/'+transport.POD,':9200'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                           start_new_session=True)
        self.forward=p
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(p.stdout,selectors.EVENT_READ)
                deadline=time.monotonic()+20;raw=b''
                while b'\n' not in raw:
                    remaining=deadline-time.monotonic()
                    if remaining<=0 or not selector.select(timeout=remaining):_fail('Pod port forward did not become ready')
                    next_byte=os.read(p.stdout.fileno(),1)
                    if not next_byte or len(raw)>=256:_fail('invalid Pod forward status')
                    raw+=next_byte
            match=re.fullmatch(rb'Forwarding from 127\.0\.0\.1:([0-9]{1,5}) -> 9200\r?\n',raw)
            if not match or not 1<=int(match.group(1))<=65535 or p.poll() is not None:
                _fail('unexpected Pod port forward identity')
            self.port=int(match.group(1))
            # Discard subsequent status-only output to prevent a pipe stall.
            def drain():
                try:
                    while p.stdout.read(4096):pass
                except (OSError,ValueError):pass
            thread=threading.Thread(target=drain,daemon=True);thread.start()
            return self.port
        except BaseException:
            self.close();raise

    def close(self):
        if self.forward is not None:
            p=self.forward;self.forward=None;self.port=None
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=10)
                except subprocess.TimeoutExpired:p.kill();p.wait()
            if p.stdout is not None:p.stdout.close()


def make_tls(ca: str, cert: str, key: str) -> ssl.SSLContext:
    # The explicitly chosen operator TLS files are private and retained while
    # OpenSSL loads them; no secrets are copied to the cluster or logged.
    with ExitStack() as stack:
        paths=[]
        for path in (ca,cert,key):
            f=stack.enter_context(verify._open_private(path));paths.append(f'/proc/self/fd/{f.fileno()}')
        context=ssl.create_default_context(cafile=paths[0]);context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=paths[1],keyfile=paths[2]);return context


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('kubeconfig','context','cluster-uid','pod-uid','tls-ca','tls-cert','tls-key','directory','recipient','identity'):
        p.add_argument('--'+arg,required=True)
    p.add_argument('--kubectl',default='kubectl');p.add_argument('--age-binary',default='age')
    args=p.parse_args(argv);access=None
    try:
        access=KubectlAccess(args.kubeconfig,args.context,args.kubectl)
        context=make_tls(args.tls_ca,args.tls_cert,args.tls_key)
        # Validate the local backup prerequisites before creating a snapshot.
        if not re.fullmatch(r'age1[0-9a-z]{58}',args.recipient):_fail('expected an explicit age X25519 recipient')
        with verify._open_private(args.identity) as identity:
            probe=subprocess.run([args.age_binary,'-r',args.recipient],input=b'',stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15)
            if probe.returncode!=0 or not 1<=len(probe.stdout)<=4096:_fail('age recipient probe failed')
            fd=identity.fileno();check=subprocess.run([args.age_binary,'-d','-i',f'/proc/self/fd/{fd}'],input=probe.stdout,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,pass_fds=(fd,),timeout=15,start_new_session=True)
            if check.returncode!=0 or check.stdout:_fail('age identity does not match recipient')
        root=os.open(args.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            verify._owned_private(os.fstat(root),directory=True)
            space=os.fstatvfs(root)
            if space.f_bavail*space.f_frsize<=bundle.MIN_FREE_BYTES:_fail('insufficient local encrypted storage reserve')
        finally:os.close(root)
        if not re.fullmatch(r'age1[0-9a-z]{58}',args.recipient):_fail('expected an explicit age X25519 recipient')
        bound=transport.OperatorTransport(access,context,cluster_uid=args.cluster_uid,pod_uid=args.pod_uid)
        bid=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        if os.path.lexists(os.path.join(args.directory,bid)):_fail('backup directory already exists')
        captured=snapshot.capture_snapshot(bound,bid)
        result=bundle.export_verified_bundle(captured,bid,args.directory,args.recipient,args.identity,
                                            bound.export_repository,age_binary=args.age_binary,
                                            verify_source=bound.assert_stable)
        print(f'SIEM encrypted local bundle verified: {result.archive.index_count} indices, {result.archive.regular_files} files')
        return 0
    except (ValueError,OSError,subprocess.SubprocessError):
        print('SIEM operator backup refused: target, transport, local prerequisites or verification failed; no completion implied.',file=sys.stderr)
        return 1
    finally:
        if access is not None:access.close()

if __name__=='__main__':raise SystemExit(main())
