"""Launch the reviewed real source acceptance over pinned SSH.

The trusted operator holds the actual Probe in memory across the prior
positive control, source fence, and preparation of authenticated recovery
artifacts. This launcher consumes only that already-staged source. It never
substitutes a synthetic receipt, automatically reconnects, changes ordinary
profile markers, or exports canary credentials to the source process.
"""
from dataclasses import asdict
import os
from pathlib import Path
import select
import subprocess
import time

from scripts.vps import (
    cnpg_nats_observer_channel as rpc, cnpg_nats_source_entry as source,
)

t,c,m,j=rpc.t,rpc.c,rpc.m,rpc.j
require=t.require
LOCAL_ROOT=Path(__file__).resolve().parents[2]
MAX_SECONDS=900
SOURCE_ROOT=source.ROOT
SOURCE_CANDIDATE=SOURCE_ROOT/j.COMBINED_REAL_ACCEPTANCE_NAME


def _check_code(ssh,pin):
    files=source.code_files(LOCAL_ROOT)
    require(source.code_digest(files)==pin.code_sha256,'independent reviewed code differs')
    for path in ('scripts/__init__.py','scripts/vps/__init__.py','scripts/monitoring/__init__.py'):
        if path not in dict(files):
            name=str(SOURCE_ROOT/path)
            require(ssh.read(['test','!','-e',name])=='' and ssh.read(['test','!','-L',name])=='',
                    'unexpected source package initializer')
    # Bounded batches, no execution of code on the source to verify its code.
    for i in range(0,len(files),16):
        batch=files[i:i+16]
        paths=[str(SOURCE_ROOT/name) for name,_ in batch]
        expected=''.join(digest+'  '+path+'\n' for (_,digest),path in zip(batch,paths,strict=True))
        require(ssh.read(['sha256sum','--',*paths])==expected,'source reviewed module digest differs')
    # The source process additionally checks the full inventory (including
    # unexpected files) under its lock before reading any staged artifacts.


def _cluster(ssh,uid):
    require(ssh.read(['k3s','kubectl','get','namespace','kube-system','-o','jsonpath={.metadata.uid}'])==uid,
            'source cluster UID differs from independent pin')


def _command(ssh,pin):
    require(type(ssh) is t.PinnedSsh and ssh.user=='root','exact pinned root source SSH required')
    return ssh.command(['env','-i','-C',str(SOURCE_ROOT),
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        'HOME=/root','PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1',
        'python3','-B','-S','-X','pycache_prefix=/dev/null','-m',
        'scripts.vps.cnpg_nats_source_entry','--pin',pin.encode().decode('ascii')])


def _close(proc):
    if proc is None:return
    # EOF first, so that a source waiting for a receipt can run its local
    # containment path. Do not reconnect or send a second mutation request.
    if proc.stdin is not None:proc.stdin.close()
    if proc.poll() is None:
        try:proc.wait(timeout=120)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
    if proc.stdout is not None:proc.stdout.close()


def launch(*,ssh,pin,observer,credentials,evidence_directory):
    """Run one exact staged acceptance; return only after durable verification.

    The caller measured observer.prepare(credentials) before the original
    edge fence and retains the same live Probe and independent source pins.
    Nothing here creates or trusts a stage/paired receipt from its own hash.
    A failure is an unresolved operation, never permission to retry.
    """
    require(type(ssh) is t.PinnedSsh and ssh.user=='root' and type(pin) is source.Pin and
            type(observer) is t.probe.Probe and type(credentials) is t.probe.Credentials,
            'reviewed SSH, retained source pins and dedicated independent canary required')
    pin=source.Pin.decode(pin.encode())
    observer._guard()
    require(observer._prepared is True and observer._attempted is False and observer._baseline is not None and
            observer.probe_id==pin.probe_id and observer._baseline.isoformat()==pin.baseline_at and
            asdict(observer.challenge)==pin.challenge,'same independently measured positive baseline required')
    _check_code(ssh,pin);_cluster(ssh,pin.cluster_uid)
    negative=observer.observe_fence()
    require(type(negative) is m.OutsideFence and negative.probe_id==pin.probe_id and negative.reachable is False,
            'independent outside HTTPS must already be fenced')
    m.q._require_fresh(negative.observed_at,m.private._now(),'independent initial source fence',
                       code='invalid_real_migration_intent')
    store=t.EvidenceStore(evidence_directory,cluster_uid=pin.cluster_uid,probe_id=pin.probe_id,
         challenge_sha256=c.e._challenge(observer.challenge),source_pins={
         'runtime_identity_sha256':pin.runtime_sha256,'paired_sha256':pin.paired_sha256,
         'journal_sha256':pin.journal_sha256,'edge_identity_sha256':pin.edge_sha256})
    proc=None
    try:
        # Source stdio contains only bounded canonical RPC. Credentials never
        # enter command arguments, process stdin, SSH environment or receipts.
        proc=subprocess.Popen(_command(ssh,pin),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,bufsize=0)
        channel=rpc.Channel(proc.stdout.fileno(),proc.stdin.fileno())
        server=rpc.Server(channel,session=pin.session,observer=observer,credentials=credentials,store=store,ssh=ssh)
        server.baseline_requested=True
        deadline=time.monotonic()+MAX_SECONDS
        while not server.finished:
            remaining=deadline-time.monotonic()
            require(remaining>0,'source acceptance session timed out')
            ready,_,_=select.select([proc.stdout],[],[],remaining)
            require(bool(ready),'source acceptance session timed out')
            # A rejected request is visible to the source, which can still
            # ask for the negative fence while containing the exact HAProxy.
            server.serve_one()
        require(proc.wait(timeout=15)==0 and os.read(proc.stdout.fileno(),1)==b'',
                'source process or final framed stream did not complete')
        digest=store.verify_complete()
        _cluster(ssh,pin.cluster_uid)
        require(ssh.read(['sha256sum','--',str(SOURCE_CANDIDATE)])==digest+'  '+str(SOURCE_CANDIDATE)+'\n',
                'remote durable candidate differs from independent bytes')
        require(store.verify_complete()==digest,'independently retained candidate changed')
        return {'status':'real-source-cutover-accepted-candidate','candidate_sha256':digest,
                'activation':False,'restore_verified':False,'backup_verified':False}
    except Exception:
        raise t.probe.ProbeError('real source acceptance session failed; reconcile durable intent without retry') from None
    finally:
        observer._accepted_token=None
        _close(proc)
