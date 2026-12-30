"""One independent pinned real-source drain and authenticated backup session."""
from dataclasses import asdict
import os
from pathlib import Path
import select
import subprocess
import time

from scripts.vps import (cnpg_nats_post_drain_channel as rpc,
                         cnpg_nats_post_fence_launcher as fence_launch)

source,t,j,d,artifacts=rpc.source,rpc.t,rpc.j,rpc.drain,rpc.artifacts
require=rpc.require
ROOT=source.ROOT
MAX_SECONDS=4200


def _command(ssh,pin):
    require(type(ssh) is t.PinnedSsh and ssh.user=='root','exact pinned root source SSH required')
    return ssh.command(['env','-i','-C',str(ROOT),
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME=/root',
        'PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1','python3','-B','-S','-X','pycache_prefix=/dev/null',
        '-m','scripts.vps.cnpg_nats_post_drain_entry','--pin',pin.encode().decode('ascii')])


def _prior_hashes(ssh,pin):
    fence_launch._hash(ssh,j.COMBINED_REAL_ACCEPTANCE_NAME,pin.fence_pin.candidate_sha256)
    fence_launch._hash(ssh,d.fence.ATTEMPT,pin.fence_attempt_sha256)
    fence_launch._hash(ssh,d.fence.PROOF,pin.fence_proof_sha256)


def launch(*,ssh,pin,observer,credentials,journal,prior_directory,fence_directory,evidence_directory,
           artifact_directory,age_identity,age_binary='age'):
    require(type(ssh) is t.PinnedSsh and ssh.user=='root' and type(pin) is rpc.Pin and
            type(observer) is t.probe.Probe and type(credentials) is t.probe.Credentials,'exact pinned SSH and prior independent observer required')
    pin=rpc.Pin.decode(pin.encode());old=pin.fence_pin;s=old.source_pin;observer._guard()
    require(observer._prepared is True and observer._attempted is True and observer._accepted_message_id is not None and
            observer._baseline is not None and observer.probe_id==s.probe_id and observer._baseline.isoformat()==s.baseline_at and
            asdict(observer.challenge)==s.challenge,'same independently accepted live Probe required')
    previous=rpc.prior.prior_store(prior_directory,old)
    fenced=rpc.prior.Store.reopen(fence_directory,pin=old,prior=previous,attempt_sha256=pin.fence_attempt_sha256,proof_sha256=pin.fence_proof_sha256)
    store=rpc.Store(evidence_directory,pin=pin,fenced=fenced,journal=journal)
    # Verify distinct safe artifact directory and key before the source can
    # commit a drain attempt. The actual Auth preflight is on the source.
    directory=Path(artifact_directory);key=Path(age_identity)
    require(directory not in (store.directory,fenced.directory,previous.directory) and key.is_absolute() and
            key.resolve()==key and not key.is_relative_to(directory),'distinct independent artifact directory and age identity required')
    fd=artifacts._directory(directory,source_side=False)
    try:require(not os.listdir(fd),'independent artifact directory must be fresh')
    finally:os.close(fd)
    with artifacts.meta._open_private(key) as stream:
        info=os.fstat(stream.fileno());require(0<info.st_size<=1024**2,'invalid independent age identity')
        key_fingerprint=artifacts.meta._fingerprint(info)
    launch=fence_launch.prior_launch;launch._check_code(ssh,s);launch._cluster(ssh,s.cluster_uid);_prior_hashes(ssh,pin)
    negative=observer.observe_fence();require(type(negative) is d.m.OutsideFence and negative.probe_id==s.probe_id and negative.reachable is False,
            'independent source edge must remain fenced')
    d.q._require_fresh(negative.observed_at,d.private._now(),'independent initial drain fence',code='invalid_real_migration_intent')
    proc=None
    try:
        proc=subprocess.Popen(_command(ssh,pin),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
        channel=rpc.rpc.Channel(proc.stdout.fileno(),proc.stdin.fileno())
        server=rpc.Server(channel,pin=pin,observer=observer,credentials=credentials,store=store,ssh=ssh,
                          artifact_directory=directory,age_identity=key,key_fingerprint=key_fingerprint,age_binary=age_binary)
        deadline=time.monotonic()+MAX_SECONDS
        while not server.finished:
            remaining=deadline-time.monotonic();require(remaining>0,'real source drain session timed out')
            ready,_,_=select.select([proc.stdout],[],[],remaining);require(bool(ready),'real source drain session timed out')
            server.serve_one()
        require(time.monotonic()<deadline and proc.wait(timeout=15)==0 and os.read(proc.stdout.fileno(),1)==b'',
                'real drain source process or framed stream did not complete')
        result=store.verify_complete();launch._cluster(ssh,s.cluster_uid);_prior_hashes(ssh,pin)
        fence_launch._hash(ssh,d.ATTEMPT,store.digests[rpc.KINDS[0]]);fence_launch._hash(ssh,d.NAME,result['candidate_sha256'])
        require(store.verify_complete()==result,'independently retained drain candidate changed')
        server.auth.verify_complete(server.checkpoint_pin,server.base_text)
        terminal={'status':'real-source-post-authenticated-backup-candidate',**result,'applications_resumed':True,
                  'activation':False,'restore_verified':False,'data_rollback':False}
        completion_sha=store._seal_completion(terminal)
        return {**terminal,'completion_sha256':completion_sha}
    except Exception:
        raise t.probe.ProbeError('real source drain session failed; reconcile durable intent without retry') from None
    finally:launch._close(proc)
