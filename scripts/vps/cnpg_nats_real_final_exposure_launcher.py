"""Independent pinned final real HTTPS exposure session; no marker activation."""
from dataclasses import asdict
import os
import select
import subprocess
import time

from scripts.vps import (cnpg_nats_real_final_exposure_channel as rpc,
                         cnpg_nats_post_drain_launcher as drain_launch)

source,t,j,final=rpc.source,rpc.t,rpc.j,rpc.final
require=rpc.require
ROOT=source.ROOT
MAX_SECONDS=1200


def _command(ssh,pin):
    require(type(ssh) is t.PinnedSsh and ssh.user=='root','exact pinned root source SSH required')
    return ssh.command(['env','-i','-C',str(ROOT),
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME=/root',
        'PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1','python3','-B','-S','-X','pycache_prefix=/dev/null',
        '-m','scripts.vps.cnpg_nats_real_final_exposure_entry','--pin',pin.encode().decode('ascii')])


def _source_hashes(ssh,pin):
    drain_launch._prior_hashes(ssh,pin.drain_pin);check=drain_launch.fence_launch._hash
    check(ssh,final.d.ATTEMPT,pin.drain_attempt_sha256);check(ssh,final.d.NAME,pin.backup_candidate_sha256)


def launch(*,ssh,pin,observer,credentials,record,journal,original_pair_raw,stage_raw,replay_raw,paired_raw,gateway_reads,
           prior_directory,fence_directory,drain_directory,evidence_directory):
    require(type(ssh) is t.PinnedSsh and ssh.user=='root' and type(pin) is rpc.Pin and
            type(observer) is t.probe.Probe and type(credentials) is t.probe.Credentials,'exact pinned SSH and prior independent observer required')
    pin=rpc.Pin.decode(pin.encode());p=pin.drain_pin;old=p.fence_pin;s=old.source_pin;observer._guard()
    require(observer._prepared is True and observer._attempted is True and observer._accepted_message_id is not None and
            observer._baseline is not None and observer.probe_id==s.probe_id and observer._baseline.isoformat()==s.baseline_at and
            asdict(observer.challenge)==s.challenge,'same independently accepted live Probe required')
    prior=rpc.drain_rpc.prior.prior_store(prior_directory,old)
    fenced=rpc.drain_rpc.prior.Store.reopen(fence_directory,pin=old,prior=prior,attempt_sha256=p.fence_attempt_sha256,proof_sha256=p.fence_proof_sha256)
    drained=rpc.drain_rpc.Store.reopen(drain_directory,pin=p,fenced=fenced,journal=journal,completion_sha256=pin.completion_sha256)
    inputs=rpc.Inputs(pin=pin,drained=drained,record=record,journal=journal,original_pair_raw=original_pair_raw,
                             stage_raw=stage_raw,replay_raw=replay_raw,paired_raw=paired_raw,gateway_reads=gateway_reads)
    store=rpc.Store(evidence_directory,inputs=inputs)
    launch=drain_launch.fence_launch.prior_launch;launch._check_code(ssh,s);launch._cluster(ssh,s.cluster_uid);_source_hashes(ssh,pin)
    negative=observer.observe_fence();require(type(negative) is final.m.OutsideFence and negative.probe_id==s.probe_id and negative.reachable is False,
            'independent final source edge must remain fenced')
    final.q._require_fresh(negative.observed_at,final.private._now(),'independent initial final fence',code='invalid_real_migration_intent')
    proc=None
    try:
        proc=subprocess.Popen(_command(ssh,pin),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
        channel=rpc.rpc.Channel(proc.stdout.fileno(),proc.stdin.fileno());server=rpc.Server(channel,pin=pin,observer=observer,credentials=credentials,store=store,ssh=ssh)
        deadline=time.monotonic()+MAX_SECONDS
        while not server.finished:
            remaining=deadline-time.monotonic();require(remaining>0,'final source exposure session timed out')
            ready,_,_=select.select([proc.stdout],[],[],remaining);require(bool(ready),'final source exposure session timed out');server.serve_one()
        require(proc.wait(timeout=15)==0 and os.read(proc.stdout.fileno(),1)==b'','final source process or framed stream did not complete')
        result=store.verify_complete();launch._cluster(ssh,s.cluster_uid);_source_hashes(ssh,pin)
        check=drain_launch.fence_launch._hash
        for name,kind in ((final.INTENT,rpc.KINDS[1]),(final.START,rpc.KINDS[2]),(final.NAME,rpc.KINDS[4])):check(ssh,name,store.digests[kind])
        for name in (final.STOP,'.env.cnpg-nats-active','.env.nats_ha'):
            path=str(ROOT/name);require(ssh.read(['test','!','-e',path])=='' and ssh.read(['test','!','-L',path])=='','unexpected final containment or active marker')
        launch._check_code(ssh,s);require(store.verify_complete()==result,'independent final exposure candidate changed')
        result={'status':'real-source-final-exposure-candidate',**result,'activation':False,'data_rollback':False}
        return {**result,'completion_sha256':store._seal_completion(result)}
    except Exception:
        raise t.probe.ProbeError('real source final exposure session failed; reconcile durable intent without retry') from None
    finally:
        observer._accepted_token=None;launch._close(proc)
