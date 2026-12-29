"""Trusted independent launcher for a planned new real-source HTTPS fence.

This separate process follows only a successfully and independently retained
acceptance candidate, not an ambiguous exposure. It never uses an arbitrary
remote command, exports credentials, retries a patch or activates the profile.
"""
from dataclasses import asdict
import os
import select
import subprocess
import time

from scripts.vps import (cnpg_nats_post_fence_channel as rpc,
                         cnpg_nats_cutover_launcher as prior_launch)

t,j,f=rpc.t,rpc.j,rpc.f
require=rpc.require
ROOT=prior_launch.SOURCE_ROOT
MAX_SECONDS=600


def _command(ssh,pin):
    require(type(ssh) is t.PinnedSsh and ssh.user=='root','exact pinned root source SSH required')
    return ssh.command(['env','-i','-C',str(ROOT),
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        'HOME=/root','PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1',
        'python3','-B','-S','-X','pycache_prefix=/dev/null','-m',
        'scripts.vps.cnpg_nats_post_fence_entry','--pin',pin.encode().decode('ascii')])


def _hash(ssh,name,digest):
    path=str(ROOT/name)
    require(ssh.read(['sha256sum','--',path])==digest+'  '+path+'\n','remote durable planned fence chain differs')


def launch(*,ssh,pin,observer,credentials,prior_directory,evidence_directory):
    require(type(ssh) is t.PinnedSsh and ssh.user=='root' and type(pin) is rpc.Pin and
            type(observer) is t.probe.Probe and type(credentials) is t.probe.Credentials,
            'reviewed SSH and independently retained accepted canary required')
    pin=rpc.Pin.decode(pin.encode());s=pin.source_pin;observer._guard()
    require(observer._prepared is True and observer._attempted is True and observer._accepted_message_id is not None and
            observer._baseline is not None and observer.probe_id==s.probe_id and observer._baseline.isoformat()==s.baseline_at and
            asdict(observer.challenge)==s.challenge,'same independently accepted live Probe required')
    prior=rpc.prior_store(prior_directory,pin)
    prior_launch._check_code(ssh,s);prior_launch._cluster(ssh,s.cluster_uid)
    _hash(ssh,j.COMBINED_REAL_ACCEPTANCE_NAME,pin.candidate_sha256)
    store=rpc.Store(evidence_directory,pin=pin,prior=prior);proc=None
    try:
        proc=subprocess.Popen(_command(ssh,pin),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
        channel=rpc.rpc.Channel(proc.stdout.fileno(),proc.stdin.fileno())
        server=rpc.Server(channel,pin=pin,observer=observer,credentials=credentials,store=store,ssh=ssh)
        deadline=time.monotonic()+MAX_SECONDS
        while not server.finished:
            remaining=deadline-time.monotonic();require(remaining>0,'planned fence source session timed out')
            ready,_,_=select.select([proc.stdout],[],[],remaining);require(bool(ready),'planned fence source session timed out')
            server.serve_one()
        require(proc.wait(timeout=15)==0 and os.read(proc.stdout.fileno(),1)==b'','planned fence source process or final framed stream did not complete')
        result=store.verify_complete();prior_launch._cluster(ssh,s.cluster_uid)
        _hash(ssh,j.COMBINED_REAL_ACCEPTANCE_NAME,pin.candidate_sha256)
        _hash(ssh,f.ATTEMPT,result['attempt_sha256']);_hash(ssh,f.PROOF,result['proof_sha256'])
        require(store.verify_complete()==result,'independently retained planned fence chain changed')
        return {'status':'real-source-planned-post-fence',**result,'activation':False,
                'backup_verified':False,'restore_verified':False,'data_rollback':False}
    except Exception:
        raise t.probe.ProbeError('real planned fence session failed; reconcile durable intent without retry') from None
    finally:prior_launch._close(proc)
