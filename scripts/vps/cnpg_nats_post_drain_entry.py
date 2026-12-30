"""Fixed root-locked real post-drain source; no arbitrary commands or retries."""
import argparse
import fcntl
import os
from pathlib import Path
import sys
import time

from scripts.vps import cnpg_nats_post_drain_channel as rpc

source,d,artifacts=rpc.source,rpc.drain,rpc.artifacts
require=rpc.require
ROOT=source.ROOT


def operate(pin,client,cluster):
    fp=pin.fence_pin;sp=fp.source_pin
    args=source.source_inputs(sp,cluster)
    require(not any(os.path.lexists(Path(cluster.ROOT)/name) for name in (d.ATTEMPT,d.NAME)),
            'earlier real post-drain attempt requires reconciliation')
    ext=client.prior_external(fp.external_sha256)
    pins=dict(intent_sha256=fp.intent_sha256,start_sha256=fp.start_sha256,candidate_sha256=fp.candidate_sha256,
             external_raw=ext,external_sha256=fp.external_sha256,challenge=d.fence.e.Challenge(**sp.challenge),
             attempt_sha256=pin.fence_attempt_sha256,proof_sha256=pin.fence_proof_sha256,
             outside_observer=client.outside_observer,**args)
    d.fence.require_fenced(**pins)
    # Detect a stale/unavailable real provider before writing a durable attempt
    # or creating the stage. Nothing sends a notification or impersonates Auth.
    transport=d.target.TargetTransport(sp.cluster_uid);snapshot,states=d._ready(args,transport)
    backend=d.backend.Backend(transport);auth=next(s for s in states if s.name=='auth')
    health=d.q._read_consumer_health(backend,d.q._target_from_state(auth),None,time.monotonic()+30,
                                   d.q._resolve_clock(None),final=False)
    require(health.provider_last_success is not None,'fresh actual provider acceptance required before drain')
    provider=d.q.ProviderPreflight(auth.uid,health.observed_at,health.provider_last_success)
    d.q._require_provider_continuity(provider,auth.uid,health.observed_at,health.provider_last_success,ready=True)
    require(d._ready(args,transport)==(snapshot,states),'accepted application inventory changed during provider preflight')
    source._directory(source.INPUT_ROOT,private_dir=False);stage=artifacts.stage_path(pin.operation_id)
    stage.mkdir(mode=0o700);parent=os.open(source.INPUT_ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(parent)
    finally:os.close(parent)
    result=d.execute(lock_fd=8,stage_root=stage,operation_id=pin.operation_id,retain=client.retain,
                     base_authenticator=client.base,checkpoint_authenticator=client.checkpoint,**pins)
    client.finish(result)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--pin',required=True);value=parser.parse_args(argv)
    fd=None;read_fd=None;write_fd=None
    try:
        read_fd=os.dup(0);write_fd=os.dup(1);os.dup2(2,1)
        pin=rpc.Pin.decode(value.pin.encode('ascii'));require(os.geteuid()==0,'source execution must be root')
        from scripts.vps import cluster
        require(Path(cluster.ROOT)==ROOT and Path.cwd()==ROOT,'unexpected source root');source._directory(ROOT,private_dir=False)
        fd=os.open(ROOT/'.vps.lock',os.O_RDWR|os.O_NOFOLLOW);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(8 not in (read_fd,write_fd),'operation lock descriptor collision')
        if fd!=8:os.dup2(fd,8,inheritable=False);os.close(fd);fd=8
        os.environ['VAULT_LOCK_HELD']='1';d.m.entry.require_lock(ROOT)
        client=rpc.Client(rpc.rpc.Channel(read_fd,write_fd),session=pin.session,probe_id=pin.fence_pin.source_pin.probe_id)
        operate(pin,client,cluster);return 0
    except Exception:
        print('real source drain failed; reconcile durable intent without retry',file=sys.stderr);return 1
    finally:
        for item in (fd,read_fd,write_fd):
            if item is not None:os.close(item)


if __name__=='__main__':sys.exit(main())
