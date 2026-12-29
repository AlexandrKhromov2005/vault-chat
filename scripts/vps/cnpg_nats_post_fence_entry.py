"""Fixed locked source process for the separately authorized planned fence."""
import argparse
import fcntl
import os
from pathlib import Path
import sys

from scripts.vps import cnpg_nats_post_fence_channel as rpc

source,f,m,j=rpc.source,rpc.f,rpc.m,rpc.j
require=rpc.require
ROOT=source.ROOT


def operate(pin,client,cluster):
    args=source.source_inputs(pin.source_pin,cluster)
    external_raw=client.prior_external(pin.external_sha256)
    result=f.begin(intent_sha256=pin.intent_sha256,start_sha256=pin.start_sha256,
                   candidate_sha256=pin.candidate_sha256,external_raw=external_raw,external_sha256=pin.external_sha256,
                   challenge=f.e.Challenge(**pin.source_pin.challenge),positive_observer=client.positive,
                   retain=client.retain,outside_observer=client.outside_observer,**args)
    client.finish(result)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--pin',required=True);value=parser.parse_args(argv)
    fd=None;read_fd=None;write_fd=None
    try:
        read_fd=os.dup(0);write_fd=os.dup(1);os.dup2(2,1)
        pin=rpc.Pin.decode(value.pin.encode('ascii'))
        require(os.geteuid()==0,'source execution must be root')
        from scripts.vps import cluster
        require(Path(cluster.ROOT)==ROOT and Path.cwd()==ROOT,'unexpected source root')
        source._directory(ROOT,private_dir=False)
        fd=os.open(ROOT/'.vps.lock',os.O_RDWR|os.O_NOFOLLOW);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(8 not in (read_fd,write_fd),'operation lock descriptor collision')
        if fd!=8:os.dup2(fd,8,inheritable=False);os.close(fd);fd=8
        os.environ['VAULT_LOCK_HELD']='1';m.entry.require_lock(ROOT)
        client=rpc.Client(rpc.rpc.Channel(read_fd,write_fd),session=pin.session,probe_id=pin.source_pin.probe_id)
        operate(pin,client,cluster);return 0
    except Exception:
        print('planned source fence failed; reconcile durable intent without retry',file=sys.stderr);return 1
    finally:
        for item in (fd,read_fd,write_fd):
            if item is not None:os.close(item)


if __name__=='__main__':sys.exit(main())
