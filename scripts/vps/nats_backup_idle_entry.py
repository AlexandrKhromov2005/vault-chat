"""Fixed real root idle backup source entry; independent RPC required."""
import argparse,fcntl,os,sys
from pathlib import Path
from scripts.vps import (nats_backup_idle_channel as channel,nats_backup_idle_coordinator as coordinator,
    nats_backup_idle_journal as ledger,cnpg_nats_source_entry as source,nats_combined_fresh_restore as fresh)

require=ledger.require
ROOT=ledger.ROOT


def operate(pin,client,cluster):
    require(type(pin) is channel.store.Pin and Path(cluster.ROOT)==ROOT,'fixed idle source pin/root required');ledger.entry.require_lock(ROOT)
    value=ledger.active.read(ROOT,scope='approved-real-provider')
    require(type(value) is ledger.active.CombinedProfile and value.runtime.scope=='approved-real-provider' and
        ledger.j.digest(value.encode())==pin.combined_sha256 and value.runtime.cluster_uid==pin.cluster_uid==fresh._uid(cluster) and
        value.runtime.deployed_commit==pin.deployed_commit and source.code_digest(source.code_files(ROOT))==pin.code_sha256,'exact independently pinned real idle runtime required')
    result=coordinator.run(cluster=cluster,code_sha256=pin.code_sha256,challenge=channel.store.edge.real.Challenge(**pin.challenge),
        positive_observer=client.baseline,outside_observer=client.outside_observer,direct_reader=client.direct_reader,outside_read=client.outside_read,
        retain=client.retain,offhost_authenticate=client.offhost_authenticate)
    client.finish(result)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--pin',required=True);val=parser.parse_args(argv);fd=read_fd=write_fd=None
    try:
        read_fd=os.dup(0);write_fd=os.dup(1);os.dup2(2,1);pin=channel.store.Pin.decode(val.pin.encode('ascii'))
        require(os.geteuid()==0 and Path.cwd()==ROOT,'fixed root idle execution required');source._directory(ROOT,private_dir=False)
        from scripts.vps import cluster
        require(Path(cluster.ROOT)==ROOT,'unexpected idle source root')
        fd=os.open(ROOT/'.vps.lock',os.O_RDWR|os.O_NOFOLLOW);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(8 not in (read_fd,write_fd),'idle operation lock descriptor collision')
        if fd!=8:os.dup2(fd,8,inheritable=False);os.close(fd);fd=8
        os.environ['VAULT_LOCK_HELD']='1';ledger.entry.require_lock(ROOT)
        client=channel.Client(channel.rpc.Channel(read_fd,write_fd),session=pin.session,probe_id=pin.probe_id);operate(pin,client,cluster);return 0
    except Exception:print('real idle backup source failed; edge state may be unconfirmed; independently reconcile durable intent without retry',file=sys.stderr);return 1
    finally:
        for item in (fd,read_fd,write_fd):
            if item is not None:os.close(item)

if __name__=='__main__':sys.exit(main())
