"""Fixed root-locked real final HTTPS exposure source, not a profile commit."""
import argparse
import fcntl
import os
from pathlib import Path
import sys

from scripts.vps import cnpg_nats_real_final_exposure_channel as rpc

source,final=rpc.source,rpc.final
require=rpc.require
ROOT=source.ROOT


def operate(pin,client,cluster):
    p=pin.drain_pin;sp=p.fence_pin.source_pin;args=source.source_inputs(sp,cluster)
    docs={kind:client.document(kind,pin.doc_hash(kind)) for kind in rpc.DOCS}
    restore=dict(drain_pin=p,attempt_sha256=pin.drain_attempt_sha256,candidate_sha256=pin.backup_candidate_sha256,
             completion_raw=docs['completion'],completion_sha256=pin.completion_sha256,stage_raw=docs['stage'],stage_sha256=pin.stage_sha256,
             replay_raw=docs['replay'],replay_sha256=pin.replay_sha256,new_paired_raw=docs['pair'],new_paired_sha256=pin.new_pair_sha256,
             gateway_reads=rpc._gateway_reads(docs['gateway-reads']),recipient_uid=pin.recipient_uid,new_message_sha256=pin.new_message_sha256,
             external_raw=docs['external'])
    result=final.expose(lock_fd=8,restore=restore,retain=client.retain,outside_confirm_accepted=client.confirm,
                        gateway_reader=client.gateway_reader,outside_observer=client.outside_observer,**args)
    require(result['restore_proof_sha256']==pin.restore_proof_sha256,'final source restored proof differs from independent pin')
    client.finish(result)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--pin',required=True);val=parser.parse_args(argv)
    fd=None;read_fd=None;write_fd=None
    try:
        read_fd=os.dup(0);write_fd=os.dup(1);os.dup2(2,1)
        pin=rpc.Pin.decode(val.pin.encode('ascii'));require(os.geteuid()==0,'source execution must be root')
        from scripts.vps import cluster
        require(Path(cluster.ROOT)==ROOT and Path.cwd()==ROOT,'unexpected source root');source._directory(ROOT,private_dir=False)
        fd=os.open(ROOT/'.vps.lock',os.O_RDWR|os.O_NOFOLLOW);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(8 not in (read_fd,write_fd),'operation lock descriptor collision')
        if fd!=8:os.dup2(fd,8,inheritable=False);os.close(fd);fd=8
        os.environ['VAULT_LOCK_HELD']='1';final.m.entry.require_lock(ROOT)
        client=rpc.Client(rpc.rpc.Channel(read_fd,write_fd),session=pin.session,probe_id=pin.drain_pin.fence_pin.source_pin.probe_id)
        operate(pin,client,cluster);return 0
    except Exception:
        print('real source final exposure failed; reconcile durable intent without retry',file=sys.stderr);return 1
    finally:
        for item in (fd,read_fd,write_fd):
            if item is not None:os.close(item)


if __name__=='__main__':sys.exit(main())
