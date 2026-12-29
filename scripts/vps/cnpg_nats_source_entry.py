"""Authenticated source process for the final real HA cutover acceptance.

Inputs are reviewed, pre-staged artifacts; this entry point cannot stage a
source, run a provider challenge, activate a combined profile, or restore data.
The independent observer must already have retained the paired proof and the
same-endpoint positive baseline before the existing edge fence was applied.
"""
from dataclasses import asdict, dataclass
from datetime import datetime
import argparse
import fcntl
import os
from pathlib import Path
import stat
import sys

from scripts.vps import (
    cnpg_nats_observer_channel as rpc, cnpg_nats_stage_render as render,
    nats_quiesce_k3s as k,
)

t,c,m,j,private=rpc.t,rpc.c,rpc.m,rpc.j,rpc.private
require=t.require
ROOT=Path('/opt/vault-chat')
INPUT_ROOT=Path('/var/lib/vault-chat')
MAX_RENDER=2*1024*1024


@dataclass(frozen=True)
class Pin:
    session:str
    cluster_uid:str
    probe_id:str
    baseline_at:str
    runtime_sha256:str
    paired_sha256:str
    journal_sha256:str
    edge_sha256:str
    challenge:dict
    code_sha256:str

    def __post_init__(self):
        require(m.identity.matches(j.UID,self.cluster_uid) and all(
            m.identity.matches(j.SHA,getattr(self,key)) for key in
            ('session','probe_id','runtime_sha256','paired_sha256','journal_sha256',
             'edge_sha256','code_sha256')), 'exact independently retained source pins required')
        require(type(self.challenge) is dict and set(self.challenge)==
                {'old_message_sha256','attachment_sha256','new_message_sha256'},
                'exact prebound challenge required')
        c.e._challenge(c.e.Challenge(**self.challenge))
        try: baseline=datetime.fromisoformat(self.baseline_at)
        except (ValueError,TypeError):raise t.probe.ProbeError('invalid pinned baseline timestamp') from None
        require(baseline.tzinfo is not None and baseline.isoformat()==self.baseline_at,
                'canonical independently retained baseline timestamp required')

    def encode(self):
        return private._canonical(asdict(self))

    @classmethod
    def decode(cls,raw):
        require(type(raw) is bytes and 0<len(raw)<=4096,'bounded source pin required')
        value=k.strict_json(raw)
        require(type(value) is dict and set(value)==set(cls.__dataclass_fields__),'source pin schema differs')
        result=cls(**value)
        require(result.encode()==raw,'source pin must be canonical')
        return result


def code_files(root):
    """Exact reviewed Python modules for this source/observer implementation."""
    root=Path(root)
    paths=[]
    require(not os.path.lexists(root/'scripts/__init__.py'),'unexpected scripts package initializer')
    if os.geteuid()==0:_directory(root/'scripts',private_dir=False)
    for dirname in ('scripts/vps','scripts/monitoring'):
        directory=root/dirname
        require(directory.resolve()==directory and directory.is_dir(),'reviewed module directory differs')
        if os.geteuid()==0:_directory(directory,private_dir=False)
        for path in sorted(directory.glob('*.py')):
            info=path.lstat()
            require(path.resolve()==path and stat.S_ISREG(info.st_mode) and info.st_nlink==1 and
                    0<info.st_size<=MAX_RENDER and not stat.S_IMODE(info.st_mode)&0o022 and
                    (os.geteuid()!=0 or (info.st_uid,info.st_gid)==(0,0)),
                    'unsafe reviewed module')
            paths.append((str(path.relative_to(root)),j.digest(path.read_bytes())))
    require(len(paths)>0 and len(paths)<=256,'reviewed module inventory differs')
    return tuple(paths)


def code_digest(files):
    return j.digest(private._canonical([list(x) for x in files]))


def _directory(path, *, private_dir):
    st=path.lstat()
    require(path.resolve()==path and stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_gid==0 and
            not stat.S_IMODE(st.st_mode)&(0o077 if private_dir else 0o022),
            'unsafe source cutover directory')


def source_inputs(pin,cluster):
    """Read only fixed root-private files, already authenticated by the observer."""
    root=Path(cluster.ROOT);require(root==ROOT,'standard deployment root required')
    m.entry.require_lock(root)
    require(code_digest(code_files(root))==pin.code_sha256,'source reviewed code differs')
    _directory(INPUT_ROOT,private_dir=False)
    directory=INPUT_ROOT/('nats-real-cutover-'+pin.session)
    _directory(directory,private_dir=True)
    def read(name,limit):
        return private._read(directory,name,limit)
    record=m.identity.decode(read('runtime.json',m.identity.MAX_BYTES),expected_sha256=pin.runtime_sha256)
    require(record.scope==m.SCOPE and record.origin=='migration' and record.cluster_uid==pin.cluster_uid,
            'exact approved real staged source required')
    journal=j.read_at(root)
    require(type(journal) is j.Journal and j.digest(journal.encode())==pin.journal_sha256 and
            journal.identity.cluster_uid==pin.cluster_uid and journal.phase=='ha_clients_staged',
            'live staged journal differs from pin')
    marker=private._read(root,'.env.cnpg',4096)
    require(j.digest(marker)==record.cnpg_marker_sha256,'source CNPG marker differs')
    source,ha=(k.strict_json(read(name,MAX_RENDER)) for name in ('source.json','ha.json'))
    require(render.digest(source)==record.standalone_render_sha256 and render.digest(ha)==record.ha_render_sha256,
            'reviewed source and HA renders differ')
    paired_raw=read('paired.json',private.MAX_BYTES)
    m.pair.verify_runtime_pair(raw=paired_raw,expected_sha256=pin.paired_sha256,
                              record=record,journal=journal,scope=m.SCOPE)
    edge_raw=read('edge.json',private.MAX_BYTES)
    edge_doc=k.strict_json(edge_raw)
    require(type(edge_doc) is dict and set(edge_doc)==set(m.edge.EdgeIdentity.__dataclass_fields__) and
            private._canonical(edge_doc)==edge_raw,'invalid pinned edge identity')
    edge_id=m.edge.EdgeIdentity(**edge_doc)
    require(m.edge.identity_digest(edge_id)==pin.edge_sha256 and edge_id.journal_sha256==pin.journal_sha256,
            'exact source HAProxy identity differs')
    m.edge_intent.require_bound(root,identity=edge_id,journal=journal,scope=m.SCOPE,probe_id=pin.probe_id)
    persisted=k.strict_json(private._read(root,j.EDGE_FENCE_INTENT_NAME))
    require(persisted['baseline_at']==pin.baseline_at,'source edge intent baseline differs from independent observation')
    return dict(cluster=cluster,record=record,journal=journal,marker_raw=marker,source=source,ha=ha,
                paired_raw=paired_raw,paired_sha256=pin.paired_sha256,edge_identity=edge_id,probe_id=pin.probe_id)


def operate(pin,client,cluster):
    args=source_inputs(pin,cluster)
    challenge=c.e.Challenge(**pin.challenge)
    result=c.execute(challenge=challenge,challenge_sha256=c.e._challenge(challenge),
         retain=client.retain,outside_observer=client.outside_observer,outside_acceptance=client.outside_acceptance,
         gateway_reader=client.gateway_reader,**args)
    # Durable source candidate is now written and re-read by execute().
    client.finish(result)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pin',required=True)
    value=parser.parse_args(argv)
    fd=None;read_fd=None;write_fd=None
    try:
        # Keep child logs strictly off the structured protocol stream.
        read_fd=os.dup(0);write_fd=os.dup(1);os.dup2(2,1)
        pin=Pin.decode(value.pin.encode('ascii'))
        require(os.geteuid()==0,'source execution must be root')
        from scripts.vps import cluster
        require(Path(cluster.ROOT)==ROOT and Path.cwd()==ROOT,'unexpected source root')
        _directory(ROOT,private_dir=False)
        fd=os.open(ROOT/'.vps.lock',os.O_RDWR|os.O_NOFOLLOW)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(8 not in (read_fd,write_fd),'operation lock descriptor collision')
        if fd!=8:
            os.dup2(fd,8,inheritable=False);os.close(fd);fd=8
        os.environ['VAULT_LOCK_HELD']='1'
        m.entry.require_lock(ROOT)
        client=rpc.Client(rpc.Channel(read_fd,write_fd),session=pin.session,probe_id=pin.probe_id)
        operate(pin,client,cluster)
        return 0
    except Exception:
        # No secret-bearing exception, traceback, config, or receipt in stderr.
        print('real source acceptance failed; reconcile durable intent without retry',file=sys.stderr)
        return 1
    finally:
        for item in (fd,read_fd,write_fd):
            if item is not None:os.close(item)


if __name__=='__main__':sys.exit(main())
