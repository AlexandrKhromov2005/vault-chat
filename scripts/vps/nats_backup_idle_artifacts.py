"""Bounded pinned SSH transfer of only the exact encrypted idle backup files.

The independently observed operation must still hold the actual root lock,
be in the real committed post-reopen phase, and match the pinned candidate.
No arbitrary path, plaintext, age identity, restore or activation channel.
"""
from dataclasses import asdict,dataclass
from datetime import datetime
import argparse,fcntl,os,stat,struct,subprocess,sys,time
from pathlib import Path
from scripts.vps import (nats_backup_idle_journal as ledger,nats_backup_idle_base as base,
    nats_backup_idle_media as media,nats_backup_idle_authenticate as auth,cnpg_nats_post_drain_artifacts as framed,
    nats_quiesce_k3s as k,cnpg_nats_source_entry as source,cnpg_nats_cutover_launcher as launch)

require=ledger.require
j,private=ledger.j,ledger.private
NAMES=('backup-candidate.json',base.SIDE,*framed.BASE_FILES)

@dataclass(frozen=True)
class Pin:
    operation_id:str
    intent_sha256:str
    candidate_sha256:str
    exposed_sha256:str
    backup_id:str
    manifest_sha256:str
    archive_bytes:int
    checkpoint_ciphertext_sha256:str
    checkpoint_ciphertext_bytes:int
    code_sha256:str

    def __post_init__(self):
        require(all(type(s) is str and j.SHA.fullmatch(s) for s in (self.operation_id,self.intent_sha256,self.candidate_sha256,self.exposed_sha256,self.manifest_sha256,self.checkpoint_ciphertext_sha256,self.code_sha256)) and
            type(self.archive_bytes) is int and 0<self.archive_bytes<=framed.MAX_ARCHIVE and type(self.checkpoint_ciphertext_bytes) is int and 0<self.checkpoint_ciphertext_bytes<=private.MAX_BYTES+4096,'invalid exact idle artifact pin')
        base.receipt.timestamp(self.backup_id)

    def encode(self):return private._canonical(asdict(self))

    @classmethod
    def decode(cls,raw):
        require(type(raw) is bytes and 0<len(raw)<=4096,'invalid idle artifact pin length');obj=k.strict_json(raw)
        require(type(obj) is dict and set(obj)==set(cls.__dataclass_fields__),'idle artifact pin schema differs');pin=cls(**obj);require(pin.encode()==raw,'noncanonical idle artifact pin');return pin


def _intent(raw):
    obj=k.strict_json(raw);keys=set(ledger.Intent.__dataclass_fields__)|{'version','kind','scope','activation','backup_verified'}
    require(type(obj) is dict and set(obj)==keys and type(obj['version']) is int and obj['version']==1 and obj['kind']=='real-idle-backup-intent' and
        obj['scope']=='approved-real-provider' and obj['activation'] is obj['backup_verified'] is False,'real idle intent schema differs')
    data={n:obj[n] for n in ledger.Intent.__dataclass_fields__};data['created_at']=datetime.fromisoformat(data['created_at']);data['deployments']=tuple(j.DeploymentIdentity(**{**d,'pods':tuple(tuple(p) for p in d['pods'])}) for d in data['deployments'])
    intent=ledger.Intent(**data);require(intent.encode()==raw,'noncanonical real idle intent');return intent


def _guard(pin):
    root=ledger.ROOT;require(os.geteuid()==0 and Path.cwd()==root and root==source.ROOT,'fixed source root required');ledger._directory(root);ledger._directory(ledger.STATE)
    lock=os.open(root/'.vps.lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(lock);require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==info.st_gid==0 and not info.st_mode&0o022,'unsafe idle source lock')
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:pass
        else:require(False,'actual source idle lock must still be held')
    finally:os.close(lock)
    raw=private._read(root,ledger.NAME);intent=_intent(raw);require(intent.operation_id==pin.operation_id and j.digest(raw)==pin.intent_sha256,'source idle intent differs')
    for name in (*j.PENDING_NAMES,'.env.cnpg-transition'):
        if name!=ledger.NAME:require(not os.path.lexists(root/name),'other source transition pending')
    marker=private._read(root,ledger.active.NAME,ledger.active.MAX_BYTES);value=ledger.active.decode(marker,scope='approved-real-provider')
    cnpg=private._read(root,ledger.cnpg.MARKER_NAME,ledger.cnpg.MAX_MARKER_BYTES);ha=private._read(root,ledger.nats_profile.NATS_HA_MARKER_NAME,ledger.nats_profile.MAX_MARKER_BYTES)
    require(j.digest(marker)==intent.combined_sha256 and j.digest(cnpg)==intent.cnpg_sha256==value.runtime.cnpg_marker_sha256 and j.digest(ha)==intent.ha_sha256 and ledger.nats_profile.marker_enabled(root) and
        value.replicas==tuple(sorted((d.name,d.replicas) for d in intent.deployments)) and value.runtime.cluster_uid==intent.cluster_uid and value.runtime.deployed_commit==intent.deployed_commit==ledger.entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip(),'source committed marker differs')
    ledger.cnpg.parse_active_profile(cnpg)
    path=ledger._path(intent);stage=media._stage(intent);ledger._directory(path,private_dir=True);ledger._directory(stage,private_dir=True)
    names={'intent.json',*(ledger._phase_name(i) for i in range(7))};require({p.name for p in path.iterdir()}==names and private._read(path,'intent.json')==raw,'exact post-exposure idle phase prefix required')
    previous=j.digest(raw);last=intent.created_at;proofs=set()
    for i in range(7):
        phase_raw=private._read(path,ledger._phase_name(i));row=k.strict_json(phase_raw);stamp=datetime.fromisoformat(row['observed_at']);proof=row['proof_sha256']
        require(stamp>=last and proof not in proofs and phase_raw==ledger.phase_document(intent,index=i,previous_sha256=previous,proof_sha256=proof,observed_at=stamp),'idle source phase chain differs')
        if i==4:require(proof==pin.candidate_sha256,'idle source candidate phase differs')
        if i==6:require(proof==pin.exposed_sha256,'idle source exposure phase differs')
        previous=j.digest(phase_raw);last=stamp;proofs.add(proof)
    require(j.digest(private._read(stage,'edge-resumed.json'))==pin.exposed_sha256 and source.code_digest(source.code_files(root))==pin.code_sha256,'idle source exposure or code differs')
    _check(stage,pin);return stage


def _limit(pin,name):
    if name in base.receipt.FILES:return pin.archive_bytes
    return {'backup-candidate.json':private.MAX_BYTES,base.SIDE:pin.checkpoint_ciphertext_bytes,'images.txt':framed.MAX_IMAGES,'SHA256SUMS':8192,'COMPLETE':16}[name]


def _check(stage,pin):
    folder=stage/pin.backup_id;require(base.receipt.ciphertext_manifest(folder)==(pin.manifest_sha256,pin.archive_bytes),'idle ciphertext manifest/size differs')
    with framed.meta._open_private(stage/'backup-candidate.json') as file:raw=file.read(private.MAX_BYTES+1)
    candidate=auth._document(raw,auth.CANDIDATE_KEYS)
    with framed.meta._open_private(stage/base.SIDE) as file:size,digest=framed.meta._digest(file,private.MAX_BYTES+4096)
    require(j.digest(raw)==pin.candidate_sha256 and candidate['kind']=='real-idle-backup-candidate' and candidate['intent_sha256']==pin.intent_sha256 and candidate['base_backup_id']==pin.backup_id and
        candidate['base_manifest_sha256']==pin.manifest_sha256 and candidate['checkpoint_ciphertext_sha256']==pin.checkpoint_ciphertext_sha256 and
        size==pin.checkpoint_ciphertext_bytes and digest==pin.checkpoint_ciphertext_sha256,'idle candidate or companion differs')


def _emit(stage,pin,out,*,guard,source_side):
    a=framed._directory(stage,source_side=source_side);d=None;opened=[]
    try:
        d=framed._directory(stage/pin.backup_id,source_side=source_side)
        require(set(os.listdir(d))==set(framed.BASE_FILES),'unexpected idle base entries')
        for name in NAMES:
            parent=a if name in NAMES[:2] else d;fd,info=framed._file(parent,name,source_side=source_side);opened.append((fd,info,name,parent))
            require(0<info.st_size<=_limit(pin,name),'idle frame outside exact bound')
        require(sum(i.st_size for _,i,n,_ in opened if n in base.receipt.FILES)==pin.archive_bytes,'idle archive size differs');_check(stage,pin);guard()
        for fd,info,name,parent in opened:
            out.write(struct.pack('!Q',info.st_size));remaining=info.st_size
            while remaining:
                part=os.read(fd,min(framed.BLOCK,remaining));require(bool(part),'idle ciphertext truncated');out.write(part);remaining-=len(part)
            require(os.read(fd,1)==b'' and framed.meta._fingerprint(os.fstat(fd))==framed.meta._fingerprint(info)==framed.meta._fingerprint(os.stat(name,dir_fd=parent,follow_symlinks=False)),'idle artifact changed during transfer')
        require(os.path.samestat(os.stat(stage,follow_symlinks=False),os.fstat(a)) and os.path.samestat(os.stat(stage/pin.backup_id,follow_symlinks=False),os.fstat(d)) and set(os.listdir(d))==set(framed.BASE_FILES),'idle source directory changed during transfer')
        _check(stage,pin);guard();out.flush()
    finally:
        for fd,_,_,_ in opened:os.close(fd)
        if d is not None:os.close(d)
        os.close(a)


def _receive(parent,pin,proc,*,deadline):
    parent=Path(parent);root=framed._directory(parent,source_side=False);a=d=None;name='idle-backup-'+pin.operation_id
    try:
        os.mkdir(name,0o700,dir_fd=root);a=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root)
        os.mkdir(pin.backup_id,0o700,dir_fd=a);d=os.open(pin.backup_id,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=a)
        fd=proc.stdout.fileno();total=0
        for item in NAMES:
            n=struct.unpack('!Q',framed._exact(fd,8,deadline))[0];require(0<n<=_limit(pin,item),'invalid idle frame size')
            if item in base.receipt.FILES:total+=n;require(total<=pin.archive_bytes,'idle ciphertext stream exceeds exact total')
            out=os.open(item,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=a if item in NAMES[:2] else d)
            try:
                with os.fdopen(out,'wb',closefd=False) as stream:
                    remaining=n
                    while remaining:
                        part=framed._exact(fd,min(framed.BLOCK,remaining),deadline);stream.write(part);remaining-=len(part)
                    stream.flush();os.fsync(out)
            finally:os.close(out)
        require(total==pin.archive_bytes and framed._read(fd,1,deadline)==b'' and proc.wait(timeout=max(.1,deadline-time.monotonic()))==0,'idle source process or frame did not complete')
        stage=parent/name;_check(stage,pin);require(set(os.listdir(a))=={pin.backup_id,*NAMES[:2]} and set(os.listdir(d))==set(framed.BASE_FILES) and os.path.samestat(os.stat(stage,follow_symlinks=False),os.fstat(a)) and os.path.samestat(os.stat(stage/pin.backup_id,follow_symlinks=False),os.fstat(d)),'idle received entries or directory differ')
        for descriptor in (d,a,root):os.fsync(descriptor)
        return stage
    finally:
        for descriptor in (d,a,root):
            if descriptor is not None:os.close(descriptor)


def _command(ssh,pin):
    require(type(ssh) is source.t.PinnedSsh and ssh.user=='root','exact pinned idle source root SSH required')
    return ssh.command(['env','-i','-C',str(ledger.ROOT),'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME=/root',
        'PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1','python3','-B','-S','-X','pycache_prefix=/dev/null','-m','scripts.vps.nats_backup_idle_artifacts','--pin',pin.encode().decode('ascii')])


def transfer(*,ssh,pin,parent):
    require(type(pin) is Pin and type(ssh) is source.t.PinnedSsh and ssh.user=='root','exact idle transfer pins required');pin=Pin.decode(pin.encode());proc=None
    try:
        launch._check_code(ssh,pin);d=framed._directory(parent,source_side=False)
        try:require('idle-backup-'+pin.operation_id not in os.listdir(d),'idle destination must be fresh')
        finally:os.close(d)
        proc=subprocess.Popen(_command(ssh,pin),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        return _receive(parent,pin,proc,deadline=time.monotonic()+framed.MAX_SECONDS)
    except Exception:raise ledger.q.QuiesceError('idle artifact transfer failed; reconcile private partial without retry',code='invalid_idle_backup_journal') from None
    finally:source.t._stop(proc)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--pin',required=True);args=parser.parse_args(argv)
    try:
        pin=Pin.decode(args.pin.encode('ascii'));stage=_guard(pin);_emit(stage,pin,sys.stdout.buffer,guard=lambda:_guard(pin),source_side=True);return 0
    except Exception:print('idle encrypted artifact transfer refused',file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())
