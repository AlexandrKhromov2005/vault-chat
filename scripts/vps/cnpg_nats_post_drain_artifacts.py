"""One-shot, bounded encrypted staging transfer to an independent verifier.

Only the fixed real post-drain attempt directory is exportable; the source
must still hold the operation lock. There is deliberately no restore, general
file-copy command, decryption key transport, or activation interface here.
"""
import argparse
from dataclasses import asdict,dataclass
import fcntl
import json
import os
from pathlib import Path
import select
import stat
import struct
import subprocess
import sys
import time

from scripts.vps import (cnpg_nats_source_entry as source,
    cnpg_backup_receipt as receipt,nats_combined_backup_envelope as envelope,
    cnpg_activation as activation,nats_quiesce_k3s as k,siem_bundle_verify as meta,
    cnpg_nats_cutover_launcher as launch,combined_restore_handoff as listing)

require=source.require
t,j,private=source.t,source.j,source.private
BASE_FILES=tuple(sorted((*receipt.MANIFEST_FILES,'SHA256SUMS','COMPLETE')))
MAX_ARCHIVE=8*1024**3
MAX_IMAGES=1024**2
MAX_SECONDS=600
BLOCK=1024**2


@dataclass(frozen=True)
class Pin:
    operation_id:str
    drain_attempt_sha256:str
    backup_id:str
    manifest_sha256:str
    archive_bytes:int
    code_sha256:str
    checkpoint_ciphertext_sha256:str|None=None
    checkpoint_ciphertext_bytes:int|None=None

    def __post_init__(self):
        activation._require_operation_id(self.operation_id)
        receipt.timestamp(self.backup_id)
        require(all(type(s) is str and j.SHA.fullmatch(s) for s in
                    (self.drain_attempt_sha256,self.manifest_sha256,self.code_sha256)) and
                type(self.archive_bytes) is int and 0<self.archive_bytes<=MAX_ARCHIVE,
                'invalid exact real drain artifact pin')
        h,n=self.checkpoint_ciphertext_sha256,self.checkpoint_ciphertext_bytes
        require((h is None and n is None) or (type(h) is str and j.SHA.fullmatch(h) and
                    type(n) is int and 0<n<=envelope.MAX_CIPHER_BYTES),'invalid companion pin')

    @property
    def names(self):
        return BASE_FILES if self.checkpoint_ciphertext_sha256 is None else (envelope.NAME,)

    @property
    def dirname(self):
        return self.backup_id if self.checkpoint_ciphertext_sha256 is None else 'companion-'+self.backup_id

    def encode(self):return private._canonical(asdict(self))

    @classmethod
    def decode(cls,raw):
        require(type(raw) is bytes and 0<len(raw)<=2048,'invalid bounded artifact pin')
        obj=k.strict_json(raw)
        require(type(obj) is dict and set(obj)==set(cls.__dataclass_fields__),'invalid artifact pin schema')
        p=cls(**obj);require(p.encode()==raw,'noncanonical artifact pin');return p


def stage_path(operation_id):
    activation._require_operation_id(operation_id)
    return source.INPUT_ROOT/('nats-real-post-drain-'+operation_id)


def _limit(pin,name):
    if name in receipt.FILES:return pin.archive_bytes
    return {'images.txt':MAX_IMAGES,'SHA256SUMS':8192,'COMPLETE':16,
            envelope.NAME:pin.checkpoint_ciphertext_bytes}[name]


def _directory(path,*,source_side):
    path=Path(path)
    require(path.is_absolute() and path.resolve()==path,'noncanonical artifact directory')
    d=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(d);meta._owned_private(info,directory=True)
        require(not source_side or (info.st_uid,info.st_gid)==(0,0),'source artifact directory must be root-owned')
        return d
    except BaseException:os.close(d);raise


def _file(d,name,*,source_side):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=d)
    try:
        info=os.fstat(fd);meta._owned_private(info,directory=False)
        require(not source_side or (info.st_uid,info.st_gid)==(0,0),'source artifact must be root-owned')
        return fd,info
    except BaseException:os.close(fd);raise


def _guard(pin):
    require(os.geteuid()==0 and Path.cwd()==source.ROOT,'fixed source root required')
    source._directory(source.ROOT,private_dir=False);source._directory(source.INPUT_ROOT,private_dir=False)
    # Reject transfer after completion or outside an actually locked operation.
    lock=os.open(source.ROOT/'.vps.lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(lock)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==0 and info.st_gid==0 and
                not info.st_mode&0o022,'unsafe source operation lock')
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:pass
        else:require(False,'source drain must still hold its operation lock')
    finally:os.close(lock)
    raw=private._read(source.ROOT,j.REAL_POST_DRAIN_ATTEMPT_NAME)
    obj=k.strict_json(raw)
    require(j.digest(raw)==pin.drain_attempt_sha256 and type(obj) is dict and
            private._canonical(obj)==raw and obj.get('kind')=='real-source-post-drain-attempt' and
            obj.get('scope')=='approved-real-provider' and obj.get('operation_id')==pin.operation_id and
            obj.get('activation') is False and obj.get('data_rollback') is False and
            not os.path.lexists(source.ROOT/j.REAL_POST_BACKUP_CANDIDATE_NAME),
            'exact pending real drain attempt required')
    require(source.code_digest(source.code_files(source.ROOT))==pin.code_sha256,'source reviewed code differs')
    directory=stage_path(pin.operation_id);source._directory(directory,private_dir=True)
    return directory/pin.dirname


def _check(directory,pin):
    if pin.checkpoint_ciphertext_sha256 is None:
        require(receipt.ciphertext_manifest(directory)==(pin.manifest_sha256,pin.archive_bytes),
                'encrypted base manifest or size differs')
    else:
        cipher=directory/envelope.NAME
        require(receipt.regular(cipher).st_size==pin.checkpoint_ciphertext_bytes and
                receipt.digest(cipher)==pin.checkpoint_ciphertext_sha256,'encrypted companion differs')


def _emit(directory,pin,out,*,guard,source_side):
    """Fixed ordered length frames, no archive paths or extra files in stream."""
    d=_directory(directory,source_side=source_side);opened=[]
    try:
        require(listing._list(d)==set(pin.names),'unexpected artifact directory entries')
        for name in pin.names:
            fd,info=_file(d,name,source_side=source_side);opened.append((fd,info,name))
            require(0<info.st_size<=_limit(pin,name),'artifact outside bounded size')
        if pin.checkpoint_ciphertext_sha256 is None:
            require(sum(i.st_size for _,i,n in opened if n in receipt.FILES)==pin.archive_bytes,'base ciphertext byte count differs')
        _check(directory,pin);guard()
        for fd,info,name in opened:
            out.write(struct.pack('!Q',info.st_size));remaining=info.st_size
            while remaining:
                part=os.read(fd,min(BLOCK,remaining));require(bool(part),'artifact truncated during transfer')
                out.write(part);remaining-=len(part)
            require(os.read(fd,1)==b'' and meta._fingerprint(os.fstat(fd))==meta._fingerprint(info) and
                    meta._fingerprint(os.stat(name,dir_fd=d,follow_symlinks=False))==meta._fingerprint(info),
                    'artifact changed during transfer')
        require(listing._list(d)==set(pin.names) and os.path.samestat(os.stat(directory,follow_symlinks=False),os.fstat(d)),
                'artifact directory changed during transfer')
        _check(directory,pin);guard();out.flush()
    finally:
        for fd,_,_ in opened:os.close(fd)
        os.close(d)


def _command(ssh,pin):
    require(type(ssh) is t.PinnedSsh and ssh.user=='root','exact pinned root source SSH required')
    return ssh.command(['env','-i','-C',str(source.ROOT),
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME=/root',
        'PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1','python3','-B','-S','-X','pycache_prefix=/dev/null',
        '-m','scripts.vps.cnpg_nats_post_drain_artifacts','--pin',pin.encode().decode('ascii')])


def _read(fd,n,end):
    require(time.monotonic()<end,'artifact transfer deadline exceeded')
    ready,_,_=select.select([fd],[],[],max(0,end-time.monotonic()))
    require(bool(ready),'artifact transfer deadline exceeded');return os.read(fd,n)


def _exact(fd,n,end):
    data=bytearray()
    while len(data)<n:
        part=_read(fd,n-len(data),end);require(bool(part),'truncated artifact transfer');data.extend(part)
    return bytes(data)


def _receive(parent,pin,proc,*,deadline):
    parent=Path(parent);root=_directory(parent,source_side=False)
    d=None
    try:
        os.mkdir(pin.dirname,0o700,dir_fd=root);d=os.open(pin.dirname,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
        meta._owned_private(os.fstat(d),directory=True);os.fsync(root)
        fd=proc.stdout.fileno();total=0
        for name in pin.names:
            n=struct.unpack('!Q',_exact(fd,8,deadline))[0]
            require(0<n<=_limit(pin,name),'invalid framed artifact size')
            if name in receipt.FILES:
                total+=n;require(total<=pin.archive_bytes,'ciphertext stream exceeds exact total')
            out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=d)
            try:
                with os.fdopen(out,'wb',closefd=False) as stream:
                    remaining=n
                    while remaining:
                        part=_exact(fd,min(BLOCK,remaining),deadline);stream.write(part);remaining-=len(part)
                    stream.flush();os.fsync(out)
            finally:os.close(out)
        require(_read(fd,1,deadline)==b'' and proc.wait(timeout=max(0.1,deadline-time.monotonic()))==0,
                'artifact source process or framed stream did not complete')
        if pin.checkpoint_ciphertext_sha256 is None:require(total==pin.archive_bytes,'ciphertext stream total differs')
        directory=parent/pin.dirname;_check(directory,pin)
        require(listing._list(d)==set(pin.names),'received artifact directory inventory differs')
        require(os.path.samestat(os.stat(directory,follow_symlinks=False),os.fstat(d)),'received artifact directory identity changed')
        os.fsync(d);os.fsync(root);return directory
    finally:
        if d is not None:os.close(d)
        os.close(root)


def transfer(*,ssh,pin,parent):
    """Never retry a partial transfer; preserve it in the new private directory."""
    require(type(pin) is Pin and type(ssh) is t.PinnedSsh and ssh.user=='root','exact transfer pin and SSH required')
    pin=Pin.decode(pin.encode());proc=None
    try:
        launch._check_code(ssh,pin)
        d=_directory(parent,source_side=False)
        try:require(pin.dirname not in listing._list(d),'artifact destination must be fresh')
        finally:os.close(d)
        proc=subprocess.Popen(_command(ssh,pin),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        return _receive(parent,pin,proc,deadline=time.monotonic()+MAX_SECONDS)
    except Exception:
        raise t.probe.ProbeError('encrypted artifact transfer failed; reconcile without retry') from None
    finally:t._stop(proc)



BASE_KEYS=frozenset(('backup_id','manifest_sha256','archive_bytes','drain_attempt_sha256'))
COMPANION_KEYS=BASE_KEYS|frozenset(('base_receipt_sha256','checkpoint_sha256','ciphertext_sha256','ciphertext_bytes','journal_sha256'))


def _retain(parent,name,raw):
    require(name in ('base-authentication.json','checkpoint-authentication.json') and type(raw) is bytes and
            0<len(raw)<=receipt.MAX_RECEIPT_BYTES,'invalid bounded independent authentication receipt')
    d=_directory(parent,source_side=False)
    try:
        f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=d)
        try:
            with os.fdopen(f,'wb',closefd=False) as out:out.write(raw);out.flush();os.fsync(f)
        finally:os.close(f)
        os.fsync(d);_verify_retained(parent,name,raw)
    finally:os.close(d)


def _verify_retained(parent,name,raw):
    d=_directory(parent,source_side=False)
    try:
        f,info=_file(d,name,source_side=False)
        try:
            with os.fdopen(f,'rb',closefd=False) as stream:actual=stream.read(receipt.MAX_RECEIPT_BYTES+1)
            require(actual==raw and meta._fingerprint(os.fstat(f))==meta._fingerprint(info),
                    'independent retained receipt differs')
        finally:os.close(f)
    finally:os.close(d)


class Authenticator:
    """Independent callback pair, using a local age identity only.

    This is not a trusted RPC caller by itself: the enclosing independently
    retained operation must bind the provided drain attempt digest first.
    A failed or partial callback cannot be retried on this object/path.
    """
    def __init__(self,*,ssh,operation_id,drain_attempt_sha256,code_sha256,journal,parent,identity,age_binary='age'):
        require(type(ssh) is t.PinnedSsh and ssh.user=='root' and type(journal) is j.Journal and
                journal.phase=='ha_clients_staged' and all(type(x) is str and j.SHA.fullmatch(x) for x in
                (drain_attempt_sha256,code_sha256)),'independently retained real drain journal and SSH required')
        activation._require_operation_id(operation_id)
        parent=Path(parent);identity=Path(identity)
        require(identity.is_absolute() and identity.resolve()==identity and not identity.is_relative_to(parent),
                'age identity must be distinct from fresh encrypted staging')
        with meta._open_private(identity) as key:
            info=os.fstat(key.fileno());require(0<info.st_size<=1024**2,'invalid independent age identity')
            self.key_fingerprint=meta._fingerprint(info)
        d=_directory(parent,source_side=False)
        try:require(not listing._list(d),'fresh exclusive independent artifact directory required')
        finally:os.close(d)
        self.ssh,self.operation_id,self.drain_sha,self.code_sha=ssh,operation_id,drain_attempt_sha256,code_sha256
        self.journal,self.parent,self.identity,self.age=journal,parent,identity,age_binary
        self.base_used=self.companion_used=False;self.base_pin=self.base_text=self.base_dir=None

    def _key_guard(self):
        with meta._open_private(self.identity) as key:
            require(meta._fingerprint(os.fstat(key.fileno()))==self.key_fingerprint and
                    meta._fingerprint(os.stat(self.identity,follow_symlinks=False))==self.key_fingerprint,
                    'independent age identity changed')

    def _base_pin(self,pin):
        require(type(pin) is dict and pin.get('drain_attempt_sha256')==self.drain_sha,'artifact pin differs from retained drain attempt')
        return Pin(self.operation_id,self.drain_sha,pin['backup_id'],pin['manifest_sha256'],pin['archive_bytes'],self.code_sha)

    def base(self,pin):
        require(not self.base_used and type(pin) is dict and set(pin)==BASE_KEYS,'exact one-shot base callback required')
        self.base_used=True;p=self._base_pin(pin)
        directory=transfer(ssh=self.ssh,pin=p,parent=self.parent)
        self._key_guard();obj=receipt.authenticate(directory,self.identity,age=self.age);self._key_guard()
        text=json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True)
        parsed=receipt._parse_receipt(directory,text)
        require(parsed['cnpg_active'] is True and parsed['manifest_sha256']==p.manifest_sha256 and
                parsed['archive_bytes']==p.archive_bytes,'actual off-host base authentication differs')
        _retain(self.parent,'base-authentication.json',text.encode('ascii'))
        self.base_pin,self.base_text,self.base_dir=p,text,directory
        return text

    def checkpoint(self,pin,text):
        require(not self.companion_used and self.base_pin is not None and type(pin) is dict and set(pin)==COMPANION_KEYS and
                type(text) is str and text==self.base_text and self._base_pin(pin)==self.base_pin and
                pin['base_receipt_sha256']==j.digest(text.encode()) and pin['journal_sha256']==j.digest(self.journal.encode()) and
                type(pin['checkpoint_sha256']) is str and j.SHA.fullmatch(pin['checkpoint_sha256']),
                'exact one-shot checkpoint callback and retained base receipt required')
        self.companion_used=True
        _verify_retained(self.parent,'base-authentication.json',text.encode('ascii'))
        p=Pin(**{**asdict(self.base_pin),'checkpoint_ciphertext_sha256':pin['ciphertext_sha256'],
                 'checkpoint_ciphertext_bytes':pin['ciphertext_bytes']})
        directory=transfer(ssh=self.ssh,pin=p,parent=self.parent)
        self._key_guard()
        result,raw=envelope._authenticate(directory=directory,identity=self.identity,journal=self.journal,
                    expected_sha256=pin['checkpoint_sha256'],base_directory=self.base_dir,
                    base_receipt_text=text,age_binary=self.age)
        self._key_guard()
        require(k.strict_json(raw).get('scope')=='approved-real-provider' and
                result==envelope.AuthenticatedCheckpoint(pin['checkpoint_sha256'],pin['ciphertext_sha256'],
                      pin['ciphertext_bytes'],p.manifest_sha256,pin['journal_sha256']),
                'authenticated companion scope or identity differs')
        _verify_retained(self.parent,'base-authentication.json',text.encode('ascii'))
        _retain(self.parent,'checkpoint-authentication.json',private._canonical(asdict(result)))
        return result

    def verify_complete(self,pin,text):
        require(self.companion_used and self.base_pin is not None and type(pin) is dict and set(pin)==COMPANION_KEYS and
                text==self.base_text and self._base_pin(pin)==self.base_pin and pin['base_receipt_sha256']==j.digest(text.encode()) and
                pin['journal_sha256']==j.digest(self.journal.encode()),'independent completed authentication chain differs')
        p=Pin(**{**asdict(self.base_pin),'checkpoint_ciphertext_sha256':pin['ciphertext_sha256'],
                 'checkpoint_ciphertext_bytes':pin['ciphertext_bytes']})
        result=envelope.AuthenticatedCheckpoint(pin['checkpoint_sha256'],pin['ciphertext_sha256'],pin['ciphertext_bytes'],
                                               p.manifest_sha256,pin['journal_sha256'])
        _verify_retained(self.parent,'base-authentication.json',text.encode('ascii'))
        _verify_retained(self.parent,'checkpoint-authentication.json',private._canonical(asdict(result)))
        self._key_guard()
        for directory,pin_value in ((self.base_dir,self.base_pin),(self.parent/p.dirname,p)):
            fd=_directory(directory,source_side=False)
            try:
                require(listing._list(fd)==set(pin_value.names),'independent artifact directory entries differ')
                for name in pin_value.names:
                    item,info=_file(fd,name,source_side=False);os.close(item)
                    require(0<info.st_size<=_limit(pin_value,name),'independent artifact size differs')
                _check(directory,pin_value)
            finally:os.close(fd)
        d=_directory(self.parent,source_side=False)
        try:require(listing._list(d)=={self.base_pin.dirname,p.dirname,'base-authentication.json','checkpoint-authentication.json'},
                    'independent authenticated staging inventory differs')
        finally:os.close(d)
        return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--pin',required=True);args=p.parse_args(argv)
    try:
        pin=Pin.decode(args.pin.encode('ascii'));directory=_guard(pin)
        def guard():require(_guard(pin)==directory,'source stage identity changed')
        _emit(directory,pin,sys.stdout.buffer,guard=guard,source_side=True);return 0
    except Exception:
        print('encrypted source artifact transfer failed',file=sys.stderr);return 1


if __name__=='__main__':sys.exit(main())
