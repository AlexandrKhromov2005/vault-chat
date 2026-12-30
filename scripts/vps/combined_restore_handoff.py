"""Recovery handoff for a fully authenticated format-3 backup.

No cluster access, extraction, production restore or active-profile marker.
Plaintext may be written only to a new operator-private staging directory.
The independently trusted manifest digest must also be carried off-host.
An incomplete handoff is never eligible for recovery.
"""
from contextlib import ExitStack
import hashlib,os,time
from scripts.vps import combined_backup_manifest as m,combined_backup_verify as v,siem_backup_receipt as siem,siem_bundle_verify as p

READY='DECRYPTED-FORMAT3'
MANIFEST='combined-manifest.json'
NAMES={n:n.removesuffix('.age') for n in m.FILES}

class HandoffError(ValueError):pass

def require(ok,message):
    if not ok:raise HandoffError(message)

def _dir(path,stack):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    stack.callback(os.close,fd);p._owned_private(os.fstat(fd),directory=True);return fd

def _create(fd,name,stack):
    new=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
    return stack.enter_context(os.fdopen(new,'wb'))

def _write(fd,name,data):
    with ExitStack() as stack:
        f=_create(fd,name,stack);f.write(data);f.flush();os.fsync(f.fileno())

def _copy(source,dest,limit):
    h=hashlib.sha256();size=0
    for chunk in iter(lambda:source.read(1024*1024),b''):
        size+=len(chunk);require(size<=limit,'artifact exceeds plaintext limit');h.update(chunk);dest.write(chunk)
    require(size>0,'empty artifact');dest.flush();os.fsync(dest.fileno());return h.hexdigest()

def _list(fd):
    # Use a fresh directory description. The initial open precedes creation
    # of output files, and readdir on that description can observe old state.
    fresh=os.open('.',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:
        a,b=os.fstat(fd),os.fstat(fresh);require((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),'directory identity changed');return set(os.listdir(fresh))
    finally:os.close(fresh)

def _same_watch(fd,files,initial):
    require({n:p._fingerprint(os.fstat(f.fileno())) for n,f in files.items()}==initial,'source file changed during handoff')
    require(all(p._fingerprint(os.stat(n,dir_fd=fd,follow_symlinks=False))==initial[n] for n in files),'source file replaced during handoff')

def prepare(directory,identity_path,expected_manifest_sha256,destination,*,age_binary='age',now=None):
    # First independently validate full structure/crypto of ALL artifacts.
    checked=v.verify(directory,identity_path,expected_manifest_sha256,age_binary=age_binary,now=now)
    require(checked.complete,'only completed format-3 backup eligible')
    with ExitStack() as stack:
        src=_dir(directory,stack);names=v._entries(src,True)
        key=stack.enter_context(p._open_private(identity_path));key_initial=p._fingerprint(os.fstat(key.fileno()))
        files={n:stack.enter_context(p._open_private(n,directory_fd=src)) for n in names};initial={n:p._fingerprint(os.fstat(f.fileno())) for n,f in files.items()}
        require(files[v.COMPLETE].read(4)==b'3\n','source completion marker differs')
        # Second read binds this actual set of descriptors to the original independently trusted digest, not a TOCTOU-prone path claim.
        raw,sha=v._decrypt(files[v.MANIFEST],key,age_binary,lambda r:v._text(r,m.MAX_BYTES),m.MAX_BYTES)
        require(sha==expected_manifest_sha256,'manifest identity changed');obj=m.validate(raw,now=int(time.time()) if now is None else now)
        require(obj['backup_id']==checked.backup_id and os.path.basename(os.fspath(destination))==checked.backup_id,'handoff destination identity differs')
        receipt=p._text(files[v.SIEM_RECEIPT],siem.MAX_RECEIPT_BYTES);require(siem.sha256_text(receipt)==obj['siem_receipt_sha256'],'SIEM receipt replaced')
        parent=os.path.dirname(os.fspath(destination)) or '.';parent_fd=_dir(parent,stack);name=os.path.basename(os.fspath(destination));require(name==checked.backup_id,'invalid destination basename')
        # Exclusive new output, no overwrite of any prior recovery directory.
        os.mkdir(name,mode=0o700,dir_fd=parent_fd);out=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent_fd);stack.callback(os.close,out);p._owned_private(os.fstat(out),directory=True)
        for original,target in NAMES.items():
            record=obj['artifacts'][original];source=files[original];size,cipher=p._digest(source,m.MAX_FILE_BYTES);require((size,cipher)==(record['bytes'],record['sha256']),'ciphertext changed before handoff')
            with ExitStack() as output:
                dest=_create(out,target,output)
                if original.endswith('.age'):
                    proc,timer=p._age(source,key,age_binary);success=False
                    try:digest=_copy(proc.stdout,dest,m.MAX_FILE_BYTES);success=True
                    finally:p._finish(proc,timer,success=success)
                else:digest=_copy(source,dest,m.MAX_FILE_BYTES)
                require(digest==record['plaintext_sha256'],'decrypted handoff artifact differs')
        _write(out,MANIFEST,raw.encode());_write(out,v.SIEM_RECEIPT,receipt.encode())
        _same_watch(src,files,initial);require(p._fingerprint(os.fstat(key.fileno()))==key_initial,'key changed');v._entries(src,True)
        os.fsync(out);_verify_fd(out,name,expected_manifest_sha256,now=now,ready=False)
        a,b=os.fstat(out),os.stat(name,dir_fd=parent_fd,follow_symlinks=False);require((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),'handoff output directory replaced')
        _write(out,READY,b'3\n');os.fsync(out);os.fsync(parent_fd)
    return verify_prepared(destination,expected_manifest_sha256,now=now)

def verify_prepared(directory,expected_manifest_sha256,*,now=None):
    """Independent target-side verification; no trusting a marker alone."""
    with ExitStack() as stack:
        fd=_dir(directory,stack)
        return _verify_fd(fd,os.path.basename(os.fspath(directory)),expected_manifest_sha256,now=now,ready=True)

def _verify_fd(fd,name,expected_manifest_sha256,*,now,ready):
    with ExitStack() as stack:
        names=set(NAMES.values())|{MANIFEST,v.SIEM_RECEIPT}|({READY} if ready else set());require(_list(fd)==names,'incomplete or unexpected handoff')
        files={n:stack.enter_context(p._open_private(n,directory_fd=fd)) for n in names};initial={n:p._fingerprint(os.fstat(f.fileno())) for n,f in files.items()}
        if ready:require(files[READY].read(4)==b'3\n','invalid handoff marker')
        raw=p._text(files[MANIFEST],m.MAX_BYTES);require(hashlib.sha256(raw.encode()).hexdigest()==expected_manifest_sha256,'untrusted handoff manifest')
        obj=m.validate(raw,now=int(time.time()) if now is None else now);require(name==obj['backup_id'],'handoff backup identity differs')
        require(siem.sha256_text(p._text(files[v.SIEM_RECEIPT],siem.MAX_RECEIPT_BYTES))==obj['siem_receipt_sha256'],'handoff SIEM receipt differs')
        for original,target in NAMES.items():
            _,actual=p._digest(files[target],m.MAX_FILE_BYTES);require(actual==obj['artifacts'][original]['plaintext_sha256'],'handoff artifact digest mismatch')
        require(_list(fd)==names,'handoff inventory changed');_same_watch(fd,files,initial)
        return {'backup_id':obj['backup_id'],'source_commit':obj['source_commit'],'source_cluster_uid':obj['cluster_uid'],'auth_marks_fingerprint':obj['auth_marks_fingerprint'],'manifest_sha256':expected_manifest_sha256,'artifacts':len(NAMES)}
