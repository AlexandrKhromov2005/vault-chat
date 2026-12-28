"""Private handoff of the NEW post-containment backup (synthetic only).

Unlike the earlier migration handoff the source is the recovered cluster, not
its historical migration journal. Independently retained checkpoint, recovered
runtime and authenticated plaintext receipt digests must all match at the target.
No activation, ordinary restore marker, or authority to resume applications.
"""
from contextlib import ExitStack
import os,time
from pathlib import Path
from scripts.vps import (combined_restore_handoff as h,cnpg_backup_receipt as b,
    cnpg_nats_post_backup_verify as v,cnpg_nats_runtime_identity as identity,
    nats_cutover_journal as j,nats_cutover_provider_intent as canonical,
    siem_bundle_verify as p)

NAMES={n:n.removesuffix('.age') for n in b.MANIFEST_FILES}
CHECKPOINT='post-containment-checkpoint.json'
RUNTIME='source-runtime.json'
RECEIPT='base-receipt.json'
READY='DECRYPTED-POST-CONTAINMENT-CANDIDATE'
MAX_FILE_BYTES=64*1024**3


def require(ok,message):h.require(ok,message)


def _verify_fd(fd,name,*,record_sha256,checkpoint_sha256,receipt_sha256,attempt_sha256,ready,now=None):
    with ExitStack() as stack:
        names=set(NAMES.values())|{CHECKPOINT,RUNTIME,RECEIPT}|({READY} if ready else set())
        require(h._list(fd)==names,'unexpected or incomplete new recovery handoff')
        files={n:stack.enter_context(p._open_private(n,directory_fd=fd)) for n in names}
        initial={n:p._fingerprint(os.fstat(f.fileno())) for n,f in files.items()}
        if ready:require(files[READY].read(3)==b'1\n','invalid new recovery candidate marker')
        record_raw=files[RUNTIME].read(j.MAX_BYTES+1)
        record=identity.decode(record_raw,expected_sha256=record_sha256)
        text=p._text(files[RECEIPT],b.MAX_RECEIPT_BYTES)
        require(j.digest(text.encode())==receipt_sha256,'untrusted new plaintext authentication receipt')
        base=b._parse_receipt(Path(name),text)
        current=int(time.time() if now is None else now);begun=b.timestamp(name);verified=base['verified_at']
        require(base['cnpg_active'] is True and type(verified) is int and begun-b.MAX_CLOCK_SKEW<=verified<=current+b.MAX_CLOCK_SKEW
                and begun<=current+b.MAX_CLOCK_SKEW,'invalid historical authentication time')
        raw=files[CHECKPOINT].read(canonical.MAX_BYTES+1)
        obj=v.validate(raw,record=record,expected_sha256=checkpoint_sha256,attempt_sha256=attempt_sha256,
            backup_id=name,manifest_sha256=base['manifest_sha256'],archive_bytes=base['archive_bytes'])
        for target in NAMES.values():
            require(p._digest(files[target],MAX_FILE_BYTES)[1]==base['plaintext_sha256'][target],
                'new recovery plaintext differs from trusted off-host receipt')
        require(h._list(fd)==names,'new recovery inventory changed');h._same_watch(fd,files,initial)
        return {'backup_id':name,'checkpoint_sha256':checkpoint_sha256,'receipt_sha256':receipt_sha256,
            'source_runtime_sha256':record_sha256,'source_cluster_uid':record.cluster_uid,'source_commit':record.deployed_commit,
            'base_manifest_sha256':base['manifest_sha256'],'attempt_sha256':attempt_sha256,
            'scope':obj['scope'],'artifacts':len(NAMES),'activation':False,'restore_verified':False}


def verify_prepared(directory,*,record_sha256,checkpoint_sha256,receipt_sha256,attempt_sha256,now=None):
    for value in (record_sha256,checkpoint_sha256,receipt_sha256,attempt_sha256):
        require(identity.matches(j.SHA,value),'independently retained handoff digest required')
    with ExitStack() as stack:
        fd=h._dir(directory,stack)
        return _verify_fd(fd,Path(directory).name,record_sha256=record_sha256,checkpoint_sha256=checkpoint_sha256,
            receipt_sha256=receipt_sha256,attempt_sha256=attempt_sha256,ready=True,now=now)


def prepare(*,directory,companion,identity_path,record,record_sha256,expected_sha256,attempt_sha256,destination,age_binary='age'):
    directory=Path(directory);destination=Path(destination);identity_path=Path(identity_path)
    require(destination.name==directory.name and j.digest(record.encode())==record_sha256,'exact recovered source identity required')
    checked,raw=v._authenticate(directory=directory,companion=companion,identity_path=identity_path,record=record,
        expected_sha256=expected_sha256,attempt_sha256=attempt_sha256,age_binary=age_binary,allow_historical=True)
    base=checked['base_receipt'];receipt_raw=canonical._canonical(base);receipt_sha256=j.digest(receipt_raw)
    pins=dict(record_sha256=record_sha256,checkpoint_sha256=expected_sha256,receipt_sha256=receipt_sha256,attempt_sha256=attempt_sha256)
    with ExitStack() as stack:
        src=h._dir(directory,stack);names=set(NAMES)|{'COMPLETE','SHA256SUMS'}
        require(h._list(src)==names,'unexpected encrypted new base inventory')
        files={n:stack.enter_context(p._open_private(n,directory_fd=src)) for n in names}
        initial={n:p._fingerprint(os.fstat(f.fileno())) for n,f in files.items()}
        key=stack.enter_context(p._open_private(identity_path));key_initial=p._fingerprint(os.fstat(key.fileno()))
        require(files['COMPLETE'].read(3)==b'2\n' and p._digest(files['SHA256SUMS'],8192)[1]==base['manifest_sha256'],'encrypted base changed')
        expected={}
        for line in p._text(files['SHA256SUMS'],8192).splitlines():
            digest,sep,name=line.partition('  ')
            require(sep and name in NAMES and name not in expected and identity.matches(j.SHA,digest),'invalid encrypted checksum row');expected[name]=digest
        require(set(expected)==set(NAMES),'incomplete encrypted checksum manifest')
        for name,digest in expected.items():
            require(p._digest(files[name],MAX_FILE_BYTES)[1]==digest,'encrypted artifact changed before handoff')
        parent=h._dir(destination.parent,stack);os.mkdir(destination.name,mode=0o700,dir_fd=parent)
        out=os.open(destination.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        stack.callback(os.close,out);p._owned_private(os.fstat(out),directory=True)
        for source,target in NAMES.items():
            with ExitStack() as output:
                dest=h._create(out,target,output)
                if source.endswith('.age'):
                    proc,timer=p._age(files[source],key,age_binary);success=False
                    try:digest=h._copy(proc.stdout,dest,MAX_FILE_BYTES);success=True
                    finally:p._finish(proc,timer,success=success)
                else:digest=h._copy(files[source],dest,MAX_FILE_BYTES)
                require(digest==base['plaintext_sha256'][target],'new decryption differs from authenticated plaintext')
        h._write(out,CHECKPOINT,raw);h._write(out,RUNTIME,record.encode());h._write(out,RECEIPT,receipt_raw)
        h._same_watch(src,files,initial)
        require(h._list(src)==names and p._fingerprint(os.fstat(key.fileno()))==key_initial and
                p._fingerprint(identity_path.stat(follow_symlinks=False))==key_initial,'encrypted inventory or key changed')
        _verify_fd(out,destination.name,**pins,ready=False)
        a,other=os.fstat(out),os.stat(destination.name,dir_fd=parent,follow_symlinks=False)
        require((a.st_dev,a.st_ino)==(other.st_dev,other.st_ino),'new recovery destination replaced')
        h._write(out,READY,b'1\n');os.fsync(out);os.fsync(parent)
    return verify_prepared(destination,**pins)
