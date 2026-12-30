"""Private handoff from authenticated drained HA base + companion to fresh recovery.

No ordinary COMPLETE marker: the artifact is not a standalone CNPG backup,
not a JetStream snapshot, and may not open the edge or activate a live profile.
The destination operator must independently know the checkpoint digest. A
failed or interrupted preparation leaves its private directory incomplete.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import time

from scripts.vps import (combined_restore_handoff as h, nats_combined_backup_envelope as e,
    cnpg_backup_receipt as b, nats_cutover_journal as j, siem_bundle_verify as p)

READY='DECRYPTED-CNPG-HA-CANDIDATE'
CHECKPOINT='nats-clean-drain.json'
JOURNAL='journal.json'
RECEIPT='base-receipt.json'
NAMES={n:n.removesuffix('.age') for n in b.MANIFEST_FILES}
MAX_FILE_BYTES=64*1024**3


def require(ok,message):h.require(ok,message)


def _verify_fd(fd,name,expected_sha256,*,now,ready):
    with ExitStack() as stack:
        names=set(NAMES.values())|{CHECKPOINT,JOURNAL,RECEIPT}|({READY} if ready else set())
        require(h._list(fd)==names,'unexpected or incomplete HA recovery handoff')
        files={n:stack.enter_context(p._open_private(n,directory_fd=fd)) for n in names}
        initial={n:p._fingerprint(os.fstat(f.fileno())) for n,f in files.items()}
        if ready:require(files[READY].read(3)==b'1\n','invalid HA handoff marker')
        raw=files[CHECKPOINT].read(e.MAX_BYTES+1)
        require(0<len(raw)<=e.MAX_BYTES,'invalid checkpoint size')
        journal=j.decode(files[JOURNAL].read(j.MAX_BYTES+1))
        require(journal.phase=='ha_clients_staged','wrong source journal phase')
        text=p._text(files[RECEIPT],b.MAX_RECEIPT_BYTES)
        base=e._check_plaintext(raw,journal=journal,expected_sha256=expected_sha256,
            base_directory=Path(name),base_receipt_text=text)
        current=int(time.time() if now is None else now);begun=b.timestamp(name);verified=base['verified_at']
        require(type(verified) is int and begun-b.MAX_CLOCK_SKEW<=verified<=current+b.MAX_CLOCK_SKEW
                and begun<=current+b.MAX_CLOCK_SKEW,'invalid historical authentication time')
        for target in NAMES.values():
            _,actual=p._digest(files[target],MAX_FILE_BYTES)
            require(actual==base['plaintext_sha256'][target],'HA recovery plaintext differs from trusted receipt')
        require(h._list(fd)==names,'HA recovery inventory changed')
        h._same_watch(fd,files,initial)
        return {'backup_id':name,'checkpoint_sha256':expected_sha256,'journal_sha256':j.digest(journal.encode()),
                'base_manifest_sha256':base['manifest_sha256'],'source_commit':journal.identity.deployed_commit,
                'source_cluster_uid':journal.identity.cluster_uid,'artifacts':len(NAMES),'activation':False,'restore_verified':False}


def verify_prepared(directory,expected_sha256,*,now=None):
    require(isinstance(expected_sha256,str) and j.SHA.fullmatch(expected_sha256) is not None,'independent checkpoint digest required')
    with ExitStack() as stack:
        fd=h._dir(directory,stack)
        return _verify_fd(fd,Path(directory).name,expected_sha256,now=now,ready=True)


def prepare(*,directory,identity,journal,expected_sha256,base_directory,base_receipt_text,
            destination,age_binary='age',now=None,required_scope=None):
    base_directory=Path(base_directory);destination=Path(destination)
    require(destination.name==base_directory.name,'HA recovery destination must match backup ID')
    checked,raw=e.authenticate_recovery(directory=directory,identity=identity,journal=journal,
        expected_sha256=expected_sha256,base_directory=base_directory,base_receipt_text=base_receipt_text,
        age_binary=age_binary,now=now)
    require(required_scope is None or (type(required_scope) is str and required_scope in ('synthetic-fixture','approved-real-provider') and
            json.loads(raw,object_pairs_hook=b._pairs).get('scope')==required_scope),
            'authenticated recovery scope differs from required scope')
    base=b._parse_receipt(base_directory,base_receipt_text)
    with ExitStack() as stack:
        src=h._dir(base_directory,stack);names=set(NAMES)|{'COMPLETE','SHA256SUMS'}
        require(h._list(src)==names,'unexpected encrypted HA base inventory')
        key=stack.enter_context(p._open_private(identity));key_initial=p._fingerprint(os.fstat(key.fileno()))
        files={n:stack.enter_context(p._open_private(n,directory_fd=src)) for n in names}
        initial={n:p._fingerprint(os.fstat(f.fileno())) for n,f in files.items()}
        require(files['COMPLETE'].read(3)==b'2\n','invalid encrypted HA base marker')
        _,manifest=p._digest(files['SHA256SUMS'],8192)
        require(manifest==checked.base_manifest_sha256,'encrypted HA base manifest changed')
        expected_cipher={}
        for line in p._text(files['SHA256SUMS'],8192).splitlines():
            digest,sep,name=line.partition('  ')
            require(sep and name in NAMES and name not in expected_cipher and j.SHA.fullmatch(digest),'invalid encrypted HA checksum row')
            expected_cipher[name]=digest
        require(set(expected_cipher)==set(NAMES),'incomplete encrypted HA checksum manifest')
        for name,digest in expected_cipher.items():
            require(p._digest(files[name],MAX_FILE_BYTES)[1]==digest,'encrypted HA artifact changed before handoff')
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
                require(digest==base['plaintext_sha256'][target],'HA decryption differs from authenticated plaintext')
        h._write(out,CHECKPOINT,raw);h._write(out,JOURNAL,journal.encode());h._write(out,RECEIPT,base_receipt_text.encode())
        h._same_watch(src,files,initial);require(h._list(src)==names and p._fingerprint(os.fstat(key.fileno()))==key_initial
            and p._fingerprint(os.stat(identity,follow_symlinks=False))==key_initial,'HA base inventory or key changed')
        _verify_fd(out,destination.name,expected_sha256,now=now,ready=False)
        a,other=os.fstat(out),os.stat(destination.name,dir_fd=parent,follow_symlinks=False)
        require((a.st_dev,a.st_ino)==(other.st_dev,other.st_ino),'HA recovery destination replaced')
        h._write(out,READY,b'1\n');os.fsync(out);os.fsync(parent)
    return verify_prepared(destination,expected_sha256,now=now)
