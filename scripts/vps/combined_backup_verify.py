"""Read-only off-host format-3 verification, not an activation command.

The expected manifest digest must be obtained independently from trusted
operator state. Age authenticates ciphertext, not the identity of the sender;
re-encrypting arbitrary data to a public recipient is possible. This verifier
never extracts, writes, prints plaintext, or opens the old backup guards.
Database dump format and integrity are checked; actual restore plus Auth-mark
fingerprint comparison and operational acceptance are separate requirements.
"""
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib,os,stat,subprocess,tarfile,time
from pathlib import PurePosixPath
from scripts.vps import (archive,combined_backup_manifest as manifest,combined_image_inventory as image_inventory,
    siem_backup_receipt as siem,siem_bundle_verify as private,
    siem_repository_archive as repository)

MANIFEST='combined-manifest.json.age'
SIEM_RECEIPT='receipt.json'
COMPLETE='COMPLETE'
MAX_MEMBERS=100000
MAX_IMAGE_BYTES=65536

class VerificationError(ValueError):pass

def require(ok,message):
    if not ok:raise VerificationError(message)

@dataclass(frozen=True)
class Verified:
    backup_id:str
    manifest_sha256:str
    source_commit:str
    cluster_uid:str
    auth_marks_fingerprint:str
    siem_snapshot_uuid:str
    complete:bool

class Reader:
    """Hash the actual fully authenticated stream as format readers consume it."""
    def __init__(self,source,limit):self.source=source;self.limit=limit;self.size=0;self.sha=hashlib.sha256()
    def read(self,n=-1):
        if n<0:raise VerificationError('unbounded plaintext read refused')
        out=self.source.read(n);self.size+=len(out);require(self.size<=self.limit,'plaintext exceeds byte bound');self.sha.update(out);return out
    def drain(self):
        while self.read(1024*1024):pass
        require(self.size>0,'empty decrypted artifact');return self.sha.hexdigest()


def _tar(source,*,config=False):
    seen=set();routes=set();route_dirs=set();pins=None;tag=None;preview_tag=None;count=0;total=0
    with tarfile.open(fileobj=source,mode='r|gz') as tar:
        for member in tar:
            count+=1;require(count<=MAX_MEMBERS,'archive member limit exceeded')
            path=PurePosixPath(member.name);name=path.as_posix()
            require(not path.is_absolute() and '..' not in path.parts and (member.isfile() or member.isdir()),'unsafe archive member')
            require(name not in seen and 0<=member.size<=manifest.MAX_FILE_BYTES,'duplicate or oversized archive member');seen.add(name);total+=member.size;require(total<=manifest.MAX_FILE_BYTES,'archive payload exceeds limit')
            if not config:continue
            require(name in archive.CONFIG_FILES or path.parts[:1]==('secrets',),'unexpected configuration member')
            if name in archive.CONFIG_FILES:require(member.isfile(),'configuration member is not a regular file')
            if path.parts[:1]==('secrets',):
                require(member.uid==0 and member.gid==0 and not member.mode & 0o022,'unsafe secret archive ownership or permissions')
                if name=='secrets':require(member.isdir() and stat.S_IMODE(member.mode)==0o700,'unsafe secrets directory')
            if name=='.env.vps':
                require(member.uid==0 and member.gid==0 and stat.S_IMODE(member.mode)==0o600 and member.size<=image_inventory.MAX_ENV,'unsafe application selector metadata');tag=image_inventory.app_tag(tar.extractfile(member).read(image_inventory.MAX_ENV+1).decode('utf-8','strict'))
            if name=='.env.preview':
                require(member.size<=archive.MAX_PREVIEW_BYTES,'preview marker exceeds bound');preview_tag,_=archive.parse_preview_config(tar.extractfile(member).read(archive.MAX_PREVIEW_BYTES+1).decode('utf-8','strict'))
            if name in ('.env.cnpg','.env.nats_ha'):
                require(member.uid==0 and member.gid==0 and stat.S_IMODE(member.mode)==0o600 and member.size<=archive.MAX_CNPG_MARKER_BYTES,'unsafe active profile marker metadata')
                content=tar.extractfile(member).read(archive.MAX_CNPG_MARKER_BYTES+1)
                if name=='.env.cnpg':pins=archive.parse_cnpg_marker(content.decode('utf-8','strict'))
                else:require(content==archive.NATS_HA_MARKER_CONTENT,'NATS HA marker differs')
            if path.parts[:2]==archive.NATS_HA_ROUTE_PREFIX:
                require(member.uid==0 and member.gid==0,'NATS route material ownership mismatch')
                if name in archive.NATS_HA_ROUTE_DIRS:
                    require(member.isdir() and stat.S_IMODE(member.mode)==0o700,'unsafe route directory');route_dirs.add(name)
                elif name in archive.NATS_HA_ROUTE_FILES:
                    require(member.isfile() and stat.S_IMODE(member.mode)==0o600 and 0<member.size<=archive.MAX_NATS_ROUTE_FILE_BYTES,'unsafe route file');routes.add(name)
                else:raise VerificationError('unexpected NATS route path')
    require(count>0,'empty tar archive')
    if config:
        require({'.env.vps','.env.cnpg','.env.nats_ha','.env.push','secrets'}<=seen and pins is not None and tag is not None,'combined config markers absent')
        require(routes==archive.NATS_HA_ROUTE_FILES and route_dirs==archive.NATS_HA_ROUTE_DIRS,'incomplete NATS route material')
        preview=archive.PREVIEW_MEMBERS&seen;require(not preview or preview==archive.PREVIEW_MEMBERS,'incomplete preview config')
    return (pins,tag,preview_tag) if config else None


def _decrypt(file,key,binary,parser,limit):
    p,timer=private._age(file,key,binary);success=False
    try:
        reader=Reader(p.stdout,limit);result=parser(reader);digest=reader.drain();success=True
    finally:private._finish(p,timer,success=success)
    return result,digest


def _text(reader,limit):
    raw=reader.read(limit+1);require(1<=len(raw)<=limit,'invalid decrypted metadata size');return raw.decode('utf-8','strict')

def _dump(reader):
    require(reader.read(5)==b'PGDMP','database dump lacks PostgreSQL custom format');require(bool(reader.read(1)),'empty database dump');return None


def _entries(fd,complete):
    expected=set(manifest.FILES)|{MANIFEST,SIEM_RECEIPT}|({COMPLETE} if complete else set())
    require(set(os.listdir(fd))==expected,'unexpected or missing combined backup files');return expected


def verify(directory,identity_path,expected_manifest_sha256,*,age_binary='age',now=None,require_complete=True):
    """Authenticate every actual artifact in one private directory.

    require_complete=False is prepublication testing and does not permit
    recovery; the returned complete flag cannot be promoted by this helper.
    """
    require(type(require_complete) is bool and manifest.match(manifest.SHA,expected_manifest_sha256),'trusted manifest digest required')
    current=int(time.time()) if now is None else now
    try:
        with ExitStack() as stack:
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);stack.callback(os.close,fd);private._owned_private(os.fstat(fd),directory=True);names=_entries(fd,require_complete)
            key=stack.enter_context(private._open_private(identity_path));require(1<=os.fstat(key.fileno()).st_size<=1024*1024,'invalid age identity size')
            files={name:stack.enter_context(private._open_private(name,directory_fd=fd)) for name in sorted(names)}
            watched=[key,*files.values()];initial=[private._fingerprint(os.fstat(f.fileno())) for f in watched]
            if require_complete:require(files[COMPLETE].read(3)==b'3\n' and not files[COMPLETE].read(1),'invalid COMPLETE marker')
            private._digest(files[MANIFEST],manifest.MAX_BYTES+4096)
            raw,md=_decrypt(files[MANIFEST],key,age_binary,lambda r:_text(r,manifest.MAX_BYTES),manifest.MAX_BYTES)
            require(md==expected_manifest_sha256,'manifest differs from trusted digest');obj=manifest.validate(raw,now=current)
            require(PurePosixPath(os.fspath(directory)).name==obj['backup_id'],'backup directory identity differs')
            receipt_text=private._text(files[SIEM_RECEIPT],siem.MAX_RECEIPT_BYTES);require(siem.sha256_text(receipt_text)==obj['siem_receipt_sha256'],'SIEM receipt differs from manifest')
            actual={};config_info=None;siem_text=None
            for name in manifest.FILES:
                f=files[name];size,sha=private._digest(f,manifest.MAX_FILE_BYTES)
                if name=='images.txt':
                    image_text=private._text(f,MAX_IMAGE_BYTES);images=image_text.splitlines();require(images and len(set(images))==len(images) and all(0<len(x)<=256 and not any(ch.isspace() for ch in x) for x in images),'invalid image inventory');plain=sha
                elif name.endswith('.dump.age'):_,plain=_decrypt(f,key,age_binary,_dump,manifest.MAX_FILE_BYTES)
                elif name=='config.tar.gz.age':config_info,plain=_decrypt(f,key,age_binary,lambda r:_tar(r,config=True),manifest.MAX_FILE_BYTES)
                elif name=='media-objects.tar.gz.age':_,plain=_decrypt(f,key,age_binary,_tar,manifest.MAX_FILE_BYTES)
                elif name=='siem-manifest.json.age':siem_text,plain=_decrypt(f,key,age_binary,lambda r:_text(r,siem.MAX_MANIFEST_BYTES),siem.MAX_MANIFEST_BYTES)
                elif name=='siem-repository.tar.gz.age':
                    require(siem_text is not None,'SIEM manifest must be authenticated first');sm=siem.validate_manifest(siem_text,expected_backup_id=obj['backup_id']);_,plain=_decrypt(f,key,age_binary,lambda r:repository.validate_repository(r,snapshot_uuid=sm['snapshot']['uuid'],index_count=len(sm['snapshot']['indices'])),manifest.MAX_FILE_BYTES)
                else:raise VerificationError('unexpected artifact type')
                actual[name]={'bytes':size,'sha256':sha,'plaintext_sha256':plain}
            manifest.validate(raw,actual_artifacts=actual,now=current)
            require(config_info is not None,'combined config absent');image_inventory.validate(images,*config_info)
            meta={name:(actual[name]['bytes'],actual[name]['sha256']) for name in siem.BUNDLE_FILES}
            checked=siem.verify_receipt(siem_text,receipt_text,meta,obj['backup_id'],now=current,allow_historical=True)
            cp=obj['checkpoint'];snap=siem.validate_manifest(siem_text,expected_backup_id=obj['backup_id'])['snapshot'];require(cp['backup_started']<=snap['started_at']<=snap['completed_at']<=cp['backup_finished'],'SIEM snapshot outside combined backup interval')
            _entries(fd,require_complete)
            require(initial==[private._fingerprint(os.fstat(f.fileno())) for f in watched],'backup changed during verification')
            for name,f in files.items():require(private._fingerprint(os.stat(name,dir_fd=fd,follow_symlinks=False))==private._fingerprint(os.fstat(f.fileno())),'backup path replaced during verification')
            return Verified(obj['backup_id'],md,obj['source_commit'],obj['cluster_uid'],obj['auth_marks_fingerprint'],checked.snapshot_uuid,require_complete)
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,tarfile.TarError,subprocess.SubprocessError) as exc:
        if isinstance(exc,VerificationError):raise
        raise VerificationError('combined backup authentication or format verification refused') from None
