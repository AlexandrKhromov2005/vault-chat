"""Independent off-host authentication of an idle base and HA checkpoint.

Require independently retained candidate, fence and journal pins. An age
recipient ciphertext alone does not identify its sender. Return a sanitized
read-only receipt, not a restored/active runtime or authorization to mutate it.
"""
from contextlib import ExitStack
from dataclasses import asdict,dataclass
from datetime import datetime,timezone
import os,tarfile
from pathlib import Path,PurePosixPath
from scripts.vps import (nats_backup_idle_base as base,nats_backup_idle_journal as ledger,
    nats_backup_watermark as wm,nats_quiesce_broker as broker,nats_quiesce_k3s as k,
    cnpg_backup_receipt as receipt,siem_bundle_verify as safe)

require=ledger.require
j,private=ledger.j,ledger.private
CANDIDATE_KEYS={'version','kind','intent_sha256','base_backup_id','base_manifest_sha256','checkpoint_sha256','checkpoint_ciphertext_sha256','activation','backup_verified'}
CHECKPOINT_KEYS={'version','kind','scope','intent_sha256','cluster_uid','source_commit','combined_sha256','cnpg_sha256','ha_sha256','fence_sha256',
    'media_phase_sha256','base_backup_id','base_manifest_sha256','base_archive_bytes','watermark','before_phase','after_phase','broker_inventory',
    'media_identity','backup_started','backup_finished','activation','backup_verified'}

@dataclass(frozen=True)
class Authenticated:
    intent_sha256:str
    candidate_sha256:str
    checkpoint_sha256:str
    ciphertext_sha256:str
    base_receipt:dict
    authenticated_at:int
    restore_verified:bool=False
    activation:bool=False


def _document(raw,keys):
    require(type(raw) is bytes and 0<len(raw)<=private.MAX_BYTES,'bounded idle proof required')
    obj=k.strict_json(raw);require(type(obj) is dict and set(obj)==keys and private._canonical(obj)==raw and type(obj['version']) is int and obj['version']==1 and
        obj['activation'] is obj['backup_verified'] is False,'noncanonical or invalid idle proof')
    return obj


def _sha(value):return type(value) is str and j.SHA.fullmatch(value) is not None


def _time(value):
    require(type(value) is str,'invalid idle checkpoint time')
    try:t=datetime.fromisoformat(value)
    except ValueError:raise ledger.q.QuiesceError('invalid idle checkpoint time',code='invalid_idle_backup_journal') from None
    require(t.tzinfo is not None and t.utcoffset() is not None,'aware idle checkpoint time required');return t


def _watermark(row):
    require(type(row) is dict and set(row)==set(wm.Watermark.__dataclass_fields__),'idle watermark schema differs')
    try:
        require(wm.stamp(row['stream_created'])<=wm.stamp(row['consumer_created']),'idle creation chronology differs')
        for name in ('first','last','delivered_consumer','delivered_stream','ack_consumer','ack_stream'):wm.count(row[name])
    except wm.WatermarkError:raise ledger.q.QuiesceError('idle watermark malformed',code='invalid_idle_backup_journal') from None
    require((row['first']==row['last']+1 or row['first']==row['last']==0) and row['last']==row['ack_stream']==row['delivered_stream'] and
            row['ack_consumer']==row['delivered_consumer'],'idle stream not fully acknowledged')
    return wm.Watermark(**row)


def _phase(row):
    require(type(row) is dict and set(row)==set(wm.RoundEvidence.__dataclass_fields__),'idle phase schema differs')
    ident=row['identity'];top=ledger.q.expected_topology('ha')
    require(type(ident) is list and len(ident)==3 and type(ident[0]) is list and len(ident[0])==3 and
        all(type(x) is list and len(x)==2 and all(type(v) is str and 0<len(v)<=128 for v in x) for x in ident[0]) and
        tuple(x[0] for x in ident[0])==top.broker_pods and len(set(x[1] for x in ident[0]))==3 and
        all(type(x) is list and len(x)==3 and x[0] in top.broker_pods and all(type(v) is str and 0<len(v)<=128 for v in x) for x in ident[1:]),
        'idle phase broker or raft identities differ')
    first,last=_time(row['first_at']),_time(row['last_at']);w=_watermark(row['watermark'])
    require(first<=last and wm.stamp(w.consumer_created)<=first,'idle phase chronology differs')
    return wm.RoundEvidence((tuple(tuple(x) for x in ident[0]),tuple(ident[1]),tuple(ident[2])),w,first,last)


def _inventory(row,media):
    top=ledger.q.expected_topology('ha');want=k.strict_json(private._canonical(asdict(top)))
    require(type(row) is dict and set(row)==set(broker.BrokerInventory.__dataclass_fields__) and row['topology']==want and
        type(row['brokers']) is list and len(row['brokers'])==3 and type(row['services']) is list and len(row['services'])==3,
        'idle broker inventory schema differs')
    uids=set();volumes=set();containers=set()
    for svc in row['services']:
        require(type(svc) is list and len(svc)==2 and type(svc[1]) is str and j.UID.fullmatch(svc[1]) and svc[1] not in uids,'idle broker service UID differs');uids.add(svc[1])
    require({x[0] for x in row['services']}=={top.client_service,top.metrics_service,top.peer_service},'idle broker services differ')
    for i,r in enumerate(row['brokers']):
        require(type(r) is dict and set(r)==set(broker.Broker.__dataclass_fields__) and (r['statefulset'],r['pod'],r['pvc'])==(top.statefulsets[i],top.broker_pods[i],top.pvcs[i]) and
            type(r['container_id']) is str and k.CID.fullmatch(r['container_id']) and r['container_id'] not in containers and type(r['restart_count']) is int and r['restart_count']>=0 and
            type(r['volume']) is str and j.VOLUME.fullmatch(r['volume']) and r['volume'] not in volumes,'idle physical broker identity differs')
        volumes.add(r['volume']);containers.add(r['container_id'])
        for n in ('statefulset_uid','pod_uid','pvc_uid'):
            require(type(r[n]) is str and j.UID.fullmatch(r[n]) and r[n] not in uids,'duplicate idle physical broker UID');uids.add(r[n])
    typ=base.media.media.Identity
    require(type(media) is dict and set(media)==set(typ.__dataclass_fields__) and type(media['container_id']) is str and k.CID.fullmatch(media['container_id']) and media['container_id'] not in containers and
        type(media['restart_count']) is int and media['restart_count']>=0 and type(media['volume']) is str and j.VOLUME.fullmatch(media['volume']) and
        media['volume'] not in volumes and type(media['node']) is str and j.VOLUME.fullmatch(media['node']), 'idle media identity differs')
    for n in ('controller_uid','pod_uid','claim_uid','volume_uid'):
        require(type(media[n]) is str and j.UID.fullmatch(media[n]) and media[n] not in uids,'duplicate idle MinIO UID');uids.add(media[n])
    require(media['path']==str(base.media.media.PV_ROOT/f"pvc-{media['claim_uid']}_{ledger.q.NAMESPACE}_{base.media.media.CLAIM}"),'idle media data path differs')


def _checkpoint(raw,*,intent,candidate,fence_sha256,media_phase_sha256,base_receipt,now):
    require(j.digest(raw)==candidate['checkpoint_sha256'],'idle plaintext checkpoint differs from retained candidate')
    obj=_document(raw,CHECKPOINT_KEYS)
    pins={'kind':'real-idle-ha-base-candidate','scope':'approved-real-provider','intent_sha256':j.digest(intent.encode()),'cluster_uid':intent.cluster_uid,
        'source_commit':intent.deployed_commit,'combined_sha256':intent.combined_sha256,'cnpg_sha256':intent.cnpg_sha256,'ha_sha256':intent.ha_sha256,
        'fence_sha256':fence_sha256,'media_phase_sha256':media_phase_sha256,'base_backup_id':candidate['base_backup_id'],'base_manifest_sha256':candidate['base_manifest_sha256'],
        'base_archive_bytes':base_receipt['archive_bytes']}
    require(all(obj[key]==value for key,value in pins.items()) and type(obj['base_archive_bytes']) is int and obj['base_archive_bytes']>0,'idle checkpoint belongs to another operation or base')
    before,after=_phase(obj['before_phase']),_phase(obj['after_phase']);start,finish=_time(obj['backup_started']),_time(obj['backup_finished'])
    try:w=wm.bracket(before,after,start=start,finish=finish)
    except wm.WatermarkError:raise ledger.q.QuiesceError('idle checkpoint dedup interval rejected',code='invalid_idle_backup_journal') from None
    require(w==_watermark(obj['watermark']) and intent.created_at<=before.first_at and start.strftime('%Y%m%dT%H%M%SZ')==candidate['base_backup_id'] and
        after.last_at.timestamp()<=now+120,'idle checkpoint timestamp or acknowledged watermark differs')
    _inventory(obj['broker_inventory'],obj['media_identity']);return obj


def _decrypt(file,key,age,read):
    proc,timer=safe._age(file,key,age);success=False
    try:
        result=read(proc.stdout);require(not proc.stdout.read(1),'idle authenticated stream trailing data');success=True
        return result
    finally:safe._finish(proc,timer,success=success)


def _marker(stream):
    found=None
    with tarfile.open(fileobj=stream,mode='r|gz') as archive:
        for member in archive:
            if PurePosixPath(member.name).as_posix()=='.env.cnpg':
                require(found is None and member.isfile() and 0<member.size<=ledger.cnpg.MAX_MARKER_BYTES,'idle config marker malformed')
                with archive.extractfile(member) as content:found=j.digest(content.read(ledger.cnpg.MAX_MARKER_BYTES+1))
    for _ in iter(lambda:stream.read(1<<20),b''):pass
    require(found is not None,'idle config CNPG marker missing');return found


def authenticate(*,directory,identity,intent,expected_candidate_sha256,fence_sha256,media_phase_sha256,age='age',now=None):
    """Use actual age and read-only full base validation; all path pins retained."""
    require(type(intent) is ledger.Intent and all(_sha(x) for x in (expected_candidate_sha256,fence_sha256,media_phase_sha256)),'independently retained idle pins required')
    now=int(datetime.now(timezone.utc).timestamp()) if now is None else now
    require(type(now) is int,'invalid idle authentication clock');stage=Path(directory);identity=Path(identity)
    with ExitStack() as stack:
        root_fd=os.open(stage,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);stack.callback(os.close,root_fd);safe._owned_private(os.fstat(root_fd),directory=True)
        pin=stack.enter_context(safe._open_private('backup-candidate.json',directory_fd=root_fd));cipher=stack.enter_context(safe._open_private(base.SIDE,directory_fd=root_fd));key=stack.enter_context(safe._open_private(identity))
        raw=pin.read(private.MAX_BYTES+1);require(j.digest(raw)==expected_candidate_sha256,'idle candidate does not match independently retained hash');candidate=_document(raw,CANDIDATE_KEYS)
        require(candidate['kind']=='real-idle-backup-candidate' and candidate['intent_sha256']==j.digest(intent.encode()) and all(_sha(candidate[n]) for n in ('base_manifest_sha256','checkpoint_sha256','checkpoint_ciphertext_sha256')),'idle candidate scope or identity differs')
        backup_id=candidate['base_backup_id'];receipt.timestamp(backup_id);folder=stage/backup_id
        df=os.open(backup_id,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root_fd);stack.callback(os.close,df);safe._owned_private(os.fstat(df),directory=True)
        names=set(receipt.MANIFEST_FILES)|{'COMPLETE','SHA256SUMS'};require(set(os.listdir(df))==names,'unexpected idle base artifact set')
        watched={folder/n:stack.enter_context(safe._open_private(n,directory_fd=df)) for n in names};watched.update({stage/'backup-candidate.json':pin,stage/base.SIDE:cipher,identity:key})
        require(0<os.fstat(key.fileno()).st_size<=1024*1024,'invalid idle age identity size')
        fingerprints={p:safe._fingerprint(os.fstat(f.fileno())) for p,f in watched.items()};dirs=(safe._fingerprint(os.fstat(root_fd)),safe._fingerprint(os.fstat(df)))
        _,sha=safe._digest(cipher,private.MAX_BYTES+4096);require(sha==candidate['checkpoint_ciphertext_sha256'],'idle checkpoint ciphertext differs')
        checkpoint=_decrypt(cipher,key,age,lambda stream:stream.read(private.MAX_BYTES+1));require(0<len(checkpoint)<=private.MAX_BYTES,'idle checkpoint plaintext exceeds bound')
        actual=receipt.authenticate(folder,identity,age=age,now=now);require(actual['cnpg_active'] is True and actual['manifest_sha256']==candidate['base_manifest_sha256'],'idle base authentication differs')
        _checkpoint(checkpoint,intent=intent,candidate=candidate,fence_sha256=fence_sha256,media_phase_sha256=media_phase_sha256,base_receipt=actual,now=now)
        require(_decrypt(watched[folder/'config.tar.gz.age'],key,age,_marker)==intent.cnpg_sha256,'authenticated configuration marker differs from idle intent')
        require(all(fingerprints[p]==safe._fingerprint(os.fstat(f.fileno()))==safe._fingerprint(p.lstat()) for p,f in watched.items()) and
            dirs==(safe._fingerprint(stage.lstat()),safe._fingerprint(folder.lstat())) and set(os.listdir(df))==names,'idle authenticated files changed')
        return Authenticated(j.digest(intent.encode()),expected_candidate_sha256,candidate['checkpoint_sha256'],sha,actual,now)
