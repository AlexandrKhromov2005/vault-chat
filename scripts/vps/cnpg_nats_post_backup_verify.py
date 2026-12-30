"""Independent off-host authentication of a post-containment base + companion.

The independently retained new checkpoint digest is mandatory. A successful
read proves authentication of the NEW backup, not successful restoration or
active-profile permission. No decrypted application data are returned.
"""
from dataclasses import asdict
from datetime import datetime
import json,os,tarfile
from pathlib import Path
from scripts.vps import (
    cnpg_backup_receipt as receipt,cnpg_active_profile as active,
    cnpg_nats_runtime_identity as identity,nats_cutover_journal as j,
    nats_cutover_provider_intent as canonical,nats_backup_watermark as wm,
    nats_quiesce as q,siem_bundle_verify as private,
)

KEYS={'version','kind','scope','cluster_uid','runtime_identity_sha256','attempt_sha256','source_commit',
      'old_checkpoint_sha256','base_backup_id','base_manifest_sha256','base_archive_bytes','watermark',
      'broker_inventory','media_identity','backup_started','backup_finished','activation','restore_verified'}


def require(ok,message):identity.require(ok,message)


def validate(raw,*,record,expected_sha256,attempt_sha256,backup_id,manifest_sha256,archive_bytes):
    require(type(record) is identity.RuntimeIdentity and record.scope=='synthetic-fixture' and record.origin=='fresh-recovery' and
        type(raw) is bytes and 0<len(raw)<=canonical.MAX_BYTES and identity.matches(j.SHA,expected_sha256) and
        j.digest(raw)==expected_sha256 and expected_sha256!=record.checkpoint_sha256 and identity.matches(j.SHA,attempt_sha256),
        'exact independent new backup digest and recovered runtime required')
    try:
        obj=json.loads(raw,object_pairs_hook=identity._pairs)
        require(type(obj) is dict and set(obj)==KEYS and canonical._canonical(obj)==raw and
            type(obj['version']) is int and obj['version']==1 and obj['kind']=='post-containment-clean-drain-backup-candidate' and
            obj['scope']==record.scope and obj['cluster_uid']==record.cluster_uid and
            obj['runtime_identity_sha256']==j.digest(record.encode()) and obj['attempt_sha256']==attempt_sha256 and
            obj['source_commit']==record.deployed_commit and obj['old_checkpoint_sha256']==record.checkpoint_sha256 and
            obj['base_backup_id']==backup_id and obj['base_manifest_sha256']==manifest_sha256 and
            type(obj['base_archive_bytes']) is int and obj['base_archive_bytes']==archive_bytes>0 and
            obj['activation'] is obj['restore_verified'] is False,'new backup companion scope or base differs')
        start=datetime.fromisoformat(obj['backup_started']);end=datetime.fromisoformat(obj['backup_finished'])
        require(start.tzinfo is not None and end.tzinfo is not None and int(start.timestamp())==receipt.timestamp(backup_id) and
                0<=(end-start).total_seconds()<=3600,'invalid actual backup bracket')
        w=wm.Watermark(**obj['watermark']);require(all(type(getattr(w,name)) is int and getattr(w,name)>=0 for name in
            ('first','last','delivered_consumer','delivered_stream','ack_consumer','ack_stream')) and
            (w.first==w.last+1 or w.first==w.last==0) and w.ack_stream==w.delivered_stream==w.last and
            w.delivered_consumer==w.ack_consumer,'backup does not attest exact empty acknowledged HA stream')
        require(type(w.stream_created) is str and type(w.consumer_created) is str and
                datetime.fromisoformat(w.stream_created.replace('Z','+00:00')).tzinfo is not None and
                datetime.fromisoformat(w.consumer_created.replace('Z','+00:00')).tzinfo is not None,'invalid HA watermark identity')
        inventory=obj['broker_inventory'];brokers=inventory['brokers'];topology=q.expected_topology('ha')
        require(type(inventory) is dict and set(inventory)=={'topology','services','brokers'} and
                inventory['topology']==json.loads(canonical._canonical(asdict(topology))) and
                type(brokers) is list and len(brokers)==3 and {x['pod'] for x in brokers}==set(topology.broker_pods) and
            {(x['pvc'],x['pvc_uid'],x['volume']) for x in brokers}=={(x.pvc,x.uid,x.volume) for x in record.active_stores},
            'backup companion broker storage differs from accepted recovered stores')
        return obj
    except (ValueError,TypeError,KeyError,UnicodeDecodeError) as exc:
        raise q.QuiesceError('invalid post-containment backup companion',code='invalid_combined_runtime_identity') from exc


def _authenticate(*,directory,companion,identity_path,record,expected_sha256,attempt_sha256,age_binary='age',allow_historical=False):
    """Private verified companion bytes for a recovery handoff."""
    directory=Path(directory);companion=Path(companion);identity_path=Path(identity_path)
    require(companion.name==directory.name+'-checkpoint.json.age' and companion.parent==directory.parent,
            'companion must belong to exact new staged base')
    private._owned_private(directory.stat(follow_symlinks=False),directory=True)
    with private._open_private(companion) as cipher,private._open_private(identity_path) as key:
        watched=(cipher,key);initial=[private._fingerprint(os.fstat(f.fileno())) for f in watched]
        require(0<os.fstat(key.fileno()).st_size<=1024*1024,'private age identity outside bound')
        size,cipher_sha256=private._digest(cipher,canonical.MAX_BYTES+4096)
        proc,timer=private._age(cipher,key,age_binary);success=False
        try:
            raw=proc.stdout.read(canonical.MAX_BYTES+1);require(0<len(raw)<=canonical.MAX_BYTES and not proc.stdout.read(1),'invalid companion plaintext size');success=True
        finally:private._finish(proc,timer,success=success)
        manifest,archive_bytes=receipt.ciphertext_manifest(directory)
        validate(raw,record=record,expected_sha256=expected_sha256,attempt_sha256=attempt_sha256,
                 backup_id=directory.name,manifest_sha256=manifest,archive_bytes=archive_bytes)
        actual=receipt.authenticate(directory,identity_path,age=age_binary,allow_historical=allow_historical)
        require(actual['cnpg_active'] is True and actual['manifest_sha256']==manifest and actual['archive_bytes']==archive_bytes,
                'actual base authentication differs from companion')
        # Re-read the exact nonsecret marker bytes; the ordinary base verifier
        # validates its schema, but this operation additionally pins its digest.
        with private._open_private(directory/'config.tar.gz.age') as cfg:
            cfg_initial=private._fingerprint(os.fstat(cfg.fileno()));proc,timer=private._age(cfg,key,age_binary);success=False;retained=None
            try:
                with tarfile.open(fileobj=proc.stdout,mode='r|gz') as arc:
                    for member in arc:
                        if member.name=='.env.cnpg':
                            require(retained is None and member.isfile() and 0<member.size<=active.MAX_MARKER_BYTES,'invalid archived CNPG marker')
                            with arc.extractfile(member) as stream:retained=stream.read(active.MAX_MARKER_BYTES+1)
                for part in iter(lambda:proc.stdout.read(1024*1024),b''):pass
                require(type(retained) is bytes and j.digest(retained)==record.cnpg_marker_sha256,'archived marker differs from recovered runtime');success=True
            finally:private._finish(proc,timer,success=success)
            require(cfg_initial==private._fingerprint(os.fstat(cfg.fileno()))==private._fingerprint((directory/'config.tar.gz.age').stat(follow_symlinks=False)),
                    'config archive changed during marker verification')
        require(initial==[private._fingerprint(os.fstat(f.fileno())) for f in watched] and
                initial[0]==private._fingerprint(companion.stat(follow_symlinks=False)) and
                initial[1]==private._fingerprint(identity_path.stat(follow_symlinks=False)) and
                receipt.ciphertext_manifest(directory)==(manifest,archive_bytes),'actual encrypted backup or key changed')
        return {'status':'post-containment-encrypted-base-authenticated','scope':record.scope,'backup_id':directory.name,
            'checkpoint_sha256':expected_sha256,'manifest_sha256':manifest,'ciphertext_sha256':cipher_sha256,
            'ciphertext_bytes':size,'base_receipt':actual,'activation':False,'restore_verified':False},raw


def authenticate(*,directory,companion,identity_path,record,expected_sha256,attempt_sha256,age_binary='age'):
    """Authenticate actual base and sidecar, no plaintext on disk and no restore."""
    return _authenticate(directory=directory,companion=companion,identity_path=identity_path,record=record,
        expected_sha256=expected_sha256,attempt_sha256=attempt_sha256,age_binary=age_binary)[0]
