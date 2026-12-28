"""Bind a real drained HA checkpoint to a separately authenticated CNPG backup.

This produces canonical evidence only, not a backup, COMPLETE marker, active
profile or restore authorization. The future coordinator must keep the actual
operation lock and fence all publishers/Auth for the whole interval, encrypt
and independently authenticate the additional HA evidence alongside the base
backup, and verify restoration before enabling the combined normal profile.
"""
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from scripts.vps import (cnpg_backup_receipt as base,nats_backup_checkpoint as cp,
    nats_cutover_journal as j,nats_cutover_provider_intent as canonical,nats_quiesce_auth_final as final,
    nats_quiesce as q)


def require(value,message):
    if not value:
        raise q.QuiesceError(message,code='invalid_combined_backup_receipt')


def bind(*,journal,scope,before,after,start,finish,base_directory,base_receipt_text,operation_id):
    require(type(journal) is j.Journal and journal.phase=='ha_clients_staged' and
            scope in ('synthetic-fixture','approved-real-provider'),'wrong combined checkpoint scope/phase')
    require(type(before) is type(after) is cp.Capture and isinstance(before.owner,final.FinalAuthHandle) and before.owner is after.owner and
            before.owner.evidence.runtime_exit.exit_code==0 and
            before.owner._producer.topology==q.expected_topology('ha') and
            before.inventory.topology==q.expected_topology('ha') and len(before.inventory.brokers)==3,
            'exact three-broker final Auth handle/captures required')
    # This proves zero backlog and unchanged stream/consumer/durable ownership
    # across the entire backup, including the dedup horizon. It is not a native
    # JetStream snapshot and must never be used for a non-empty queue.
    watermark=cp.verify_bracket(before,after,start=start,finish=finish)
    require((watermark.first==watermark.last+1 or watermark.first==watermark.last==0) and
            watermark.delivered_stream==watermark.ack_stream==watermark.last and
            watermark.delivered_consumer==watermark.ack_consumer,
            'HA checkpoint must be empty and exactly acknowledged')
    directory=Path(base_directory)
    require(type(base_receipt_text) is str,'authenticated CNPG receipt required')
    obj=base._parse_receipt(directory,base_receipt_text)
    require(obj['cnpg_active'] is True,'expected actual four-domain CNPG backup')
    # A fresh format-2 receipt from *before* HA quiescence is not evidence
    # that the database/objects capture happened inside this bracket. Backup
    # directory timestamps are whole seconds; check the same bounded interval.
    require(isinstance(start,datetime) and start.tzinfo is not None and
            isinstance(finish,datetime) and finish.tzinfo is not None and
            int(start.timestamp())<=base.timestamp(obj['backup_id'])<=int(finish.timestamp()),
            'authenticated base backup did not start inside HA checkpoint')
    require(j.digest(base_receipt_text.encode())!=journal.identity.verified_backup_receipt_sha256,
            'pre-cutover source receipt may not be reused for HA backup')
    receipt=base.verify_receipt(directory,base_receipt_text,operation_id,require_legacy=False)
    i=journal.identity
    value={'version':1,'kind':'cnpg-ha-clean-drain-candidate','scope':scope,
        'journal':j.digest(journal.encode()),'cluster_uid':i.cluster_uid,'deployed_commit':i.deployed_commit,
        'cnpg_marker':i.cnpg_marker_sha256,'source_render':i.standalone_render_sha256,'target_render':i.ha_render_sha256,
        'base_backup_id':obj['backup_id'],'base_receipt_sha256':j.digest(base_receipt_text.encode()),
        'base_manifest_sha256':receipt.archive_sha256,'base_archive_bytes':receipt.archive_bytes,
        'watermark':asdict(watermark),'broker_inventory':asdict(before.inventory),
        'first_observation':before.phase.first_at,'last_observation':after.phase.last_at,
        'backup_started':start,'backup_finished':finish,'activation':False,'restore_verified':False}
    return canonical._canonical(value)
