"""Explicit, fail-closed entry point for the accepted CNPG deployment migration.

Requires the existing root operation lock, verified exact deployed source/images,
fresh complete off-host-authenticated backup and the accepted official operator
artifact. This command is never used by routine up/restart. The activation
coordinator owns the durable pending/active boundary; no automatic recovery
or legacy fallback after marker creation is allowed.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

from scripts.vps import (
    cnpg_activation as activation, cnpg_activation_data as transfer,
    cnpg_active_profile as active, cnpg_backup_receipt as backup,
    cnpg_stage_install as staging,
)

TAG = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')
SHA = re.compile(r'[a-f0-9]{40}\Z')
MAX_ENV_BYTES = 65536


class EntryError(RuntimeError):
    """Sanitized activation entry error."""


def fail(message):
    raise EntryError(message)


def secure_read(path, limit, *, private=False):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_nlink != 1 or info.st_size > limit
                or stat.S_IMODE(info.st_mode) & (0o077 if private else 0o022)):
            fail('unsafe activation input file')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(limit+1)
        if len(raw) > limit:
            fail('activation input exceeds safe size')
        return raw
    finally:
        os.close(fd)


def require_lock(root):
    if os.geteuid() != 0 or os.environ.get('VAULT_LOCK_HELD') != '1':
        fail('CNPG activation requires the existing root operation lock')
    try:
        opened = os.fstat(8)
        expected = (root/'.vps.lock').lstat()
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != 0
                or (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino)):
            fail('inherited operation lock identity does not match')
        fcntl.flock(8, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fail('CNPG activation operation lock is unavailable')


def updated_env(original, tag):
    if not isinstance(tag, str) or not TAG.fullmatch(tag):
        fail('invalid exact application image tag')
    try:
        text=original.decode('utf-8')
    except UnicodeError:
        fail('invalid deployment environment file')
    lines=text.splitlines()
    if sum(line.startswith('VAULT_IMAGE_TAG=') for line in lines)!=1:
        fail('deployment environment must contain exactly one image selector')
    return ('\n'.join('VAULT_IMAGE_TAG='+tag if line.startswith('VAULT_IMAGE_TAG=') else line
                       for line in lines)+'\n').encode()


def write_selector(root, original, tag):
    target=root/'.env.vps'; candidate=updated_env(original,tag)
    if secure_read(target,MAX_ENV_BYTES,private=True)!=original:
        fail('deployment environment changed since activation preflight')
    temp=root/'.env.vps.cnpg-next'
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb',closefd=False) as stream:
            stream.write(candidate);stream.flush();os.fsync(fd)
    finally:
        os.close(fd)
    if secure_read(target,MAX_ENV_BYTES,private=True)!=original:
        fail('deployment environment changed during selector publication')
    os.replace(temp,target)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def verify_image_revisions(cluster, tag, revision):
    if not TAG.fullmatch(tag) or not SHA.fullmatch(revision):
        fail('invalid exact image tag or source revision')
    cluster.check_images(tag)
    for service in cluster.IMAGES:
        ref='docker.io/vault-chat/'+service+':'+tag
        try:
            obj=json.loads(cluster.run(['k3s','crictl','inspecti',ref],capture=True))
            labels=obj['info']['imageSpec']['config']['Labels']
            if ref not in obj['status']['repoTags'] or labels.get('org.opencontainers.image.revision')!=revision:
                fail('imported image revision does not match accepted source')
        except (ValueError,TypeError,KeyError,AttributeError):
            fail('unable to verify exact imported application image revisions')


def activate(*, cluster, operator_artifact, backup_dir, backup_receipt, image_tag, revision):
    root=cluster.ROOT
    require_lock(root)
    if root!=Path('/opt/vault-chat') or cluster.compose_project()!='vault-chat' or not cluster.marker_present():
        fail('activation requires the existing standard marked K3s deployment')
    activation.require_legacy_boot_allowed(root)
    cluster.require_legacy_service_stopped()
    cluster.require_legacy_containers_stopped()
    if not cluster.monitoring_configured():
        fail('existing monitoring must be configured before activation')
    if not SHA.fullmatch(revision) or secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()!=revision:
        fail('staged deployment source revision does not match the accepted revision')
    verify_image_revisions(cluster,image_tag,revision)
    original=secure_read(root/'.env.vps',MAX_ENV_BYTES,private=True)
    updated_env(original,image_tag)  # validate before any state changes
    old_values=cluster.environment(root/'.env.vps')
    new_values={**old_values,'VAULT_IMAGE_TAG':image_tag}
    # Resolve exact monitoring images while the old service still serves. A
    # verified local digest also supports registry-offline recovery.
    cluster.k3s_transition.preflight(root,old_values['PUBLIC_IP'],cluster.run,prefer_cached=True)
    preview=cluster.configured_preview()
    if preview is not None:
        cluster.verified_preview_image(preview)
    backup_dir=Path(backup_dir)
    expected_root=Path(os.environ.get('VAULT_BACKUP_ROOT','/var/backups/vault-chat')).resolve()
    if backup_dir.is_symlink() or backup_dir.resolve().parent!=expected_root:
        fail('backup is not from the configured backup root')
    if backup_dir.lstat().st_uid!=0 or stat.S_IMODE(backup_dir.lstat().st_mode)&0o077:
        fail('activation backup directory must be root-private')
    proof=secure_read(backup_receipt,backup.MAX_RECEIPT_BYTES,private=True).decode('utf-8')
    operation_id=secrets.token_hex(16)
    verified=backup.verify_receipt(backup_dir,proof,operation_id)
    profile=active.parse_stage_only_profile(postgres_image=staging.POSTGRES_IMAGE,operator_image=staging.OPERATOR_IMAGE)
    operator=secure_read(operator_artifact,staging.OPERATOR_YAML_BYTES)
    private_parent=Path('/var/lib/vault-chat')
    # The base runtime owns this directory. Do not silently create it or allow a
    # foreign location for migration key material.
    info=private_parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
        fail('invalid root-owned migration storage parent')
    def old_ready():
        cluster.ready(old_values)
        return True
    migration=transfer.DataMigration(root=root,profile=profile,operation_id=operation_id,
        kubectl=cluster.kubectl,kubectl_command=cluster.kubectl_command,
        private_dir=private_parent/('cnpg-migration-'+operation_id),verify_old_ready=old_ready)
    cluster.step('CNPG old application and exact source readiness')
    old_ready()
    migration.wait_ready_sources()
    installer=staging.StageInstaller(profile=profile,operator_yaml=operator,migration=migration,kubectl=cluster.kubectl)
    installer.preflight()
    def preflight(**kw):
        installer.preflight()
        verify_image_revisions(cluster,image_tag,revision)
        return activation.PreflightReceipt(operation_id=operation_id,root=str(root))
    def stage_operator(**kw):
        cluster.step('CNPG staged operator and four strict-sync clusters')
        receipt=installer.stage(**kw)
        # Prove the exact CA observations can be read by the eventual monitoring
        # adapter while legacy services still serve, before the freeze/marker.
        cluster.step('CNPG staged monitoring CA verification')
        cluster.k3s_runtime._load_verified_application_cas(cluster.kubectl)
        return receipt
    def backed_up(**kw):
        fresh=backup.verify_receipt(backup_dir,proof,operation_id)
        if fresh!=verified:
            fail('verified off-host backup changed during staging')
        return fresh
    def start_application(**kw):
        # The coordinator has already persisted the exact active profile marker
        # and verified all old database StatefulSets are stopped, PVCs retained.
        marker=active.read_active_profile(root)
        if marker is None or marker.as_dict()!=profile.as_dict():
            fail('active profile marker does not match the accepted stage')
        write_selector(root,original,image_tag)
        plan=cluster._active_cnpg_plan(new_values,preview)
        if plan is None:
            fail('active CNPG runtime plan missing')
        cluster.data_layer(new_values,plan=plan)
        if preview is not None:
            image=cluster.stage_preview_layer(preview)
            cluster.start_preview_layer(preview,image)
        cluster.application_layer(new_values,plan=plan)
        cluster.internal_ready(new_values)
        # HAProxy was stopped before the transfer, and is only exposed now.
        cluster.edge_layer(new_values)
        cluster.ready(new_values)
        return activation.ServeReceipt(operation_id=operation_id,
            authoritative_writes='started',exposed='verified')
    def verify_application(**kw):
        cluster.step('CNPG application and edge verification')
        cluster.ready(new_values)
        cluster.step('CNPG monitoring reconciliation')
        cluster.reconcile_monitoring(new_values)
        cluster.step('CNPG monitoring verification')
        cluster.verify_monitoring(new_values,post_edge=True)
        cluster.step('CNPG strict runtime guard')
        cluster.cnpg_runtime.guard_activated_cluster(root,kubectl=cluster.kubectl)
        return activation.VerifyReceipt(operation_id=operation_id,internal='verified',
                                        edge='verified',monitoring='verified')
    return activation.activate_cnpg(root,profile=profile,operation_id=operation_id,
        preflight=preflight,stage_operator=stage_operator,backup=backed_up,
        freeze_gateway=migration.freeze_gateway,freeze_writers=migration.freeze_writers,
        capture_sources=migration.capture_sources,restore=migration.restore,fence_old=migration.fence_old,
        start_application=start_application,verify_application=verify_application,rollback=migration.rollback)


def main():
    from scripts.vps import cluster
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--operator-artifact',required=True,type=Path)
    parser.add_argument('--backup-dir',required=True,type=Path)
    parser.add_argument('--backup-receipt',required=True,type=Path)
    parser.add_argument('--image-tag',required=True)
    parser.add_argument('--revision',required=True)
    args=parser.parse_args()
    try:
        result=activate(cluster=cluster,**vars(args))
    except (EntryError,activation.CnpgActivationError,backup.BackupReceiptError,RuntimeError,OSError,ValueError):
        # No raw runtime stderr/configuration data is copied to the caller.
        raise SystemExit('CNPG activation stopped; inspect durable transition state and verified backups; never start legacy DBs after the active marker') from None
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    main()
