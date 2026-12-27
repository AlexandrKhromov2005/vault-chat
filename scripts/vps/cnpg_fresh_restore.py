"""Explicit fresh-host recovery of a previously authenticated CNPG backup.

Run off-host age authentication/decryption first; the fresh target receives a
private verified format-1 directory, not the long-term age identity. Existing
K3s/Compose workloads, markers, volumes or configuration are never overwritten.
A durable pending journal prevents ordinary up after interruption. Recovery
does not fall back to singleton PostgreSQL or Compose.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import stat
import tarfile
import tempfile

from scripts.vps import (
    archive, cnpg_activation as activation, cnpg_activation_data as transfer,
    cnpg_activation_entry as entry, cnpg_active_profile as active, cnpg_backup_receipt as backup_receipt_module,
    cnpg_restore_executor as restore_executor, cnpg_runtime as runtime,
    cnpg_stage_install as staging,
)

CONFIG_MARKER = '.env.cnpg'
REQUIRED = ('auth.dump', 'chat.dump', 'media.dump', 'calls.dump',
            'config.tar.gz', 'media-objects.tar.gz', 'images.txt')


class FreshRestoreError(RuntimeError):
    """Sanitized fresh recovery failure."""


def fail(message):
    raise FreshRestoreError(message)


def restore_profile(directory):
    """Read only the bounded profile metadata of the already verified archive."""
    with tarfile.open(directory/'config.tar.gz') as tar:
        member = tar.getmember(CONFIG_MARKER)
        if (not member.isfile() or member.uid != 0 or member.gid != 0
                or stat.S_IMODE(member.mode) != 0o600 or member.size > active.MAX_MARKER_BYTES):
            fail('invalid archived CNPG active profile')
        with tar.extractfile(member) as stream:
            raw=stream.read(active.MAX_MARKER_BYTES+1)
        marker=active.parse_active_profile(raw)
    profile=active.parse_stage_only_profile(postgres_image=marker.postgres_image,
        operator_image=marker.operator_image, storage_profile=marker.storage_profile,
        nats_profile=marker.nats_profile)
    if profile.postgres_image!=staging.POSTGRES_IMAGE or profile.operator_image!=staging.OPERATOR_IMAGE:
        fail('backup profile differs from the accepted exact CNPG images')
    return profile


def private_restore_directory(directory):
    directory=Path(directory)
    info=directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)&0o077:
        fail('fresh recovery requires a root-private authenticated backup directory')
    for name in (*REQUIRED,'COMPLETE','SHA256SUMS'):
        info=(directory/name).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)&0o077:
            fail('the authenticated recovery artifact must be root-private and regular')
    if (directory/'COMPLETE').read_text().strip()!='1':
        fail('decrypt and authenticate the encrypted backup off-host first')
    archive.verify(directory)
    return directory


RELOCATION_CERT = 'secrets/tls/fullchain.pem'
RELOCATION_KEY = 'secrets/tls/privkey.pem'
RELOCATION_FILES = frozenset({'.env.vps', RELOCATION_CERT, RELOCATION_KEY})


def relocated_environment(raw, target_ip):
    """Replace exactly the archived PUBLIC_IP line, not any other secret."""
    try:
        target = ipaddress.IPv4Address(target_ip)
        text = raw.decode('utf-8')
        lines = text.splitlines(keepends=True)
        indexes = [i for i,line in enumerate(lines) if line.startswith('PUBLIC_IP=')]
        if len(indexes) != 1 or str(target) != target_ip or not target.is_global:
            raise ValueError('invalid relocation IP')
        i = indexes[0]
        old = ipaddress.IPv4Address(lines[i].removeprefix('PUBLIC_IP=').rstrip('\n'))
        if old == target or '\r' in text or '\x00' in text:
            raise ValueError('invalid relocation source')
        lines[i] = 'PUBLIC_IP=' + target_ip + ('\n' if lines[i].endswith('\n') else '')
        return ''.join(lines).encode('utf-8')
    except (ValueError, UnicodeError, TypeError):
        fail('relocation requires distinct canonical IPv4 addresses and one archived PUBLIC_IP')


def relocation_material(cluster, directory, target_ip, certificate_dir):
    """Validate target identity and public certificate before writing any data.

    The caller must already have authenticated the untouched original backup.
    The replacement material is local, root-private and never changes the
    authenticated archive or its receipt.
    """
    with tarfile.open(directory/'config.tar.gz') as tar:
        for name in RELOCATION_FILES:
            member=tar.getmember(name)
            if not member.isfile() or not 0 < member.size <= entry.MAX_ENV_BYTES:
                fail('relocation requires bounded archived environment and TLS files')
        with tar.extractfile(tar.getmember('.env.vps')) as stream:
            rewritten=relocated_environment(stream.read(entry.MAX_ENV_BYTES+1),target_ip)
    addresses=json.loads(cluster.run(['ip','-j','-4','addr','show','scope','global'],capture=True))
    if not any(a.get('local')==target_ip for interface in addresses for a in interface.get('addr_info',[])):
        fail('relocation IP is not assigned to a target interface')
    certificate_dir=Path(certificate_dir)
    info=certificate_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_gid!=0 or stat.S_IMODE(info.st_mode)&0o077:
        fail('relocation certificate directory must be root-private')
    cert=entry.secure_read(certificate_dir/'fullchain.pem',entry.MAX_ENV_BYTES,private=True)
    key=entry.secure_read(certificate_dir/'privkey.pem',entry.MAX_ENV_BYTES,private=True)
    # Validate exactly the bytes to be installed; no certificate swapping
    # between validation and extraction. Require normal public CA trust.
    with tempfile.TemporaryDirectory(prefix='vault-relocation-cert-') as tmp:
        chain=Path(tmp)/'fullchain.pem'; private=Path(tmp)/'privkey.pem'
        for path,raw in ((chain,cert),(private,key)):
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as out:out.write(raw)
        cluster.validate_turn_tls_certificate(chain,private,target_ip)
        cluster.run(['openssl','verify','-purpose','sslserver','-verify_ip',target_ip,
                     '-CApath','/etc/ssl/certs','-untrusted',str(chain),str(chain)],capture=True,timeout=30)
    return {'.env.vps':rewritten,RELOCATION_CERT:cert,RELOCATION_KEY:key}


def extract_configuration(directory,root,*,relocation=None):
    if relocation is not None and set(relocation)!=RELOCATION_FILES:
        fail('invalid relocation replacement set')
    # archive.verify already checked every member and rejects links/traversal.
    # Publish only archived configuration and keys, never historical Compose
    # source or the CNPG active marker before the recovery boundary.
    with tarfile.open(directory/'config.tar.gz') as tar:
        for member in tar:
            path=PurePosixPath(member.name);name=path.as_posix()
            if name==CONFIG_MARKER:
                continue
            if path.parts[:1] == ('secrets',) or name.startswith('.env.'):
                target=root.joinpath(*path.parts)
                if member.isdir():
                    target.mkdir(mode=0o700,parents=True,exist_ok=True)
                    continue
                target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'wb') as out, tar.extractfile(member) as stream:
                    if relocation is not None and name in relocation:
                        out.write(relocation[name])
                    else:
                        for part in iter(lambda:stream.read(1024*1024),b''):
                            out.write(part)
                    out.flush();os.fsync(out.fileno())
    # Existing Kubernetes secret renderer runs as root; do not grant any
    # untrusted host user access. Archived files remain private on the host.
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def tar_hashes(path):
    result={}
    with tarfile.open(path) as tar:
        for member in tar:
            p=PurePosixPath(member.name)
            if p.is_absolute() or '..' in p.parts or not (member.isfile() or member.isdir()):
                fail('invalid media backup archive entry')
            if not member.isfile():
                continue
            name=p.as_posix()
            if name in result or '\n' in name or '\\' in name:
                fail('unsafe or duplicate media object name')
            with tar.extractfile(member) as stream:
                result[name]=hashlib.file_digest(stream,'sha256').hexdigest()
    return result


def parse_restored_hashes(lines):
    found={}
    for line in lines:
        if len(line)<67 or line[64:66]!='  ':
            fail('invalid restored media checksum format')
        digest,name=line[:64],line[66:]
        if any(c not in '0123456789abcdef' for c in digest):
            fail('invalid restored media checksum')
        p=PurePosixPath(name)
        if p.is_absolute() or '..' in p.parts or p.as_posix() in found:
            fail('invalid restored media checksum path')
        found[p.as_posix()]=digest
    return found


def restore_objects(cluster,directory):
    def volume_uid():
        obj=json.loads(cluster.kubectl('get','pvc','data-minio-0','-o','json',capture=True))
        if obj['status']['phase']!='Bound' or obj['metadata']['name']!='data-minio-0':
            fail('new media volume is not bound')
        return obj['metadata']['uid']
    uid=volume_uid()
    expected=tar_hashes(directory/'media-objects.tar.gz')
    cluster.kubectl('scale','statefulset/minio','--replicas=0',capture=True)
    cluster.kubectl('wait','--for=delete','pod/minio-0','--timeout=120s',capture=True)
    if volume_uid()!=uid:
        fail('fresh media volume changed')
    # Fresh-target preflight proved no PV/PVC before any provisioning. Only
    # this known newly provisioned volume is cleared of MinIO initialization.
    with cluster.objects() as command:
        if volume_uid()!=uid:
            fail('fresh media volume changed')
        cluster.run([*command,'find','/data','-mindepth','1','-delete'],capture=True)
        cluster.pipe(['gzip','-dc',directory/'media-objects.tar.gz'],
                     [*command,'tar','-C','/data','--no-same-owner','--no-same-permissions','-xf','-'])
        found=parse_restored_hashes(cluster.run([*command,*cluster.HASH_FILES],capture=True).splitlines())
        if found!=expected or volume_uid()!=uid:
            fail('restored media object fingerprints or new PVC identity differ')
    cluster.kubectl('scale','statefulset/minio','--replicas=1',capture=True)
    cluster.rollout('statefulset','minio')
    return len(expected)


def restore_databases(cluster, directory, profile):
    results={}
    for d in transfer.DOMAINS:
        plan=transfer.fresh_restore_plan(d,profile)
        with (directory/(d.domain+'.dump')).open('rb') as stream:
            report=restore_executor.execute_restore(d.domain,profile,plan,stream)
        if report.before_plan!=report.after_plan or not report.restore_performed:
            fail('fresh restored primary proof mismatch')
        pods=json.loads(cluster.kubectl('get','pods','-l','cnpg.io/cluster='+d.base,'-o','json',
                    namespace=d.namespace,capture=True))['items']
        if len(pods)!=3:
            fail('fresh recovery requires three members per domain')
        def sql(pod,query):
            return cluster.kubectl('exec',pod,'-c','postgres','--','psql','-XAt','-v','ON_ERROR_STOP=1',
                '-U','postgres','-d',d.database,'-c',query,namespace=d.namespace,capture=True,timeout=120).strip()
        primary=report.after_plan.pod_name
        fingerprint=transfer.digest_text(sql(primary,transfer.FINGERPRINT_SQL))
        sequence=transfer.digest_text(sql(primary,transfer.SEQUENCE_SQL))
        for pod in pods:
            name=pod['metadata']['name']
            transfer.wait_until(lambda: transfer.digest_text(sql(name,transfer.FINGERPRINT_SQL))==fingerprint
                                and transfer.digest_text(sql(name,transfer.SEQUENCE_SQL))==sequence,
                                d.domain+' replica fingerprint',timeout=180)
        results[d.domain]={'fingerprint':fingerprint,'sequence':sequence,'members':3}
    return results


def recover(*,cluster,directory,operator_artifact,revision,backup_receipt,relocate_ip=None,certificate_dir=None):
    root=cluster.ROOT
    entry.require_lock(root)
    if root!=Path('/opt/vault-chat') or cluster.compose_project()!='vault-chat':
        fail('recovery requires the standard fresh target')
    cluster.require_fresh_restore_target()
    for name in ('.env.vps','.env.monitoring','.env.rpc','.env.push','.env.email','.env.preview','secrets'):
        p=root/name
        if p.exists() or p.is_symlink():fail('configuration already exists; target is not fresh')
    if not entry.SHA.fullmatch(revision) or entry.secure_read(root/'DEPLOYED_COMMIT',128).decode('ascii').strip()!=revision:
        fail('fresh recovery source revision does not match the accepted revision')
    directory=private_restore_directory(directory)
    trusted=entry.secure_read(backup_receipt,backup_receipt_module.MAX_RECEIPT_BYTES,private=True).decode('utf-8')
    backup_receipt_module.verify_plaintext_receipt(directory,trusted)
    profile=restore_profile(directory)
    operator=entry.secure_read(operator_artifact,staging.OPERATOR_YAML_BYTES)
    staging.pinned_operator_yaml(operator,profile)
    cluster.check_restore_archive(directory/'config.tar.gz')
    if (relocate_ip is None)!=(certificate_dir is None):
        fail('relocation requires both target IP and root-private certificate directory')
    relocation=None if relocate_ip is None else relocation_material(cluster,directory,relocate_ip,certificate_dir)
    # Inspect the archived selector in memory before extracting configuration.
    with tarfile.open(directory/'config.tar.gz') as tar:
        member=tar.getmember('.env.vps')
        if not member.isfile() or member.size>entry.MAX_ENV_BYTES:fail('invalid archived selector')
        with tar.extractfile(member) as stream:
            text=stream.read(entry.MAX_ENV_BYTES+1).decode('utf-8')
        tags=[line.split('=',1)[1] for line in text.splitlines() if line.startswith('VAULT_IMAGE_TAG=')]
    if len(tags)!=1:fail('archive has no unique image selector')
    entry.verify_image_revisions(cluster,tags[0],revision)
    if any(f'vault-chat/{name}:{tags[0]}' not in (directory/'images.txt').read_text().replace('docker.io/','').splitlines() for name in cluster.IMAGES):
        fail('archived exact application image references are incomplete')
    # On a fresh host, any interrupted restore leaves only the pending journal;
    # normal up/legacy restore MUST NOT attempt to resume it automatically.
    op=secrets.token_hex(16)
    identity=activation._create_journal(root,op,profile,'preflight')
    extract_configuration(directory,root,relocation=relocation)
    values=cluster.environment(root/'.env.vps')
    if values['VAULT_IMAGE_TAG']!=tags[0]:fail('restored selector changed')
    if relocate_ip is not None and values['PUBLIC_IP']!=relocate_ip:fail('restored relocation IP changed')
    if not cluster.monitoring_configured():fail('monitoring configuration is missing from authenticated backup')
    cluster.validate_restored_monitoring(root,values)
    cluster.k3s_transition.preflight(root,values['PUBLIC_IP'],cluster.run,prefer_cached=True)
    preview=cluster.configured_preview()
    if preview is not None:cluster.verified_preview_image(preview)
    activation._update_journal_phase(root,identity,op,profile,'operator')
    cluster.stage_base(values)
    stage=staging.FreshRestoreStageInstaller(profile=profile,operator_yaml=operator,kubectl=cluster.kubectl)
    stage.stage()
    cluster.k3s_runtime._load_verified_application_cas(cluster.kubectl)
    activation._update_journal_phase(root,identity,op,profile,'restore')
    restored=restore_databases(cluster,directory,profile)
    runtime._guard_profile(profile,kubectl=cluster.kubectl)
    accepted=active.parse_active_profile(json.dumps(profile.as_dict()))
    plan=runtime.build_runtime_plan(accepted,render=cluster.render,values=values,kubectl=cluster.kubectl,
        manifests={'data':cluster.MANIFESTS/'data','app':cluster.application(preview),'jobs':cluster.MANIFESTS/'jobs'})
    cluster.data_layer(values,plan=plan)
    media_count=restore_objects(cluster,directory)
    activation._update_journal_phase(root,identity,op,profile,'marker-pending')
    activation._write_active_marker(root,profile,op)
    cluster.write_marker()
    activation._update_journal_phase(root,identity,op,profile,'active')
    if preview is not None:
        image=cluster.stage_preview_layer(preview);cluster.start_preview_layer(preview,image)
    cluster.application_layer(values,plan=plan)
    cluster.internal_ready(values);cluster.edge_layer(values);cluster.ready(values)
    # Fresh host needs the monitoring service and operations timer installed,
    # not merely a workload refresh. Archived secrets are preserved.
    cluster.monitoring_install(values)
    runtime.guard_activated_cluster(root,kubectl=cluster.kubectl)
    activation._remove_journal(root,identity,op)
    return {'recovered_domains':list(restored),'database_members_verified':12,
            'media_objects_verified':media_count,'active_profile_restored':True}


def main():
    from scripts.vps import cluster
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--operator-artifact',required=True,type=Path)
    parser.add_argument('--backup-receipt',required=True,type=Path)
    parser.add_argument('--revision',required=True)
    parser.add_argument('--relocate-ip')
    parser.add_argument('--certificate-dir',type=Path)
    args=parser.parse_args()
    try:result=recover(cluster=cluster,**vars(args))
    except (RuntimeError,ValueError,OSError) as exc:
        # Keep the durable state and all data for explicit recovery; never
        # run legacy restore or auto-delete a partially recovered target.
        raise SystemExit('CNPG fresh restore stopped; retain data and inspect pending state; no automatic fallback') from None
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    main()
