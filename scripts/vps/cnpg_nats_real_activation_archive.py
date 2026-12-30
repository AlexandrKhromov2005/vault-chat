"""One locked archive commit for an independently qualified real activation.

The earlier CNPG and K3s markers are preserved byte-for-byte. Copy every exact
pending source document and the independent terminal/lab proofs to a fsynced
private archive before writing the two combined markers. Keep an exclusive
commit guard until all exact archived pending files have been removed. This
never applies a manifest, scales a workload, or restores data.
"""
from dataclasses import asdict
import os,stat
from pathlib import Path
from scripts.vps import (cnpg_nats_real_activation_plan as plan,cnpg_nats_active_profile as active,
    cnpg_nats_operational_plan as operational,cnpg_runtime as db,cnpg_nats_combined_runtime as combined,
    cnpg_nats_runtime_identity as identity,nats_cutover_locked_target as target,nats_cutover_locked_source as locked,
    nats_cutover_storage as storage,nats_quiesce_k3s as k,nats_profile,cnpg_activation as activation)

require=plan.require
j,private,f=plan.j,plan.private,plan.f
COMMIT=j.REAL_ACTIVATION_COMMIT_NAME
ARCHIVE='.real-combined-activation-receipts'
EXISTING=('.env.cnpg','.env.cluster')
NEW=(nats_profile.NATS_HA_MARKER_NAME,active.NAME)


def _unchanged(root,original,new=None):
    require(all(private._read(root,n)==raw for n,raw in original.items()),'original CNPG or K3s marker changed')
    if new is not None:require(all(private._read(root,n)==raw for n,raw in new.items()),'new combined marker changed')


def _unlink_exact(root,name,raw):
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        item=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        try:
            info=os.fstat(item);require(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and 0<info.st_size<=private.MAX_BYTES,'unsafe real activation pending file')
            with os.fdopen(item,'rb',closefd=False) as stream:require(stream.read(private.MAX_BYTES+1)==raw,'real activation pending bytes changed')
            current=os.stat(name,dir_fd=fd,follow_symlinks=False);require((info.st_dev,info.st_ino,info.st_ctime_ns)==(current.st_dev,current.st_ino,current.st_ctime_ns),'real activation pending inode changed')
            os.unlink(name,dir_fd=fd);os.fsync(fd)
        finally:os.close(item)
    finally:os.close(fd)


def _archive_commit(root,prepared,journal,documents,terminal_raw,lab_raw,retain,check_live):
    """Private helper: caller has freshly run the independently pinned live plan."""
    plan.entry.require_lock(root);value=prepared.profile
    require(type(prepared) is plan.Prepared and prepared.activation is False and value.runtime.scope==plan.m.SCOPE and value.runtime.origin=='migration' and journal.phase=='ha_clients_staged' and journal.identity.cluster_uid==value.runtime.cluster_uid and journal.identity.deployed_commit==value.runtime.deployed_commit and
        journal.identity.cnpg_marker_sha256==value.runtime.cnpg_marker_sha256 and documents.get(j.JOURNAL_NAME)==journal.encode() and
        tuple(documents)==plan.PENDING and all(j.digest(documents[n])==prepared.pending_hashes[n] for n in plan.PENDING) and
        j.digest(terminal_raw)==prepared.terminal_sha256 and j.digest(lab_raw)==prepared.operational_lab_sha256,'exact real activation prepared evidence required')
    require(not any(os.path.lexists(root/n) for n in (COMMIT,ARCHIVE,*NEW)) and set(prepared.pending_hashes)==set(plan.PENDING),'prior real activation attempt requires reconciliation')
    original={n:private._read(root,n) for n in EXISTING};require(original['.env.cluster']==b'VAULT_RUNTIME=k3s\n' and j.digest(original['.env.cnpg'])==value.runtime.cnpg_marker_sha256,'existing committed CNPG/K3s markers differ')
    new={NEW[0]:nats_profile.NATS_HA_MARKER_CONTENT,NEW[1]:value.encode()}
    intent=private._canonical({'version':1,'kind':'real-combined-activation-commit','scope':value.runtime.scope,'runtime_sha256':j.digest(value.runtime.encode()),
        'terminal_sha256':prepared.terminal_sha256,'operational_lab_sha256':prepared.operational_lab_sha256,'live_sha256':prepared.live_sha256,'preflight_sha256':prepared.preflight_sha256,
        'documents':prepared.pending_hashes,'preserved_markers':{n:j.digest(raw) for n,raw in original.items()},'new_markers':{n:j.digest(raw) for n,raw in new.items()},'data_rollback':False})
    private._write(root,COMMIT,intent);digest=j.digest(intent);require(retain(intent)==digest and private._read(root,COMMIT)==intent,'independent real commit attempt retention differs')
    archive=root/ARCHIVE;archive.mkdir(mode=0o700);activation._fsync_directory(root)
    # Keep the original stage journal exact. The terminal progression is a new
    # archived document, never a rewrite of the hash-bound pending journal.
    terminal_journal=journal.advance('ha_verified',prepared.terminal_sha256).advance('committed',digest).encode()
    extra={COMMIT:intent,'final-exposure-terminal.json':terminal_raw,'operational-lab.json':lab_raw,'terminal-journal.json':terminal_journal}
    for n,raw in (*documents.items(),*extra.items(),*original.items(),*new.items()):
        private._write(archive,n,raw);require(private._read(archive,n)==raw,'real activation archive bytes differ')
    require(retain(terminal_journal)==j.digest(terminal_journal),'independent terminal journal retention differs')
    _unchanged(root,original);require(all(private._read(root,n)==raw for n,raw in documents.items()) and private._read(root,COMMIT)==intent,'real pending evidence changed before marker write')
    for n,raw in new.items():private._write(root,n,raw);require(private._read(root,n)==raw,'real combined marker differs')
    require(active.decode(private._read(root,active.NAME,active.MAX_BYTES),scope=plan.m.SCOPE)==value and nats_profile.marker_enabled(root),'new real combined markers do not decode')
    check_live();_unchanged(root,original,new)
    # The operation guard remains present even when the last original journal
    # is removed. No unknown name can be cleared here.
    for n in (*[k for k in plan.PENDING if k!=j.JOURNAL_NAME],j.JOURNAL_NAME):
        plan.entry.require_lock(root);raw=documents[n];require(private._read(archive,n)==raw and private._read(root,COMMIT)==intent,'real pending file not exactly archived')
        _unchanged(root,original,new);_unlink_exact(root,n,raw)
    require({x.name for x in root.iterdir() if x.name.startswith('.env.nats-') or x.name=='.env.cnpg-transition'}=={COMMIT},'unexpected pending marker before final guard cleanup')
    require(all(private._read(archive,n)==raw for n,raw in (*documents.items(),*extra.items(),*original.items(),*new.items())),'real archived evidence changed before final cleanup')
    _unchanged(root,original,new);check_live();_unlink_exact(root,COMMIT,intent)
    return digest,j.digest(terminal_journal),intent


def commit(*,retain,**kwargs):
    """Fresh independent live plan and strict archive commit; no API applies."""
    require(callable(retain),'independent real activation attempt retention required')
    prepared=plan.inspect(**kwargs);record=kwargs['record'];journal=kwargs['journal'];cluster=kwargs['cluster'];root=cluster.ROOT;pin=kwargs['pin']
    terminal_doc=plan._terminal(kwargs['terminal_raw'],prepared.terminal_sha256,pin);documents=plan._pending(root,pin,terminal_doc,prepared.pending_hashes)
    live_args={k:kwargs[k] for k in ('cluster','record','journal','marker_raw','source','ha','paired_raw','paired_sha256','edge_identity','probe_id')}
    edge_before=f.e._active(live_args);inventory=f.c._inventory(live_args);tr=target.TargetTransport(record.cluster_uid)
    profile=plan.cnpg.parse_active_profile(kwargs['marker_raw'])
    def snapshot():
        end=k.deadline(120);database=db._guard_database_runtime(profile,kubectl=cluster.kubectl);combined.require_only_reviewed_nats_and_no_siem(cluster.kubectl,kwargs['ha'])
        raw={n:tr.read_list(kind,q.NAMESPACE,timeout=min(30,k.remaining(end))) for n,kind in locked.KINDS.items()}
        evidence=storage.verify('ha',original=record.retained_original,pvs=tr.volumes(timeout=min(30,k.remaining(end))),**raw)
        identity.verify_live(record,scope=plan.m.SCOPE,cluster_uid=tr.cluster_uid,deployed_commit=record.deployed_commit,marker_raw=kwargs['marker_raw'],source=kwargs['source'],ha=kwargs['ha'],observation=evidence)
        material=target._tls_material(root);tls=target._secret_receipt(tr,material,end);require(f.e._active(live_args)==edge_before and f.c._inventory(live_args)==inventory,'actual final edge/app identity changed during archive')
        return database,evidence,tls
    q=plan.q;before=snapshot()
    def check_live():
        plan.entry.require_lock(root);require(snapshot()==before,'actual real data/TLS/runtime changed during marker archive')
        ch=f.e.Challenge(**pin.drain_pin.fence_pin.source_pin.challenge);outside=kwargs['outside_confirm_accepted']()
        require(type(outside) is f.e.ExternalAcceptance and outside.probe_id==live_args['probe_id'] and outside.tls_validated is True and outside.ready_http==200 and all(getattr(outside,k)==v for k,v in asdict(ch).items()),'public data read differs before marker commit')
        q._require_fresh(outside.observed_at,private._now(),'real archive final HTTPS',code='invalid_real_migration_intent')
        f.c._reads(kwargs['gateway_reader'],inventory[1],ch,outside.observed_at)
        require(f.e._active(live_args)==edge_before and f.c._inventory(live_args)==inventory,'real source changed during final direct reads')
    check_live();digest,terminal_sha,intent=_archive_commit(root,prepared,journal,documents,kwargs['terminal_raw'],kwargs['operational_lab_raw'],retain,check_live)
    try:
        require(active.read(root,scope=plan.m.SCOPE)==prepared.profile,'real combined profile did not commit exactly')
        checked=operational.preflight_existing(cluster=cluster,data=kwargs['data'],source=kwargs['source'],ha=kwargs['ha'],jobs=kwargs['jobs'],scope=plan.m.SCOPE)
        require(checked['marker_sha256']==j.digest(prepared.profile.encode()),'real committed operational preflight differs')
    except Exception:
        # Do not roll back marker/data. Restore a fail-closed pending guard if
        # the post-cleanup normal preflight cannot independently confirm it.
        if not os.path.lexists(root/COMMIT):private._write(root,COMMIT,intent)
        raise
    return {'status':'real-combined-profile-committed','intent_sha256':digest,'terminal_journal_sha256':terminal_sha,'marker_sha256':j.digest(prepared.profile.encode()),'activation':True,'data_rollback':False}
