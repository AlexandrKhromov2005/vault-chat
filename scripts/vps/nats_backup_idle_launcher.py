"""Independent pinned SSH launcher for one real idle backup, no retries.

The caller provides a dedicated canary and private off-site age identity.
Only after clean source exit, unchanged committed marker and exact archived
terminal receipt does this launcher seal the authenticated backup outcome.
"""
from dataclasses import asdict
import os,select,subprocess,time
from pathlib import Path
from scripts.vps import (nats_backup_idle_channel as rpc,nats_backup_idle_store as store,nats_backup_idle_journal as ledger,
    nats_backup_idle_artifacts as artifacts,nats_backup_idle_complete as complete,cnpg_nats_cutover_launcher as launch)

require=ledger.require
ROOT=ledger.ROOT
MAX_SECONDS=5400


def _command(ssh,pin):
    require(type(ssh) is artifacts.source.t.PinnedSsh and ssh.user=='root','exact pinned idle source root required')
    return ssh.command(['env','-i','-C',str(ROOT),'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME=/root',
        'PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1','python3','-B','-S','-X','pycache_prefix=/dev/null','-m','scripts.vps.nats_backup_idle_entry','--pin',pin.encode().decode('ascii')])


def _hash(ssh,path,digest):require(ssh.read(['sha256sum','--',str(path)])==digest+'  '+str(path)+'\n','idle remote retained digest differs')


def _current(ssh,pin):
    launch._cluster(ssh,pin.cluster_uid);_hash(ssh,ROOT/ledger.active.NAME,pin.combined_sha256)
    require(ssh.read(['cat',str(ROOT/'DEPLOYED_COMMIT')]).strip()==pin.deployed_commit,'idle deployed revision differs')
    require(ssh.read(['test','!','-e',str(ROOT/ledger.NAME)])=='' and ssh.read(['test','!','-L',str(ROOT/ledger.NAME)])=='','idle pending guard still present')


def _terminal(ssh,pin,evidence,server,parent):
    result=server.terminal;rpc._result(result);require(evidence.verify_complete()==result['proof_sha256'] and server.authenticated is not None and not evidence.failed,'independent idle terminal evidence differs')
    i=evidence.intent;stage=ledger.STATE/('nats-idle-backup-'+i.operation_id+'-artifacts');op=ledger.STATE/('nats-idle-backup-'+i.operation_id)
    _current(ssh,pin);_hash(ssh,op/'intent.json',ledger.j.digest(i.encode()));_hash(ssh,op/ledger._phase_name(8),result['phase_sha256']);_hash(ssh,stage/'operation-complete.json',result['proof_sha256'])
    from datetime import datetime
    from scripts.vps import nats_quiesce_k3s as k
    phase=ssh.read(['cat',str(op/ledger._phase_name(8))]).encode();obj=k.strict_json(phase);done=evidence.docs[store.KINDS[-1]]
    require(ledger.j.digest(phase)==result['phase_sha256'] and phase==ledger.phase_document(i,index=8,previous_sha256=done['phase8_sha256'],proof_sha256=result['proof_sha256'],observed_at=datetime.fromisoformat(obj['observed_at'])),'idle terminal phase does not bind independent proof')
    launch._check_code(ssh,pin);require(evidence.verify_complete()==result['proof_sha256'],'independent idle proof changed after source verification')
    local=Path(parent)/('idle-backup-'+i.operation_id);fd=artifacts.framed._directory(local,source_side=False)
    try:
        expected=ledger.private._canonical(asdict(server.authenticated))
        with artifacts.framed.meta._open_private('offhost-authentication.json',directory_fd=fd) as stream:require(stream.read(ledger.private.MAX_BYTES+1)==expected,'local independent authentication changed')
        raw=ledger.private._canonical({'version':1,'kind':'real-idle-backup-terminal','intent_sha256':ledger.j.digest(i.encode()),'result':result,'offhost_receipt_sha256':ledger.j.digest(expected),'activation':False,'restore_verified':False})
        out=os.open('terminal.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
        try:
            with os.fdopen(out,'wb',closefd=False) as stream:stream.write(raw);stream.flush();os.fsync(out)
        finally:os.close(out)
        os.fsync(fd)
    finally:os.close(fd)
    return complete.Completed(**result)


def run(*,ssh,pin,observer,credentials,evidence_directory,artifact_parent,age_identity):
    require(type(ssh) is artifacts.source.t.PinnedSsh and ssh.user=='root' and type(pin) is store.Pin and type(observer) is rpc.observer.IdleProbe and
        observer.probe_id==pin.probe_id and asdict(observer._probe.challenge)==pin.challenge and type(credentials) is rpc.observer.probe.Credentials,'exact independent idle launcher inputs required')
    pin=store.Pin.decode(pin.encode());evidence=store.Store(evidence_directory,pin);proc=None
    try:
        launch._check_code(ssh,pin);_current(ssh,pin)
        proc=subprocess.Popen(_command(ssh,pin),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
        channel=rpc.rpc.Channel(proc.stdout.fileno(),proc.stdin.fileno());server=rpc.Server(channel,pin=pin,probe=observer,credentials=credentials,evidence=evidence,ssh=ssh,parent=artifact_parent,identity=age_identity)
        deadline=time.monotonic()+MAX_SECONDS
        while not server.finished:
            remaining=deadline-time.monotonic();require(remaining>0,'idle backup session timed out');ready,_,_=select.select([proc.stdout],[],[],remaining)
            require(bool(ready),'idle backup session timed out');server.serve_one()
        require(proc.wait(timeout=15)==0 and os.read(proc.stdout.fileno(),1)==b'','idle source process or framed stream did not complete')
        return _terminal(ssh,pin,evidence,server,artifact_parent)
    except Exception:raise ledger.q.QuiesceError('idle backup session failed; edge state may be unconfirmed; independently reconcile durable intent without retry',code='invalid_idle_backup_journal') from None
    finally:observer.close();launch._close(proc)
