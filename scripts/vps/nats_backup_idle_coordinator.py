"""One locked real idle backup transaction, not a standalone CLI.

A trusted separate observer must retain the exact phase evidence, perform old
canary reads and authenticate transferred ciphertext off-host. This coordinator
holds the actual committed runtime lock from preflight to exact guard cleanup.
No activation, deployment, provider send, or historical data rollback.
"""
from pathlib import Path
from scripts.vps import (nats_backup_idle_start as start,nats_backup_idle_base as base,
    nats_backup_idle_resume as resume,nats_backup_idle_reopen as reopen,nats_backup_idle_complete as complete,
    nats_backup_idle_artifacts as artifacts,nats_backup_idle_authenticate as auth,nats_backup_idle_journal as ledger,
    nats_backup_idle_media as media,cnpg_nats_source_entry as source,nats_quiesce as q)

require=ledger.require
j,private=ledger.j,ledger.private


def run(*,cluster,code_sha256,challenge,positive_observer,outside_observer,direct_reader,outside_read,retain,offhost_authenticate):
    require(Path(cluster.ROOT)==ledger.ROOT and type(code_sha256) is str and j.SHA.fullmatch(code_sha256) and
        source.code_digest(source.code_files(ledger.ROOT))==code_sha256 and type(challenge) is reopen.edge.real.Challenge and
        all(callable(x) for x in (positive_observer,outside_observer,direct_reader,outside_read,retain,offhost_authenticate)),
        'fixed reviewed root and independent idle observer required')
    ledger.entry.require_lock(ledger.ROOT)
    stopped=start.start(cluster=cluster,positive_observer=positive_observer,outside_observer=outside_observer,retain=retain)
    require(type(stopped) is start.Stopped and stopped.backup_authorized is False,'exact idle stopped receipt required')
    intent,handle=stopped.intent,stopped.handle
    shared=dict(cluster=cluster,intent=intent,handle=handle,baseline=stopped.baseline,outside_observer=outside_observer,
        fence_sha256=stopped.fence_sha256,source=stopped.source,ha=stopped.ha,retain=retain)
    try:
        candidate=base.capture(**shared,expected_previous_sha256=stopped.phase_sha256)
        require(type(candidate) is base.Candidate and candidate.backup_verified is False,'exact idle candidate required')
        stage=media._stage(intent);candidate_sha=j.digest(private._read(stage,'backup-candidate.json'))
        ledger.entry.require_lock(ledger.ROOT)
        ready=resume.resume(**shared,candidate=candidate,expected_candidate_sha256=candidate_sha)
        exposed=reopen.reopen(**shared,ready=ready,candidate=candidate,candidate_sha256=candidate_sha,challenge=challenge,direct_reader=direct_reader,outside_read=outside_read)
        require(type(exposed) is reopen.Exposed and exposed.backup_verified is False and ledger.read_chain(intent)[:2]==(7,exposed.phase_sha256),'exact idle reopened phase required')
        manifest,archive_bytes=base.receipt.ciphertext_manifest(stage/candidate.backup_id);cipher,info=media._digest_regular(stage/base.SIDE)
        require(manifest==candidate.manifest_sha256 and cipher==candidate.checkpoint_ciphertext_sha256 and candidate_sha==j.digest(private._read(stage,'backup-candidate.json')),'idle candidate artifacts changed before off-host transfer')
        media_phase=j.digest(private._read(ledger._path(intent),ledger._phase_name(3)))
        pin=artifacts.Pin(intent.operation_id,j.digest(intent.encode()),candidate_sha,exposed.proof_sha256,candidate.backup_id,manifest,archive_bytes,cipher,info.st_size,code_sha256)
        authenticated,expected_sha256=offhost_authenticate(pin,intent,stopped.fence_sha256,media_phase)
        require(type(authenticated) is auth.Authenticated and isinstance(expected_sha256,str) and j.SHA.fullmatch(expected_sha256),'independent off-host idle authentication unavailable')
        return complete.complete(cluster=cluster,intent=intent,handle=handle,ready=ready,exposed=exposed,candidate=candidate,candidate_sha256=candidate_sha,
            authenticated=authenticated,expected_authenticated_sha256=expected_sha256,baseline=stopped.baseline,challenge=challenge,outside_read=outside_read,source=stopped.source,ha=stopped.ha,retain=retain)
    except Exception as exc:
        # A partial candidate must never become COMPLETE. Recover only the
        # original still-stopped typed handle (Auth first), keep the durable
        # guard and edge state. Explicit recovery is needed if the transaction
        # did not reach safely reopened HTTPS; never repeat an ambiguous CAS.
        try:
            if handle._producer._state=='auth_quiesced':handle.resume()
        except Exception:pass
        if isinstance(exc,q.QuiesceError) and exc.code==reopen.edge.CONTAINMENT_UNCONFIRMED:raise
        raise q.QuiesceError('idle backup did not complete; reconcile retained intent without retry',code='invalid_idle_backup_journal') from None
