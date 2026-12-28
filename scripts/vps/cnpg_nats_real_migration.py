"""In-place approved-real migration commit intent, while HTTPS is fenced.

A production source retains its original standalone claim and the existing
HAProxy Deployment at zero. The fresh-recovery no-edge-workload guard cannot
be used for this case. This component re-observes the real source under the
host operation lock, uses independently retained recovery and external probe
identities, and persists the exact intent. It cannot open the edge, activate
the profile, or make ordinary backup/reconciliation legal. The subsequent
executor must separately verify externally accepted HTTPS/application data
after a reviewed edge CAS, and retain authenticated operational recovery proof.
"""
from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path

from scripts.vps import (
    cnpg_activation_entry as entry,
    cnpg_nats_active_profile as active,
    cnpg_nats_combined_intent as intent,
    cnpg_nats_combined_runtime as runtime,
    cnpg_nats_runtime_identity as identity,
    nats_combined_fresh_restore as fresh,
    nats_combined_paired_receipt as pair,
    nats_cutover_edge_fence as edge,
    nats_cutover_edge_intent as edge_intent,
    nats_cutover_journal as j,
    nats_cutover_provider_intent as private,
    nats_quiesce as q,
)

SCOPE = 'approved-real-provider'
KIND = 'combined-real-migration-commit-intent'
KEYS = intent.KEYS | {'edge_identity_sha256', 'edge_intent_sha256', 'edge_attempt_sha256',
                      'edge_probe_id', 'edge_services_sha256'}


@dataclass(frozen=True)
class OutsideFence:
    """Observation by the trusted, independent same-endpoint TLS observer."""
    probe_id: str
    observed_at: datetime
    reachable: bool


def require(ok, message):
    if not ok:
        raise q.QuiesceError(message, code='invalid_real_migration_intent')


def _source(root, record, journal, marker_raw):
    entry.require_lock(root)
    require(type(record) is identity.RuntimeIdentity and type(journal) is j.Journal
            and journal.phase == 'ha_clients_staged' and record.scope == SCOPE
            and record.origin == 'migration' and record.cluster_uid == journal.identity.cluster_uid
            and record.retained_original is not None, 'exact staged real source identity required')
    require(not any(os.path.lexists(root / name) for name in (
        active.NAME, '.env.cnpg-transition', j.RECOVERY_INTENT_NAME,
        j.ROLLBACK_INTENT_NAME, j.SOURCE_RESTORE_INTENT_NAME)),
        'active, recovery or rollback marker precludes source commit')
    return intent._pending(root, record, journal, marker_raw)


def _observe(*, cluster, journal, edge_identity, probe_id, outside_observer):
    root = Path(cluster.ROOT)
    entry.require_lock(root)
    require(type(edge_identity) is edge.EdgeIdentity and identity.matches(j.SHA, probe_id),
            'independent exact real edge probe identity required')
    before = edge_intent.require_bound(root, identity=edge_identity, journal=journal,
                                       scope=SCOPE, probe_id=probe_id)
    attempt = edge_intent.require_attempt(root, intent_digest=before)
    observed = fresh._get(cluster, 'deployment', 'haproxy', namespace=edge.EDGE)
    services = fresh._get(cluster, 'services', '-A', namespace=None)
    pods = fresh._get(cluster, 'pods', namespace=edge.EDGE)
    # This is the actual local HTTPS listener check, not a check of all
    # edge ports: coturn may legitimately remain deployed on the source.
    listeners = cluster.run(['ss', '-H', '-ltn', 'sport = :443'], capture=True, timeout=10)
    outside = outside_observer()
    require(type(outside) is OutsideFence and outside.probe_id == probe_id
            and outside.reachable is False, 'fresh independent outside HTTPS fence required')
    now = private._now()
    q._require_fresh(outside.observed_at, now, 'outside source HTTPS fence',
                     code='invalid_real_migration_intent')
    fence = edge.verify(identity=edge_identity, journal=journal, observed=observed,
                       services=services, pods=pods, host_listener_output=listeners,
                       outside_tls_reachable=outside.reachable, probe_id=probe_id,
                       scope=SCOPE, observed_at=outside.observed_at, now=now)
    # CAS intent and local fence cannot change while collecting the outside probe.
    repeated = edge.verify(identity=edge_identity, journal=journal,
        observed=fresh._get(cluster, 'deployment', 'haproxy', namespace=edge.EDGE),
        services=fresh._get(cluster, 'services', '-A', namespace=None),
        pods=fresh._get(cluster, 'pods', namespace=edge.EDGE),
        host_listener_output=cluster.run(['ss', '-H', '-ltn', 'sport = :443'], capture=True, timeout=10),
        outside_tls_reachable=outside.reachable, probe_id=probe_id, scope=SCOPE,
        observed_at=outside.observed_at, now=private._now())
    require(repeated == fence, 'source HTTPS fence changed during outside observation')
    require(edge_intent.require_bound(root, identity=edge_identity, journal=journal,
                                      scope=SCOPE, probe_id=probe_id) == before
            and edge_intent.require_attempt(root, intent_digest=before) == attempt,
            'durable source edge intent changed')
    entry.require_lock(root)
    q._require_fresh(fence.observed_at, private._now(), 'source HTTPS fence',
                     code='invalid_real_migration_intent')
    return fence, before, attempt


def _result(record, journal, paired_sha256, pending, created, observed):
    fence, edge_sha, attempt_sha = observed
    doc = intent._result(record, journal, paired_sha256, pending, created)
    doc.update(kind=KIND, edge_identity_sha256=fence.identity_sha256,
               edge_intent_sha256=edge_sha, edge_attempt_sha256=attempt_sha,
               edge_probe_id=fence.probe_id, edge_services_sha256=fence.services_sha256)
    return doc


def _preflight(*, cluster, record, journal, marker_raw, source, ha, paired_raw,
               paired_sha256, edge_identity, probe_id, outside_observer):
    root = Path(cluster.ROOT)
    pending = _source(root, record, journal, marker_raw)
    # The independent recovery proof must be authenticated before reading any
    # live source state; a digest derived from untrusted data is not a pin.
    pair.verify_runtime_pair(raw=paired_raw, expected_sha256=paired_sha256,
                             record=record, journal=journal, scope=SCOPE)
    args = dict(cluster=cluster, journal=journal, edge_identity=edge_identity,
                probe_id=probe_id, outside_observer=outside_observer)
    first = _observe(**args)
    result = runtime.verify_paired_runtime(root=root, record=record, journal=journal,
                    marker_raw=marker_raw, source=source, ha=ha, kubectl=cluster.kubectl,
                    scope=SCOPE, paired_raw=paired_raw, paired_sha256=paired_sha256)
    require(result == {'status': 'paired-runtime-read-only-preflight',
                      'paired_sha256': paired_sha256, 'identity_sha256': j.digest(record.encode()),
                      'scope': SCOPE, 'broker_count': 3,
                      'retained_original': record.retained_original.pvc,
                      'activation': False, 'restore_verified': False},
            'live source preflight differs from independently recovered candidate')
    last = _observe(**args)
    require(last[0].observed_at > first[0].observed_at and first[1:] == last[1:]
            and first[0].identity_sha256 == last[0].identity_sha256
            and first[0].edge_rv == last[0].edge_rv
            and first[0].services_sha256 == last[0].services_sha256
            and pending == _source(root, record, journal, marker_raw),
            'real source or independently observed fence changed')
    return pending, last


def begin(**args):
    """Persist one exact new source-migration intent, not activation permission."""
    root = Path(args['cluster'].ROOT)
    entry.require_lock(root)
    require(not os.path.lexists(root / j.COMBINED_INTENT_NAME),
            'combined commit intent exists; reconcile instead')
    pending, observed = _preflight(**args)
    raw = private._canonical(_result(args['record'], args['journal'], args['paired_sha256'],
                                     pending, private._now(), observed))
    entry.require_lock(root)
    private._write(root, j.COMBINED_INTENT_NAME, raw)
    require(private._read(root, j.COMBINED_INTENT_NAME) == raw, 'persisted real intent differs')
    return j.digest(raw)


def require_bound(*, expected_sha256, **args):
    """Revalidate the pinned intent and fresh real source before later execution."""
    root = Path(args['cluster'].ROOT)
    entry.require_lock(root)
    raw = private._read(root, j.COMBINED_INTENT_NAME)
    doc = pair._document(raw, expected_sha256, KEYS)
    try:
        created = datetime.fromisoformat(doc['created_at'])
    except (TypeError, ValueError) as exc:
        raise q.QuiesceError('invalid real intent time', code='invalid_real_migration_intent') from exc
    require(created.tzinfo is not None and created <= private._now() and doc['kind'] == KIND and doc['scope'] == SCOPE
            and doc['origin'] == 'migration', 'wrong real migration intent')
    pending, observed = _preflight(**args)
    require(private._canonical(_result(args['record'], args['journal'], args['paired_sha256'],
                      pending, created, observed)) == raw
            and private._read(root, j.COMBINED_INTENT_NAME) == raw,
            'durable real intent differs from fresh source')
    return {'status': 'combined-real-migration-intent-bound', 'intent_sha256': expected_sha256,
            'activation': False, 'restore_verified': False}
