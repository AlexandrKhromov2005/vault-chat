"""One-shot real source HTTPS exposure and containment, never data rollback.

The caller is the trusted locked coordinator: challenge hashes and probe
identity are independently retained before opening the edge. A failed or
ambiguous attempt remains durable; never repeat a CAS or restore old data
once clients could have written. No active markers or ordinary operation
permission are created here. This is not a standalone production command.
"""
import copy
import json
import os
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from scripts.vps import (
    cnpg_nats_real_migration as m, cnpg_nats_fresh_edge_stop as stop,
    nats_cutover_gateway_transport as transport, nats_cutover_operations as op,
)

require = m.require
j, private, edge, pair = m.j, m.private, m.edge, m.pair
START, STOP = j.COMBINED_EDGE_START_ATTEMPT_NAME, j.COMBINED_EDGE_STOP_ATTEMPT_NAME
KEYS = {'version', 'kind', 'scope', 'intent_sha256', 'cluster_uid', 'probe_id',
        'challenge_sha256', 'created_at', 'request', 'activation'}


@dataclass(frozen=True)
class Challenge:
    old_message_sha256: str
    attachment_sha256: str
    new_message_sha256: str


@dataclass(frozen=True)
class ExternalAcceptance:
    probe_id: str
    observed_at: datetime
    tls_validated: bool
    ready_http: int
    old_message_sha256: str
    attachment_sha256: str
    new_message_sha256: str


def _challenge(value):
    require(type(value) is Challenge and all(m.identity.matches(j.SHA, h) for h in asdict(value).values())
            and value.old_message_sha256 != value.new_message_sha256,
            'independently retained distinct real application challenge hashes required')
    return j.digest(private._canonical(asdict(value)))


def _bound(args, intent_sha):
    """Authenticate the durable zero-edge intent also when now exposed."""
    root = Path(args['cluster'].ROOT)
    record, journal, edge_id = (args[k] for k in ('record', 'journal', 'edge_identity'))
    pending = m._source(root, record, journal, args['marker_raw'])
    pair.verify_runtime_pair(raw=args['paired_raw'], expected_sha256=args['paired_sha256'],
                             record=record, journal=journal, scope=m.SCOPE)
    raw = private._read(root, j.COMBINED_INTENT_NAME)
    doc = pair._document(raw, intent_sha, m.KEYS)
    try:
        created = datetime.fromisoformat(doc['created_at'])
    except (TypeError, ValueError) as exc:
        raise m.q.QuiesceError('invalid real intent timestamp', code='invalid_real_migration_intent') from exc
    require(created.tzinfo is not None and created <= private._now(), 'invalid real intent timestamp')
    base = m.intent._result(record, journal, args['paired_sha256'], pending, created)
    base.update(kind=m.KIND, edge_identity_sha256=edge.identity_digest(edge_id),
                edge_intent_sha256=m.edge_intent.require_bound(root, identity=edge_id, journal=journal,
                       scope=m.SCOPE, probe_id=args['probe_id']), edge_probe_id=args['probe_id'],
                edge_services_sha256=edge_id.services_sha256)
    base['edge_attempt_sha256'] = m.edge_intent.require_attempt(root, intent_digest=base['edge_intent_sha256'])
    require(private._canonical(base) == raw, 'real source and durable intent differ')
    return raw


def _deployment(args, replicas):
    cluster, edge_id = args['cluster'], args['edge_identity']
    require(m.fresh._uid(cluster) == args['record'].cluster_uid, 'real cluster identity changed')
    obj = m.fresh._get(cluster, 'deployment', 'haproxy', namespace=edge.EDGE)
    uid, rv = edge._reference(obj, 'apps/v1', 'Deployment', edge.EDGE, 'haproxy')
    spec = copy.deepcopy(edge_id.spec)
    spec['replicas'] = replicas
    require(uid == edge_id.uid and obj.get('spec') == spec and
            edge.service_digest(m.fresh._get(cluster, 'services', '-A', namespace=None)) == edge_id.services_sha256,
            'real HAProxy identity, spec or Service inventory changed')
    return obj, uid, rv, spec


def _request(uid, rv, spec, replicas):
    return op.Request('PATCH', edge.PATH, [
        {'op':'test', 'path':'/metadata/uid', 'value':uid},
        {'op':'test', 'path':'/metadata/resourceVersion', 'value':rv},
        {'op':'test', 'path':'/spec', 'value':copy.deepcopy(spec)},
        {'op':'replace', 'path':'/spec/replicas', 'value':replicas}])


def _patch(cluster, request, replicas):
    uid, old = request.body[0]['value'], request.body[2]['value']
    transport._shape(request, edge.PATH, uid, old, replicas)
    result = json.loads(cluster.kubectl('patch', 'deployment', 'haproxy', '--type=json',
        '--patch-file=/dev/stdin', '-o', 'json', namespace=edge.EDGE,
        stdin=json.dumps(request.body), capture=True, timeout=30))
    actual_uid, _ = edge._reference(result, 'apps/v1', 'Deployment', edge.EDGE, 'haproxy')
    spec = copy.deepcopy(old); spec['replicas'] = replicas
    require(actual_uid == uid and result.get('spec') == spec, 'ambiguous real edge CAS; reconcile without retry')
    return result


def _active(args):
    obj, uid, rv, spec = _deployment(args, 1)
    status = obj.get('status', {})
    require(type(status) is dict and type(obj['metadata'].get('generation')) is int and
            status.get('observedGeneration') == obj['metadata']['generation'] and
            all(type(status.get(k)) is int and status[k] == 1 for k in
                ('replicas','readyReplicas','availableReplicas','updatedReplicas')) and
            status.get('terminatingReplicas', 0) == 0, 'real HAProxy did not converge')
    require(bool(args['cluster'].run(['ss','-H','-ltn','sport = :443'], capture=True, timeout=10).strip()),
            'real HTTPS listener missing')
    return uid, rv, spec


def start(*, intent_sha256, challenge, retain_attempt, **args):
    """After exact fenced preflight, issue one HAProxy-only CAS to one replica."""
    root = Path(args['cluster'].ROOT); m.entry.require_lock(root)
    ch = _challenge(challenge)
    require(callable(retain_attempt), 'independent durable attempt retention required')
    require(not any(os.path.lexists(root / n) for n in (START, STOP, j.COMBINED_REAL_ACCEPTANCE_NAME)),
            'prior edge start or containment attempt requires reconciliation')
    m.require_bound(expected_sha256=intent_sha256, **args)
    raw = _bound(args, intent_sha256)
    fence, _, _ = m._observe(cluster=args['cluster'], journal=args['journal'],
            edge_identity=args['edge_identity'], probe_id=args['probe_id'], outside_observer=args['outside_observer'])
    _, uid, rv, spec = _deployment(args, 0)
    require((uid, rv) == (fence.edge_uid, fence.edge_rv), 'source edge changed after final negative probe')
    request = _request(uid, rv, spec, 1)
    attempt = private._canonical({'version':1, 'kind':'real-source-edge-start-attempt', 'scope':m.SCOPE,
                'intent_sha256':intent_sha256, 'cluster_uid':args['record'].cluster_uid,
                'probe_id':args['probe_id'], 'challenge_sha256':ch, 'created_at':private._now(),
                'request':asdict(request), 'activation':False})
    m.entry.require_lock(root)
    require(_bound(args, intent_sha256) == raw, 'real intent changed before edge patch')
    m.q._require_fresh(fence.observed_at, private._now(), 'source HTTPS fence', code='invalid_real_migration_intent')
    private._write(root, START, attempt)
    require(private._read(root, START) == attempt, 'durable real start attempt differs')
    require(retain_attempt(attempt) == j.digest(attempt), 'independent attempt retention differs')
    m.entry.require_lock(root)
    require(private._read(root, START) == attempt and _bound(args, intent_sha256) == raw,
            'durable start or intent changed during independent retention')
    latest, _, _ = m._observe(cluster=args['cluster'], journal=args['journal'],
           edge_identity=args['edge_identity'],probe_id=args['probe_id'],outside_observer=args['outside_observer'])
    require((latest.edge_uid,latest.edge_rv)==(uid,rv) and _deployment(args,0)[1:]==(uid,rv,spec),
            'source edge or service inventory changed during independent retention')
    m.q._require_fresh(latest.observed_at, private._now(), 'source HTTPS fence', code='invalid_real_migration_intent')
    m.entry.require_lock(root)
    _patch(args['cluster'], request, 1)
    args['cluster'].kubectl('rollout','status','deployment/haproxy','--timeout=90s', namespace=edge.EDGE,
                           capture=True, timeout=100)
    _active(args)
    require(_bound(args, intent_sha256) == raw and private._read(root, START) == attempt,
            'real source changed after exposure; contain or reconcile')
    return {'status':'real-source-edge-started-unaccepted','attempt_sha256':j.digest(attempt), 'activation':False}


def _attempt(args, intent_sha, attempt_sha, challenge):
    root = Path(args['cluster'].ROOT)
    raw = _bound(args, intent_sha)
    attempt = private._read(root, START)
    doc = pair._document(attempt, attempt_sha, KEYS)
    try:
        created = datetime.fromisoformat(doc['created_at'])
    except (TypeError, ValueError) as exc:
        raise m.q.QuiesceError('invalid real attempt timestamp', code='invalid_real_migration_intent') from exc
    require(type(doc['version']) is int and doc['version'] == 1 and doc['kind'] == 'real-source-edge-start-attempt' and
            doc['scope'] == m.SCOPE and doc['intent_sha256'] == intent_sha and
            doc['cluster_uid'] == args['record'].cluster_uid and doc['probe_id'] == args['probe_id'] and
            doc['challenge_sha256'] == _challenge(challenge) and doc['activation'] is False and
            created.tzinfo is not None and created <= private._now(), 'real start attempt differs')
    spec = copy.deepcopy(args['edge_identity'].spec); spec['replicas'] = 0
    transport._shape(op.Request(**doc['request']), edge.PATH, args['edge_identity'].uid, spec, 1)
    return raw, attempt, created


def accept(*, intent_sha256, attempt_sha256, challenge, outside_acceptance, **args):
    """Return independently observed acceptance bytes, never activate a profile."""
    root = Path(args['cluster'].ROOT); m.entry.require_lock(root)
    require(not os.path.lexists(root / STOP), 'containment already attempted')
    evidence = _attempt(args, intent_sha256, attempt_sha256, challenge)
    before = _active(args)
    live = m.runtime.verify_paired_runtime(root=root, kubectl=args['cluster'].kubectl, scope=m.SCOPE,
        **{k:args[k] for k in ('record','journal','marker_raw','source','ha','paired_raw','paired_sha256')})
    require(live['activation'] is False and live['identity_sha256'] == j.digest(args['record'].encode()),
            'real runtime differs')
    proof = outside_acceptance()
    require(type(proof) is ExternalAcceptance and proof.probe_id == args['probe_id'] and
        proof.tls_validated is True and type(proof.ready_http) is int and proof.ready_http == 200 and
        all(getattr(proof,k) == v for k,v in asdict(challenge).items()), 'independent real HTTPS/data acceptance differs')
    m.q._require_fresh(proof.observed_at, private._now(), 'real outside application acceptance', code='invalid_real_migration_intent')
    require(proof.observed_at > evidence[2] and before == _active(args) and
            _attempt(args,intent_sha256,attempt_sha256,challenge) == evidence and not os.path.lexists(root/STOP),
            'edge or intent changed across independent acceptance')
    return private._canonical({'version':1,'kind':'real-source-edge-external-acceptance','scope':m.SCOPE,
         'cluster_uid':args['record'].cluster_uid,'intent_sha256':intent_sha256,'attempt_sha256':attempt_sha256,
         'proof':asdict(proof),'activation':False,'restore_verified':False})


def _wait_local_fence(args, *, timeout=90):
    """Controller readiness may precede termination; re-observe but never reapply."""
    end = time.monotonic() + timeout
    cluster = args['cluster']
    while True:
        _deployment(args, 0)
        pods = edge._items(m.fresh._get(cluster, 'pods', namespace=edge.EDGE), ('List','PodList'))
        listeners = cluster.run(['ss','-H','-ltn','sport = :443'], capture=True, timeout=10)
        if not any(p.get('metadata',{}).get('labels',{}).get('app') == 'haproxy' for p in pods) and not listeners.strip():
            return
        require(time.monotonic() < end, 'real HTTPS fence did not drain; reconcile without patch retry')
        time.sleep(2)


def contain(*, intent_sha256, attempt_sha256, challenge, **args):
    """Fence exact live ingress after failed/abandoned acceptance; retain data.

    This is permitted even if application health failed. An unknown mutation
    of the edge or a preceding containment attempt requires reconciliation.
    No data stores, TURN deployment, or active markers are touched.
    """
    root = Path(args['cluster'].ROOT); m.entry.require_lock(root)
    require(not os.path.lexists(root / STOP), 'prior containment attempt requires reconciliation')
    evidence = _attempt(args,intent_sha256,attempt_sha256,challenge)
    _, uid, rv, spec = _deployment(args, 1)
    request = _request(uid, rv, spec, 0)
    raw = private._canonical({'version':1,'kind':'real-source-edge-containment-attempt','scope':m.SCOPE,
        'intent_sha256':intent_sha256,'start_sha256':attempt_sha256,'request':asdict(request),
        'activation':False,'data_rollback':False})
    require(_attempt(args,intent_sha256,attempt_sha256,challenge) == evidence, 'real start attempt changed')
    private._write(root, STOP, raw)
    require(private._read(root,STOP) == raw, 'real containment attempt differs')
    m.entry.require_lock(root)
    result = _patch(args['cluster'], request, 0)
    zero = copy.deepcopy(spec); zero['replicas'] = 0
    stop._wait_stopped(args['cluster'],'haproxy',uid,zero,result['metadata'].get('generation'))
    _wait_local_fence(args)
    # The independent observer must confirm the same endpoint is now fenced;
    # failed observation does not erase the attempt or permit a second patch.
    m._observe(cluster=args['cluster'],journal=args['journal'],edge_identity=args['edge_identity'],
              probe_id=args['probe_id'],outside_observer=args['outside_observer'])
    require(private._read(root,STOP) == raw and _attempt(args,intent_sha256,attempt_sha256,challenge) == evidence,
            'real source changed after containment')
    return {'status':'real-source-edge-contained','attempt_sha256':j.digest(raw),'activation':False,'data_rollback':False}
