"""Pure Gateway resume planning after durable provider acceptance.

This never applies a patch or opens external ingress. A trusted locked
coordinator must authenticate the root-private intent and proof, live cluster
identity, independent server defaults and captures, and separately establish
an external ingress/publisher fence. A synthetic scope is for isolated
fixtures only; production must explicitly require an approved real provider.
"""
from dataclasses import replace
import copy
from pathlib import Path

from scripts.vps import (nats_cutover_journal as j,
    nats_cutover_operations as op, nats_cutover_provider_intent as intent,
    nats_cutover_provider_proof as proof, nats_cutover_resume_plan as plan,
    nats_quiesce as q)


def require(value, message):
    if not value:
        raise q.QuiesceError(message, code='invalid_gateway_resume')


def next_gateway_request(*, journal, receipt, challenge, before, after,
                         puback_signal, persisted_intent, persisted_proof,
                         current, now, expected_scope, reviewed, defaults,
                         observed):
    """Plan exactly one CAS for Gateway; no phase advance or activation.

    All captures must be authentic direct observations, not operator-entered
    guesses. Comparing a fresh post-acceptance capture prevents an intervening
    Pod restart, changed queue, or unrelated provider activity from being
    hidden behind a previously successful receipt.
    """
    require(type(journal) is j.Journal and journal.phase == 'ha_clients_staged',
            'Gateway requires staged HA clients')
    require(type(challenge) is proof.Challenge and
            expected_scope in ('synthetic-fixture', 'approved-real-provider') and
            challenge.scope == expected_scope, 'provider scope differs')
    require(type(before) is type(after) is type(current) is proof.Capture,
            'typed direct provider captures required')
    args = dict(journal=journal, receipt=receipt, challenge=challenge, before=before)
    require(type(persisted_intent) is bytes and persisted_intent == intent.intent(**args),
            'durable provider intent differs')
    require(type(persisted_proof) is bytes and persisted_proof == intent.accepted(
            **args, after=after, puback_signal=puback_signal), 'durable provider proof differs')
    q._require_fresh(after.observed_at, now, 'provider acceptance', code='invalid_gateway_resume')
    q._require_fresh(current.observed_at, now, 'current Gateway preflight', code='invalid_gateway_resume')
    require(after.observed_at <= current.observed_at and
            current.provider_ready in (True,None) and after.provider_ready is True and
            replace(current, observed_at=after.observed_at,provider_ready=after.provider_ready) == after,
            'provider, queue or workload changed after acceptance')
    require(proof.validate_apps(journal, current.apps, current.auth) == current.apps,
            'current live workload identity differs')
    identities, versions = plan.validate_internal_prefix(journal=journal,
        reviewed=reviewed, defaults=defaults, observed=observed,
        states=current.apps, resumed=plan.ORDER)
    gateway = identities['gateway']
    spec = copy.deepcopy(observed['gateway']['spec'])
    return op.Request('PATCH', plan.PATH+'gateway', [
        {'op':'test', 'path':'/metadata/uid', 'value':gateway.uid},
        {'op':'test', 'path':'/metadata/resourceVersion', 'value':versions['gateway']},
        {'op':'test', 'path':'/spec', 'value':spec},
        {'op':'replace', 'path':'/spec/replicas', 'value':gateway.replicas}])


def locked_gateway_request(*, root, lock_fd, journal, receipt, **observations):
    """Authenticate the actual persisted chain under the existing host lock.

    This returns a plan only. The future executor must hold the same lock,
    verify an independent ingress fence and durable one-shot Gateway intent
    before sending the reviewed CAS, and never retry an ambiguous mutation.
    """
    root = Path(root)
    intent._guard(root, lock_fd, journal, receipt)
    return next_gateway_request(journal=journal, receipt=receipt,
        persisted_intent=intent._read(root, j.PROVIDER_INTENT_NAME),
        persisted_proof=intent._read(root, j.PROVIDER_PROOF_NAME),
        **observations)
