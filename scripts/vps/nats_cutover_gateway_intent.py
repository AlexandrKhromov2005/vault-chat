"""Durable one-shot Gateway intent; no Kubernetes mutation or ingress open.

The caller must be a trusted coordinator, supply direct fresh observations,
and hold the same operation lock through the later CAS and verification. An
existing record (including partial writes) is a recovery blocker, not a retry.
"""
from dataclasses import asdict
import os
from pathlib import Path

from scripts.vps import (nats_cutover_gateway_plan as plan, nats_cutover_edge_fence as edge,
    nats_cutover_edge_intent as edge_intent, nats_cutover_journal as j, nats_cutover_provider_intent as provider, nats_quiesce as q)


def require(value,message):
    if not value:
        raise q.QuiesceError(message,code='invalid_gateway_intent')


def begin(*,root,lock_fd,journal,receipt,edge_identity,edge_observed,edge_services,
          edge_pods,host_listener_output,outside_tls_reachable,probe_id,edge_observed_at,
          **observations):
    """Verify live fence and exact provider chain, persist before any apply.

    This is not permission to open HAProxy or advance the journal. Future
    executor must re-observe actual ingress fence and all required runtime
    identities immediately before/after sending exactly the returned request.
    """
    root=Path(root)
    provider._guard(root,lock_fd,journal,receipt)
    require(not any(os.path.lexists(root/name) for name in (j.GATEWAY_INTENT_NAME,j.GATEWAY_APPLY_ATTEMPT_NAME)),
            'Gateway intent already exists; reconcile')
    now=provider._now()
    require('now' not in observations,'coordinator cannot supply the locked clock')
    edge_digest=edge_intent.require_bound(root,identity=edge_identity,journal=journal,scope=observations.get('expected_scope'),probe_id=probe_id)
    edge_attempt=edge_intent.require_attempt(root,intent_digest=edge_digest)
    fence=edge.verify(identity=edge_identity,journal=journal,observed=edge_observed,
        services=edge_services,pods=edge_pods,host_listener_output=host_listener_output,
        outside_tls_reachable=outside_tls_reachable,probe_id=probe_id,scope=observations.get('expected_scope'),
        observed_at=edge_observed_at,now=now)
    # The provider proof and external fence must both still be fresh, including
    # after any collection latency; never accept an observation made earlier.
    require(edge_observed_at>=observations['after'].observed_at,'edge fence predates provider acceptance')
    request=plan.locked_gateway_request(root=root,lock_fd=lock_fd,journal=journal,
        receipt=receipt,now=now,**observations)
    raw=provider._canonical({'version':1,'journal':j.digest(journal.encode()),
        'internal':receipt.sha256,'provider_intent':j.digest(provider._read(root,j.PROVIDER_INTENT_NAME)),
        'provider_proof':j.digest(provider._read(root,j.PROVIDER_PROOF_NAME)),
        'edge_intent':edge_digest,'edge_attempt':edge_attempt,'fence':asdict(fence),'request':asdict(request),
        'accepted_at':observations['after'].observed_at,'created_at':now})
    provider._guard(root,lock_fd,journal,receipt)
    provider._write(root,j.GATEWAY_INTENT_NAME,raw)
    require(provider._read(root,j.GATEWAY_INTENT_NAME)==raw,'persisted Gateway intent differs')
    return j.digest(raw),request
