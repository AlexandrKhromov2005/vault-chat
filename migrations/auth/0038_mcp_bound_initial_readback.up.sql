-- Private Auth-only committed-result observation; no writer or transport.
-- Require an independent read-only READ COMMITTED transaction, so neither the
-- still-open terminal writer nor an old repeatable snapshot can return a result.
-- This is a short observation, not an irrevocable authorization receipt.
CREATE FUNCTION mcp_read_bound_initial_result(p_digest BYTEA,p_issuer TEXT,p_resource TEXT)
RETURNS TABLE(transaction_id UUID,grant_id UUID,agent_id UUID,grant_version BIGINT,scope TEXT,
    grant_created_at TIMESTAMPTZ,grant_expires_at TIMESTAMPTZ,observed_at TIMESTAMPTZ,valid_until TIMESTAMPTZ)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
SELECT a.id,g.id,g.agent_user_id,g.version,g.scope,g.created_at,g.expires_at,ts.now,
       LEAST(ts.now+interval '10 seconds',a.expires_at,r.retain_until,p.expires_at,replay.assertion_expires_at,g.expires_at,live.session_expiry)
FROM public.mcp_as_transactions a
JOIN public.mcp_pending_consents p ON p.id=a.bound_pending_intent_id AND p.as_transaction_id=a.id AND p.as_review_id=a.reserved_review_id
JOIN public.mcp_owner_reviews r ON r.id=p.as_review_id AND r.as_transaction_id=a.id AND r.bound_pending_intent_id=p.id
JOIN public.mcp_consent_assertion_replays replay ON replay.digest=p.assertion_replay_digest AND replay.intent_id=p.id AND replay.proposed_grant_id=p.proposed_grant_id
    AND replay.as_transaction_id=a.id AND replay.as_review_id=r.id AND replay.redeemed_at=p.redeemed_at
JOIN public.mcp_principal_links l ON l.id=p.principal_link_id AND l.owner_user_id=p.owner_user_id
JOIN public.mcp_grants g ON g.id=p.proposed_grant_id
CROSS JOIN ts
CROSS JOIN LATERAL(SELECT max(s.expires_at) AS session_expiry FROM public.sessions s
    WHERE s.user_id=p.owner_user_id AND s.family_id=p.session_family_id AND s.credential_version=p.owner_credential_version
    AND s.revoked_at IS NULL AND s.expires_at>ts.now) live
WHERE current_setting('transaction_read_only')='on' AND current_setting('transaction_isolation')='read committed'
  AND NOT pg_is_in_recovery() AND pg_current_xact_id_if_assigned() IS NULL
  AND octet_length(p_digest)=32 AND p_digest<>decode(repeat('00',32),'hex')
  AND octet_length(p_issuer) BETWEEN 9 AND 512 AND octet_length(p_resource) BETWEEN 13 AND 512
  AND a.handle_digest=p_digest AND l.issuer=p_issuer AND l.resource_uri=p_resource
  AND live.session_expiry IS NOT NULL AND public.mcp_bound_initial_final_valid(replay.digest)
$$;
REVOKE ALL ON FUNCTION mcp_read_bound_initial_result(BYTEA,TEXT,TEXT) FROM PUBLIC;
