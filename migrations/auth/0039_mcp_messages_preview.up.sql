-- Internal preview storage only. Existing AS allocator/resolve, signed consent,
-- pending, grant, capability and tool contracts remain metadata-only.
ALTER TABLE mcp_as_transactions DROP CONSTRAINT mcp_as_transactions_scope_check,
    ADD CONSTRAINT mcp_as_transactions_scope_check CHECK(scope IN ('mcp:read','mcp:messages:read')),
    ADD CONSTRAINT mcp_as_messages_preview_only CHECK(scope='mcp:read' OR (
        bound_claimed_at IS NULL AND bound_password_verified_at IS NULL
        AND bound_password_confirmed_at IS NULL AND bound_pending_intent_id IS NULL));
ALTER TABLE mcp_owner_reviews DROP CONSTRAINT mcp_owner_reviews_scope_check,
    ADD CONSTRAINT mcp_owner_reviews_scope_check CHECK(scope IN ('mcp:read','mcp:messages:read')),
    ADD CONSTRAINT mcp_owner_messages_preview_only CHECK(scope='mcp:read' OR (
        as_transaction_id IS NOT NULL AND prior_grant_id IS NULL AND prior_epoch IS NULL
        AND prior_grant_version IS NULL AND claimed_at IS NULL AND pending_intent_id IS NULL
        AND bound_pending_intent_id IS NULL));

-- Keep the existing reservation trigger, exact immutable scope and owner lock.
-- An initial message preview must not reuse an agent with any grant history.
CREATE FUNCTION mcp_messages_preview_initial_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NEW.scope='mcp:messages:read' THEN
        PERFORM pg_advisory_xact_lock(hashtextextended('auth.sessions:'||NEW.owner_user_id::text,0));
        IF EXISTS(SELECT 1 FROM public.mcp_agent_principal_history WHERE agent_user_id=NEW.agent_user_id)
           OR EXISTS(SELECT 1 FROM public.mcp_grants WHERE agent_user_id=NEW.agent_user_id) THEN
            RAISE EXCEPTION 'MCP message preview requires a fresh agent' USING ERRCODE='23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_messages_preview_initial_guard() FROM PUBLIC;
CREATE TRIGGER mcp_messages_preview_initial BEFORE INSERT ON mcp_owner_reviews
    FOR EACH ROW EXECUTE FUNCTION mcp_messages_preview_initial_guard();

-- A preview-only row must not appear as ready in the existing metadata
-- review status protocol. The new scope has no runtime entry point yet.
CREATE OR REPLACE FUNCTION mcp_as_bound_review_status(p_review UUID,p_owner UUID,p_session UUID,p_family UUID,p_cv BIGINT,p_origin TEXT)
RETURNS TEXT LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
SELECT CASE
    WHEN r.bound_pending_intent_id IS NOT NULL THEN CASE
      WHEN p.id IS NULL OR p.expires_at<=ts.now THEN 'expired'
      WHEN p.cancelled_at IS NOT NULL THEN 'cancelled'
      ELSE 'pending' END
    WHEN r.cancelled_at IS NOT NULL THEN 'cancelled'
    WHEN r.expires_at<=ts.now OR a.id IS NULL OR a.expires_at<=ts.now THEN 'expired'
    WHEN a.bound_password_verified_at IS NOT NULL AND ts.now>=a.bound_password_verified_at+interval '30 seconds' THEN 'expired'
    WHEN a.bound_password_verified_at IS NOT NULL AND a.bound_password_confirmed_at IS NOT NULL THEN 'password_verified'
    WHEN a.bound_claimed_at IS NOT NULL THEN 'claimed'
    ELSE 'ready' END
FROM public.mcp_owner_reviews r
JOIN public.mcp_principal_links l ON l.id=r.principal_link_id AND l.owner_user_id=r.owner_user_id
JOIN public.users u ON u.id=r.owner_user_id AND u.account_kind='human'
JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=r.agent_user_id AND owned.owner_user_id=r.owner_user_id
JOIN public.users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
LEFT JOIN public.mcp_as_transactions a ON a.id=r.as_transaction_id AND a.reserved_review_id=r.id AND a.owner_user_id=r.owner_user_id
    AND a.principal_link_id=r.principal_link_id AND a.owner_credential_version=r.owner_credential_version AND a.scope=r.scope
    AND a.principal_digest=public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
LEFT JOIN public.mcp_pending_consents p ON p.id=r.bound_pending_intent_id AND p.as_transaction_id=r.as_transaction_id AND p.as_review_id=r.id AND p.owner_user_id=r.owner_user_id AND p.redeemed_at IS NULL
CROSS JOIN ts
WHERE r.id=p_review AND r.scope='mcp:read' AND r.as_transaction_id IS NOT NULL AND r.owner_user_id=p_owner AND r.session_family_id=p_family AND r.owner_credential_version=p_cv AND r.origin=p_origin
  AND owned.revoked_at IS NULL AND agent.credential_version=r.agent_credential_version
  AND r.retain_until>ts.now AND u.email_verified_at IS NOT NULL AND u.credential_version=p_cv AND l.revoked_at IS NULL AND l.owner_credential_version=p_cv
  AND EXISTS(SELECT 1 FROM public.sessions original JOIN public.sessions current ON current.family_id=original.family_id AND current.user_id=original.user_id
       WHERE original.id=p_session AND original.user_id=p_owner AND original.family_id=p_family AND original.credential_version=p_cv
         AND current.credential_version=p_cv AND current.revoked_at IS NULL AND current.expires_at>ts.now)
$$;
REVOKE ALL ON FUNCTION mcp_as_bound_review_status(UUID,UUID,UUID,UUID,BIGINT,TEXT) FROM PUBLIC;
