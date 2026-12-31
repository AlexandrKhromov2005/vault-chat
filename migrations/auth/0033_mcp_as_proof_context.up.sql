-- A nonauthorizing AS context read: exact handle digest and configured issuer/
-- resource select only a current immutable bound pending. No credential,
-- session identifier, raw nonce or grant authority is returned or mutated.
CREATE FUNCTION mcp_as_proof_context(p_digest BYTEA,p_issuer TEXT,p_resource TEXT)
RETURNS TABLE(transaction_id UUID,intent_id UUID,proposed_grant_id UUID,owner_id UUID,agent_id UUID,issuer TEXT,subject TEXT,client_id TEXT,resource_uri TEXT,scope TEXT,room_ids UUID[],grant_expires_at TIMESTAMPTZ,pending_created_at TIMESTAMPTZ,pending_expires_at TIMESTAMPTZ,nonce_digest BYTEA,prior_grant_id UUID,prior_epoch BIGINT,prior_version BIGINT)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
SELECT a.id,p.id,p.proposed_grant_id,p.owner_user_id,p.agent_user_id,l.issuer,l.subject,l.oauth_client_id,l.resource_uri,p.scope,p.room_ids,p.grant_expires_at,p.created_at,p.expires_at,p.nonce_digest,p.prior_grant_id,p.prior_epoch,p.prior_grant_version
FROM public.mcp_as_transactions a
JOIN public.mcp_owner_reviews r ON r.id=a.reserved_review_id AND r.as_transaction_id=a.id AND r.bound_pending_intent_id=a.bound_pending_intent_id
JOIN public.mcp_pending_consents p ON p.id=a.bound_pending_intent_id AND p.as_transaction_id=a.id AND p.as_review_id=r.id
JOIN public.mcp_principal_links l ON l.id=p.principal_link_id AND l.owner_user_id=p.owner_user_id
JOIN public.users u ON u.id=p.owner_user_id AND u.account_kind='human'
JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=p.agent_user_id AND owned.owner_user_id=p.owner_user_id
JOIN public.users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
CROSS JOIN ts
WHERE octet_length(p_digest)=32 AND a.handle_digest=p_digest AND l.issuer=p_issuer AND l.resource_uri=p_resource
  AND a.owner_user_id=p.owner_user_id AND a.principal_link_id=p.principal_link_id AND a.owner_credential_version=p.owner_credential_version
  AND r.owner_user_id=p.owner_user_id AND r.agent_user_id=p.agent_user_id AND r.principal_link_id=p.principal_link_id AND r.session_family_id=p.session_family_id
  AND r.owner_credential_version=p.owner_credential_version AND r.agent_credential_version=p.agent_credential_version AND r.scope=p.scope AND r.room_ids=p.room_ids AND r.grant_expires_at=p.grant_expires_at
  AND r.prior_grant_id IS NOT DISTINCT FROM p.prior_grant_id AND r.prior_epoch IS NOT DISTINCT FROM p.prior_epoch AND r.prior_grant_version IS NOT DISTINCT FROM p.prior_grant_version
  AND a.scope=p.scope AND p.scope='mcp:read' AND a.principal_digest=public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
  AND a.bound_claimed_at IS NOT NULL AND a.bound_password_verified_at=p.owner_password_verified_at AND a.bound_password_confirmed_at<=p.created_at
  AND p.owner_confirmation_method='vault-current-password-v1' AND p.owner_confirmed_at=p.created_at
  AND r.cancelled_at IS NULL AND r.retain_until>ts.now AND p.cancelled_at IS NULL AND p.redeemed_at IS NULL AND p.expires_at>ts.now AND p.expires_at<=a.expires_at AND a.expires_at>ts.now AND p.grant_expires_at>ts.now
  AND l.revoked_at IS NULL AND l.owner_credential_version=p.owner_credential_version AND u.email_verified_at IS NOT NULL AND u.credential_version=p.owner_credential_version
  AND owned.revoked_at IS NULL AND agent.credential_version=p.agent_credential_version
  AND EXISTS(SELECT 1 FROM public.sessions current WHERE current.user_id=p.owner_user_id AND current.family_id=p.session_family_id AND current.credential_version=p.owner_credential_version AND current.revoked_at IS NULL AND current.expires_at>ts.now)
  AND NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.user_id=p.owner_user_id AND d.enrolled_session_id=p.session_family_id AND d.revoked_at IS NOT NULL)
  AND ((p.prior_grant_id IS NULL AND NOT EXISTS(SELECT 1 FROM public.mcp_grants g WHERE g.agent_user_id=p.agent_user_id) AND NOT EXISTS(SELECT 1 FROM public.mcp_agent_principal_history h WHERE h.agent_user_id=p.agent_user_id))
    OR (p.prior_grant_id IS NOT NULL AND EXISTS(SELECT 1 FROM public.mcp_grants g JOIN public.mcp_grant_epochs e ON e.grant_id=g.id AND e.owner_user_id=g.owner_user_id AND e.agent_user_id=g.agent_user_id
      WHERE g.id=p.prior_grant_id AND g.owner_user_id=p.owner_user_id AND g.agent_user_id=p.agent_user_id AND e.epoch=p.prior_epoch AND g.version=p.prior_grant_version
        AND (g.revoked_at IS NOT NULL OR g.expires_at<=ts.now) AND NOT EXISTS(SELECT 1 FROM public.mcp_grant_epochs later WHERE later.agent_user_id=g.agent_user_id AND later.epoch>e.epoch)
        AND NOT EXISTS(SELECT 1 FROM public.mcp_grants other WHERE other.agent_user_id=g.agent_user_id AND other.id<>g.id AND other.revoked_at IS NULL))))
$$;
REVOKE ALL ON FUNCTION mcp_as_proof_context(BYTEA,TEXT,TEXT) FROM PUBLIC;
