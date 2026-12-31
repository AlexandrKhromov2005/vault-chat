LOCK TABLE mcp_as_transactions,mcp_owner_reviews,mcp_pending_consents IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS(SELECT 1 FROM mcp_as_transactions WHERE bound_pending_intent_id IS NOT NULL) OR EXISTS(SELECT 1 FROM mcp_owner_reviews WHERE bound_pending_intent_id IS NOT NULL) OR EXISTS(SELECT 1 FROM mcp_pending_consents WHERE as_transaction_id IS NOT NULL OR as_review_id IS NOT NULL) THEN
        RAISE EXCEPTION 'MCP AS bound pending states still retained';
    END IF;
END $$;
DROP TRIGGER mcp_as_bound_pending_complete ON mcp_as_transactions;
DROP TRIGGER mcp_as_bound_pending_after ON mcp_pending_consents;
DROP TRIGGER mcp_as_bound_pending_before ON mcp_pending_consents;
DROP FUNCTION mcp_as_bound_pending_complete_guard();
DROP FUNCTION mcp_as_bound_pending_after_insert();
DROP FUNCTION mcp_as_bound_pending_before_write();
CREATE OR REPLACE FUNCTION mcp_as_bound_review_status(p_review UUID,p_owner UUID,p_session UUID,p_family UUID,p_cv BIGINT,p_origin TEXT)
RETURNS TEXT LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
SELECT CASE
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
CROSS JOIN ts
WHERE r.id=p_review AND r.as_transaction_id IS NOT NULL AND r.owner_user_id=p_owner AND r.session_family_id=p_family AND r.owner_credential_version=p_cv AND r.origin=p_origin
  AND owned.revoked_at IS NULL AND agent.credential_version=r.agent_credential_version
  AND r.retain_until>ts.now AND u.email_verified_at IS NOT NULL AND u.credential_version=p_cv AND l.revoked_at IS NULL AND l.owner_credential_version=p_cv
  AND EXISTS(SELECT 1 FROM public.sessions original JOIN public.sessions current ON current.family_id=original.family_id AND current.user_id=original.user_id
       WHERE original.id=p_session AND original.user_id=p_owner AND original.family_id=p_family AND original.credential_version=p_cv
         AND current.credential_version=p_cv AND current.revoked_at IS NULL AND current.expires_at>ts.now)
$$;
CREATE OR REPLACE FUNCTION mcp_owner_review_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        IF OLD.claimed_at IS NULL AND OLD.cancelled_at IS NULL AND OLD.pending_intent_id IS NULL
           AND NEW.claimed_at IS NOT NULL AND NEW.cancelled_at IS NULL AND NEW.pending_intent_id IS NULL
           AND NEW.claimed_at<OLD.expires_at
           AND (to_jsonb(OLD)-'claimed_at')=(to_jsonb(NEW)-'claimed_at') THEN
            RETURN NEW;
        ELSIF OLD.cancelled_at IS NULL AND OLD.pending_intent_id IS NULL AND NEW.cancelled_at IS NOT NULL
           AND (to_jsonb(OLD)-'cancelled_at')=(to_jsonb(NEW)-'cancelled_at') THEN
            RETURN NEW;
        ELSIF OLD.claimed_at IS NOT NULL AND OLD.cancelled_at IS NULL AND OLD.pending_intent_id IS NULL
           AND NEW.pending_intent_id IS NOT NULL AND OLD.expires_at>clock_timestamp()
           AND (to_jsonb(OLD)-'pending_intent_id')=(to_jsonb(NEW)-'pending_intent_id')
           AND EXISTS (
               SELECT 1 FROM public.mcp_pending_consents p WHERE p.id=NEW.pending_intent_id
               AND p.owner_user_id=OLD.owner_user_id AND p.agent_user_id=OLD.agent_user_id AND p.principal_link_id=OLD.principal_link_id
               AND p.session_family_id=OLD.session_family_id AND p.owner_credential_version=OLD.owner_credential_version
               AND p.agent_credential_version=OLD.agent_credential_version AND p.scope=OLD.scope AND p.room_ids=OLD.room_ids
               AND p.grant_expires_at=OLD.grant_expires_at
               AND p.prior_grant_id IS NOT DISTINCT FROM OLD.prior_grant_id
               AND p.prior_epoch IS NOT DISTINCT FROM OLD.prior_epoch
               AND p.prior_grant_version IS NOT DISTINCT FROM OLD.prior_grant_version
               AND p.owner_confirmation_method='vault-current-password-v1' AND p.owner_password_verified_at>=OLD.claimed_at
               AND p.owner_confirmed_at<OLD.expires_at AND p.cancelled_at IS NULL AND p.redeemed_at IS NULL
           ) THEN
            RETURN NEW;
        END IF;
    ELSIF TG_OP='DELETE' THEN
        IF OLD.retain_until<=clock_timestamp() OR NOT EXISTS (
            SELECT 1 FROM public.mcp_agent_accounts WHERE agent_user_id=OLD.agent_user_id AND owner_user_id=OLD.owner_user_id
        ) OR NOT EXISTS (
            SELECT 1 FROM public.mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id
        ) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'MCP owner review is immutable' USING ERRCODE='23514';
END;
$$;
CREATE OR REPLACE FUNCTION mcp_as_start_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_OP='UPDATE' AND OLD.reserved_review_id IS NULL AND NEW.reserved_review_id IS NOT NULL
       AND OLD.expires_at>clock_timestamp() AND (to_jsonb(OLD)-'reserved_review_id')=(to_jsonb(NEW)-'reserved_review_id') THEN RETURN NEW; END IF;
    IF TG_OP='UPDATE' AND OLD.reserved_review_id IS NOT NULL AND OLD.bound_claimed_at IS NULL AND NEW.bound_claimed_at IS NOT NULL
       AND OLD.expires_at>clock_timestamp() AND NEW.bound_claimed_at<OLD.expires_at
       AND (to_jsonb(OLD)-'bound_claimed_at')=(to_jsonb(NEW)-'bound_claimed_at') THEN RETURN NEW; END IF;
    IF TG_OP='UPDATE' AND OLD.bound_claimed_at IS NOT NULL AND OLD.bound_password_verified_at IS NULL AND OLD.bound_password_confirmed_at IS NULL
       AND NEW.bound_password_verified_at IS NOT NULL AND NEW.bound_password_confirmed_at IS NOT NULL AND OLD.expires_at>clock_timestamp()
       AND (to_jsonb(OLD)-'bound_password_verified_at'-'bound_password_confirmed_at')=(to_jsonb(NEW)-'bound_password_verified_at'-'bound_password_confirmed_at') THEN RETURN NEW; END IF;
    IF TG_OP='DELETE' AND (OLD.expires_at<=clock_timestamp() OR NOT EXISTS(
        SELECT 1 FROM public.mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id
    )) THEN RETURN OLD; END IF;
    RAISE EXCEPTION 'MCP AS start immutable' USING ERRCODE='23514';
END;
$$;
DROP INDEX mcp_owner_review_agent_idx;
CREATE UNIQUE INDEX mcp_owner_review_agent_idx ON mcp_owner_reviews(agent_user_id) WHERE cancelled_at IS NULL AND pending_intent_id IS NULL;
ALTER TABLE mcp_owner_reviews DROP COLUMN bound_pending_intent_id;
ALTER TABLE mcp_as_transactions DROP COLUMN bound_pending_intent_id;
ALTER TABLE mcp_pending_consents DROP CONSTRAINT mcp_pending_as_pair;
ALTER TABLE mcp_pending_consents DROP COLUMN as_transaction_id,DROP COLUMN as_review_id;
