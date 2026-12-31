-- Auth-only evidence of current-password verification. This private timestamp
-- pair is not an authorization, token, pending intent, grant or MFA claim.
ALTER TABLE mcp_as_transactions ADD COLUMN bound_password_verified_at TIMESTAMPTZ, ADD COLUMN bound_password_confirmed_at TIMESTAMPTZ;
ALTER TABLE mcp_as_transactions ADD CONSTRAINT mcp_as_password_proof_pair CHECK(
    (bound_password_verified_at IS NULL AND bound_password_confirmed_at IS NULL)
    OR (bound_password_verified_at IS NOT NULL AND bound_password_confirmed_at IS NOT NULL AND bound_claimed_at IS NOT NULL
      AND bound_password_verified_at>=bound_claimed_at AND bound_password_confirmed_at>=bound_password_verified_at
      AND bound_password_confirmed_at<bound_password_verified_at+interval '30 seconds' AND bound_password_confirmed_at<expires_at)
);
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

-- Only trusted Auth can supply the actual current-password verifier snapshot.
CREATE FUNCTION mcp_record_as_bound_password_proof(p_review UUID,p_transaction UUID,p_owner UUID,p_session UUID,p_family UUID,p_cv BIGINT,p_origin TEXT,p_digest BYTEA,p_claimed TIMESTAMPTZ,p_verified TIMESTAMPTZ,p_access_expires TIMESTAMPTZ)
RETURNS TIMESTAMPTZ LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE matched UUID; review_expires TIMESTAMPTZ; proof_time TIMESTAMPTZ;
BEGIN
    IF p_digest IS NULL OR octet_length(p_digest)<>32 OR p_access_expires IS NULL OR p_access_expires<=clock_timestamp() OR p_claimed IS NULL OR p_verified IS NULL OR p_verified<p_claimed THEN RETURN NULL; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('auth.sessions:'||p_owner::text,0));
    SELECT a.id,r.expires_at INTO matched,review_expires
    FROM public.mcp_owner_reviews r JOIN public.mcp_as_transactions a ON a.id=r.as_transaction_id AND a.reserved_review_id=r.id
    JOIN public.mcp_principal_links l ON l.id=r.principal_link_id AND l.owner_user_id=r.owner_user_id
    JOIN public.users u ON u.id=r.owner_user_id AND u.account_kind='human'
    JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=r.agent_user_id AND owned.owner_user_id=r.owner_user_id
    JOIN public.users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
    WHERE r.id=p_review AND r.owner_user_id=p_owner AND r.session_family_id=p_family AND r.owner_credential_version=p_cv AND r.origin=p_origin
      AND r.challenge_digest=p_digest AND r.claimed_at IS NULL AND r.cancelled_at IS NULL AND r.pending_intent_id IS NULL AND r.expires_at>clock_timestamp()
      AND a.owner_user_id=p_owner AND a.principal_link_id=r.principal_link_id AND a.owner_credential_version=p_cv AND a.scope=r.scope AND a.id=p_transaction AND a.bound_claimed_at=p_claimed AND a.bound_password_verified_at IS NULL AND a.bound_password_confirmed_at IS NULL AND a.expires_at>clock_timestamp()
      AND a.principal_digest=public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
      AND l.revoked_at IS NULL AND l.owner_credential_version=p_cv AND u.email_verified_at IS NOT NULL AND u.credential_version=p_cv
      AND owned.revoked_at IS NULL AND agent.credential_version=r.agent_credential_version
      AND NOT EXISTS(SELECT 1 FROM public.mcp_pending_consents p WHERE p.agent_user_id=r.agent_user_id AND p.cancelled_at IS NULL AND p.redeemed_at IS NULL AND p.expires_at>clock_timestamp())
      AND (r.prior_grant_id IS NOT NULL OR (NOT EXISTS(SELECT 1 FROM public.mcp_grants g WHERE g.agent_user_id=r.agent_user_id)
           AND NOT EXISTS(SELECT 1 FROM public.mcp_agent_principal_history h WHERE h.agent_user_id=r.agent_user_id)))
      AND EXISTS(SELECT 1 FROM public.sessions original JOIN public.sessions current ON current.family_id=original.family_id AND current.user_id=original.user_id
          WHERE original.id=p_session AND original.user_id=p_owner AND original.family_id=p_family AND original.credential_version=p_cv
            AND current.credential_version=p_cv AND current.revoked_at IS NULL AND current.expires_at>clock_timestamp())
    FOR UPDATE OF r,a FOR SHARE OF l,u,owned,agent;
    IF NOT FOUND THEN RETURN NULL; END IF;
    proof_time:=clock_timestamp();
    IF proof_time>=review_expires OR proof_time>=p_access_expires OR p_verified>proof_time OR proof_time>=p_verified+interval '30 seconds' THEN RETURN NULL; END IF;
    UPDATE public.mcp_as_transactions SET bound_password_verified_at=p_verified,bound_password_confirmed_at=proof_time
    WHERE id=matched AND bound_claimed_at=p_claimed AND bound_password_verified_at IS NULL AND bound_password_confirmed_at IS NULL AND expires_at>proof_time;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN proof_time;
END;
$$;
REVOKE ALL ON FUNCTION mcp_record_as_bound_password_proof(UUID,UUID,UUID,UUID,UUID,BIGINT,TEXT,BYTEA,TIMESTAMPTZ,TIMESTAMPTZ,TIMESTAMPTZ) FROM PUBLIC;
