-- Auth-internal atomic current-password evidence + nonauthorizing bound
-- pending. A previously committed proof-only state cannot be upgraded:
-- the existing one-way proof function must succeed inside THIS transaction.
-- The 0031 insertion and deferred guards independently bind all markers.
CREATE FUNCTION mcp_prepare_bound_pending(p_review UUID,p_transaction UUID,p_owner UUID,p_session UUID,p_family UUID,p_cv BIGINT,p_origin TEXT,p_digest BYTEA,p_claimed TIMESTAMPTZ,p_verified TIMESTAMPTZ,p_access_expires TIMESTAMPTZ,p_pending UUID,p_grant UUID,p_nonce_digest BYTEA)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE proof_time TIMESTAMPTZ; created_id UUID;
BEGIN
    IF p_pending IS NULL OR p_pending='00000000-0000-0000-0000-000000000000'::uuid OR p_grant IS NULL OR p_grant='00000000-0000-0000-0000-000000000000'::uuid OR p_nonce_digest IS NULL OR octet_length(p_nonce_digest)<>32 OR p_nonce_digest=decode(repeat('00',32),'hex') THEN RETURN NULL; END IF;
    proof_time:=public.mcp_record_as_bound_password_proof(p_review,p_transaction,p_owner,p_session,p_family,p_cv,p_origin,p_digest,p_claimed,p_verified,p_access_expires);
    IF proof_time IS NULL THEN RETURN NULL; END IF;
    WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
    INSERT INTO public.mcp_pending_consents(id,nonce_digest,proposed_grant_id,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,scope,room_ids,grant_expires_at,created_at,expires_at,owner_password_verified_at,owner_confirmed_at,owner_confirmation_method,as_transaction_id,as_review_id,prior_grant_id,prior_epoch,prior_grant_version)
    SELECT p_pending,p_nonce_digest,p_grant,r.owner_user_id,r.agent_user_id,r.principal_link_id,r.session_family_id,r.owner_credential_version,r.agent_credential_version,r.scope,r.room_ids,r.grant_expires_at,ts.now,
      least(ts.now+interval '5 minutes',r.grant_expires_at,current.expires_at,a.expires_at),a.bound_password_verified_at,ts.now,'vault-current-password-v1',a.id,r.id,r.prior_grant_id,r.prior_epoch,r.prior_grant_version
    FROM public.mcp_owner_reviews r JOIN public.mcp_as_transactions a ON a.id=r.as_transaction_id AND a.reserved_review_id=r.id
    JOIN public.sessions current ON current.user_id=r.owner_user_id AND current.family_id=r.session_family_id
    CROSS JOIN ts
    WHERE r.id=p_review AND a.id=p_transaction AND r.owner_user_id=p_owner AND r.session_family_id=p_family AND r.owner_credential_version=p_cv AND r.origin=p_origin AND r.challenge_digest=p_digest
      AND a.bound_claimed_at=p_claimed AND a.bound_password_verified_at=p_verified AND a.bound_password_confirmed_at=proof_time AND a.bound_pending_intent_id IS NULL
      AND current.credential_version=p_cv AND current.revoked_at IS NULL AND current.expires_at>ts.now
      AND r.cancelled_at IS NULL AND r.expires_at>ts.now AND a.expires_at>ts.now AND p_access_expires>ts.now AND ts.now<p_verified+interval '30 seconds'
    RETURNING id INTO created_id;
    IF NOT FOUND OR created_id IS DISTINCT FROM p_pending OR clock_timestamp()>=p_access_expires OR clock_timestamp()>=p_verified+interval '30 seconds' THEN
        RAISE EXCEPTION 'MCP AS atomic pending denied' USING ERRCODE='23514';
    END IF;
    RETURN created_id;
END;
$$;
REVOKE ALL ON FUNCTION mcp_prepare_bound_pending(UUID,UUID,UUID,UUID,UUID,BIGINT,TEXT,BYTEA,TIMESTAMPTZ,TIMESTAMPTZ,TIMESTAMPTZ,UUID,UUID,BYTEA) FROM PUBLIC;
