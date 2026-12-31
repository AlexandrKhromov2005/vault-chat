-- Auth-internal proof source only: reuse the exact external context predicate,
-- augment with private current password/family evidence. No terminal mutation.
CREATE FUNCTION mcp_as_bound_expected(p_digest BYTEA,p_issuer TEXT,p_resource TEXT,p_lock BOOLEAN)
RETURNS TABLE(transaction_id UUID,review_id UUID,intent_id UUID,proposed_grant_id UUID,owner_id UUID,agent_id UUID,issuer TEXT,subject TEXT,client_id TEXT,resource_uri TEXT,scope TEXT,room_ids UUID[],grant_expires_at TIMESTAMPTZ,pending_created_at TIMESTAMPTZ,pending_expires_at TIMESTAMPTZ,nonce_digest BYTEA,prior_grant_id UUID,prior_epoch BIGINT,prior_version BIGINT,password_verified_at TIMESTAMPTZ,owner_confirmed_at TIMESTAMPTZ,confirmation_method TEXT,family_id UUID,link_id UUID,owner_cv BIGINT,agent_cv BIGINT,session_expiry TIMESTAMPTZ,as_expiry TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE initial_owner UUID; matched UUID; matched_family UUID; matched_prior UUID;
BEGIN
 IF p_lock IS NULL OR octet_length(p_digest) IS DISTINCT FROM 32 THEN RETURN; END IF;
 IF p_lock THEN
  SELECT c.owner_id INTO initial_owner FROM public.mcp_as_proof_context(p_digest,p_issuer,p_resource) c;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('auth.sessions:'||initial_owner::text,0));
  -- This transaction holds the same owner advisory lock as Auth session,
  -- grant and consent transitions. Lock the exact durable rows, then re-read
  -- the current context instead of trusting the pre-lock selection.
  SELECT a.id,p.session_family_id,p.prior_grant_id INTO matched,matched_family,matched_prior
  FROM public.mcp_as_transactions a
  JOIN public.mcp_owner_reviews r ON r.id=a.reserved_review_id AND r.as_transaction_id=a.id AND r.bound_pending_intent_id=a.bound_pending_intent_id
  JOIN public.mcp_pending_consents p ON p.id=a.bound_pending_intent_id AND p.as_transaction_id=a.id AND p.as_review_id=r.id
  JOIN public.users u ON u.id=p.owner_user_id
  JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=p.agent_user_id AND owned.owner_user_id=p.owner_user_id
  JOIN public.users agent ON agent.id=owned.agent_user_id
  JOIN public.mcp_principal_links l ON l.id=p.principal_link_id AND l.owner_user_id=p.owner_user_id
  WHERE a.handle_digest=p_digest AND a.owner_user_id=initial_owner AND p.owner_user_id=initial_owner AND l.issuer=p_issuer AND l.resource_uri=p_resource
  FOR UPDATE OF a,r,p FOR SHARE OF u,owned,agent,l;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM s.id FROM public.sessions s WHERE s.user_id=initial_owner AND s.family_id=matched_family AND s.revoked_at IS NULL FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM d.device_id FROM public.devices d WHERE d.user_id=initial_owner AND d.enrolled_session_id=matched_family FOR SHARE;
  IF matched_prior IS NOT NULL THEN
   PERFORM g.id FROM public.mcp_grants g WHERE g.id=matched_prior AND g.owner_user_id=initial_owner FOR UPDATE;
   IF NOT FOUND THEN RETURN; END IF;
  END IF;
 END IF;
 RETURN QUERY
 SELECT c.transaction_id,p.as_review_id,c.intent_id,c.proposed_grant_id,c.owner_id,c.agent_id,c.issuer,c.subject,c.client_id,c.resource_uri,c.scope,c.room_ids,c.grant_expires_at,c.pending_created_at,c.pending_expires_at,c.nonce_digest,c.prior_grant_id,c.prior_epoch,c.prior_version,
 p.owner_password_verified_at,p.owner_confirmed_at,p.owner_confirmation_method,p.session_family_id,p.principal_link_id,p.owner_credential_version,p.agent_credential_version,s.expires_at,a.expires_at
 FROM public.mcp_as_proof_context(p_digest,p_issuer,p_resource) c
 JOIN public.mcp_as_transactions a ON a.id=c.transaction_id AND a.bound_pending_intent_id=c.intent_id
 JOIN public.mcp_pending_consents p ON p.id=c.intent_id AND p.as_transaction_id=a.id AND p.as_review_id=a.reserved_review_id
 JOIN public.sessions s ON s.user_id=c.owner_id AND s.family_id=p.session_family_id AND s.credential_version=p.owner_credential_version AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
 WHERE (NOT p_lock OR (c.transaction_id=matched AND c.owner_id=initial_owner AND p.session_family_id=matched_family AND p.prior_grant_id IS NOT DISTINCT FROM matched_prior));
END;
$$;
REVOKE ALL ON FUNCTION mcp_as_bound_expected(BYTEA,TEXT,TEXT,BOOLEAN) FROM PUBLIC;
