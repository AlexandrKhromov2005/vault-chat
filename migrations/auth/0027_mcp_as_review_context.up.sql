-- Auth-only read of exact current nonauthorizing start under the same owner
-- lock as review preparation. No raw handle, digest, session or bearer leaves
-- this function. The subsequent 0026 INSERT guard atomically reserves it.
CREATE FUNCTION mcp_resolve_as_review_start(p_id UUID,p_owner UUID,p_cv BIGINT)
RETURNS TABLE(issuer TEXT,subject TEXT,client_id TEXT,resource_uri TEXT,expires_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('auth.sessions:'||p_owner::text,0));
    RETURN QUERY SELECT l.issuer,l.subject,l.oauth_client_id,l.resource_uri,a.expires_at
    FROM public.mcp_as_transactions a
    JOIN public.mcp_principal_links l ON l.id=a.principal_link_id AND l.owner_user_id=a.owner_user_id
    JOIN public.users u ON u.id=a.owner_user_id AND u.account_kind='human'
    WHERE a.id=p_id AND a.owner_user_id=p_owner AND a.owner_credential_version=p_cv AND a.scope='mcp:read'
      AND a.reserved_review_id IS NULL AND a.expires_at>clock_timestamp()
      AND l.revoked_at IS NULL AND l.owner_credential_version=p_cv
      AND u.email_verified_at IS NOT NULL AND u.credential_version=p_cv
      AND a.principal_digest=public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
    FOR UPDATE OF a FOR SHARE OF l,u;
END;
$$;
REVOKE ALL ON FUNCTION mcp_resolve_as_review_start(UUID,UUID,BIGINT) FROM PUBLIC;
