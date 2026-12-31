-- A nonauthorizing finite start. The exact immutable principal link derives
-- owner and credential version from Auth, never from AS/browser owner fields.
CREATE TABLE mcp_as_transactions (
    id UUID PRIMARY KEY CHECK(id<>'00000000-0000-0000-0000-000000000000'::uuid),
    handle_digest BYTEA NOT NULL UNIQUE CHECK(octet_length(handle_digest)=32),
    owner_user_id UUID NOT NULL,
    principal_link_id UUID NOT NULL,
    principal_digest BYTEA NOT NULL CHECK(octet_length(principal_digest)=32),
    owner_credential_version BIGINT NOT NULL CHECK(owner_credential_version>=0),
    scope TEXT NOT NULL CHECK(scope='mcp:read'),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK(expires_at=created_at+interval '5 minutes'),
    FOREIGN KEY(principal_link_id,owner_user_id) REFERENCES mcp_principal_links(id,owner_user_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX mcp_as_transaction_link_idx ON mcp_as_transactions(principal_link_id);
CREATE INDEX mcp_as_transaction_owner_idx ON mcp_as_transactions(owner_user_id);
CREATE INDEX mcp_as_transaction_expiry_idx ON mcp_as_transactions(expires_at);

CREATE FUNCTION mcp_as_start_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_OP='DELETE' AND (OLD.expires_at<=clock_timestamp() OR NOT EXISTS(
        SELECT 1 FROM public.mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id
    )) THEN RETURN OLD; END IF;
    RAISE EXCEPTION 'MCP AS start immutable' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER mcp_as_start_immutable BEFORE UPDATE OR DELETE ON mcp_as_transactions FOR EACH ROW EXECUTE FUNCTION mcp_as_start_immutable();

-- Auth's fixed admission function derives owner/link from the exact current
-- registered principal and rechecks under the existing owner advisory lock.
-- Only this definer function can allocate bounded start slots at runtime.
CREATE FUNCTION mcp_start_as_transaction(p_id UUID,p_digest BYTEA,p_issuer TEXT,p_subject TEXT,p_client TEXT,p_resource TEXT)
RETURNS TABLE(transaction_id UUID,transaction_expires_at TIMESTAMPTZ) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE owner_id UUID; link_id UUID; cv BIGINT; ts TIMESTAMPTZ; confirmed_id UUID;
BEGIN
    IF p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000'::uuid OR p_digest IS NULL OR octet_length(p_digest)<>32 OR p_digest=decode(repeat('00',32),'hex')
       OR octet_length(p_issuer) NOT BETWEEN 9 AND 512 OR octet_length(p_subject) NOT BETWEEN 1 AND 256 OR octet_length(p_client) NOT BETWEEN 1 AND 256 OR octet_length(p_resource) NOT BETWEEN 13 AND 512 THEN RETURN; END IF;
    SELECT l.owner_user_id,l.id,l.owner_credential_version INTO owner_id,link_id,cv
    FROM public.mcp_principal_links l JOIN public.users u ON u.id=l.owner_user_id AND u.account_kind='human'
    WHERE l.issuer=p_issuer AND l.subject=p_subject AND l.oauth_client_id=p_client AND l.resource_uri=p_resource
    AND l.revoked_at IS NULL AND u.email_verified_at IS NOT NULL AND u.credential_version=l.owner_credential_version;
    IF NOT FOUND THEN RETURN; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('auth.sessions:'||owner_id::text,0));
    PERFORM pg_advisory_xact_lock(hashtextextended('auth.mcp.as-start',0));
    SELECT l.id INTO confirmed_id FROM public.mcp_principal_links l JOIN public.users u ON u.id=l.owner_user_id AND u.account_kind='human'
    WHERE l.id=link_id AND l.owner_user_id=owner_id AND l.issuer=p_issuer AND l.subject=p_subject AND l.oauth_client_id=p_client AND l.resource_uri=p_resource
    AND l.revoked_at IS NULL AND l.owner_credential_version=cv AND u.email_verified_at IS NOT NULL AND u.credential_version=cv FOR SHARE OF l,u;
    IF NOT FOUND THEN RETURN; END IF;
    ts:=clock_timestamp();
    DELETE FROM public.mcp_as_transactions WHERE id IN (SELECT id FROM public.mcp_as_transactions WHERE expires_at<=ts ORDER BY expires_at LIMIT 128 FOR UPDATE SKIP LOCKED);
    IF (SELECT count(*) FROM public.mcp_as_transactions)>=4096 OR (SELECT count(*) FROM public.mcp_as_transactions WHERE owner_user_id=owner_id)>=8
       OR EXISTS(SELECT 1 FROM public.mcp_as_transactions WHERE principal_link_id=link_id) THEN RETURN; END IF;
    INSERT INTO public.mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
    VALUES(p_id,p_digest,owner_id,link_id,public.mcp_agent_principal_digest(p_issuer,p_subject,p_client,p_resource),cv,'mcp:read',ts,ts+interval '5 minutes');
    RETURN QUERY SELECT p_id,ts+interval '5 minutes';
END;
$$;
REVOKE ALL ON FUNCTION mcp_start_as_transaction(UUID,BYTEA,TEXT,TEXT,TEXT,TEXT) FROM PUBLIC;
