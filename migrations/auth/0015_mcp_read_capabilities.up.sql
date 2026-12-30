-- Auth-owned, private, short-lived, single-use read capabilities. No OAuth
-- bearer, human credential, raw capability, or general Auth session is stored.
CREATE TABLE mcp_read_capabilities (
    digest BYTEA PRIMARY KEY CHECK (octet_length(digest)=32),
    grant_id UUID NOT NULL REFERENCES mcp_grants(id) ON DELETE CASCADE,
    agent_user_id UUID NOT NULL,
    owner_user_id UUID NOT NULL,
    grant_version BIGINT NOT NULL CHECK (grant_version=1),
    audience TEXT NOT NULL CHECK (audience='urn:vault-chat:service:chat:mcp-read:v1'),
    operation TEXT NOT NULL CHECK (operation='rooms_list'),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK (agent_user_id<>owner_user_id AND agent_user_id<>'00000000-0000-0000-0000-000000000000'::uuid
        AND owner_user_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    CHECK (expires_at>created_at AND expires_at<=created_at+interval '10 seconds'),
    CHECK (consumed_at IS NULL OR (consumed_at>=created_at AND consumed_at<expires_at))
);
CREATE INDEX mcp_read_capabilities_grant_idx ON mcp_read_capabilities(grant_id);
CREATE INDEX mcp_read_capabilities_expiry_idx ON mcp_read_capabilities(expires_at);

CREATE FUNCTION mcp_read_capability_guard() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF TG_OP='UPDATE' AND OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL AND
       (to_jsonb(OLD)-'consumed_at')=(to_jsonb(NEW)-'consumed_at') THEN
        RETURN NEW;
    ELSIF TG_OP='DELETE' THEN
        -- Actual grant deletion cascades; normal cleanup only removes expired
        -- digests, including consumed digests, so live replay cannot reset them.
        IF OLD.expires_at<=clock_timestamp() OR NOT EXISTS (
            SELECT 1 FROM public.mcp_grants WHERE id=OLD.grant_id
        ) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'MCP read capability is immutable' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER mcp_read_capability_immutable BEFORE UPDATE OR DELETE ON mcp_read_capabilities
    FOR EACH ROW EXECUTE FUNCTION mcp_read_capability_guard();
