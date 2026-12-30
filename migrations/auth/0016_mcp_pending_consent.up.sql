-- Pending owner consent intentions are deliberately not grants, agent
-- provisioning, OAuth tokens or authorization to perform any Chat operation.
-- A future separately reviewed AS redemption must atomically consume the
-- exact intent and create/renew its grant; this migration exposes neither.
CREATE TABLE mcp_pending_consents (
    id UUID PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    nonce_digest BYTEA NOT NULL UNIQUE CHECK (octet_length(nonce_digest)=32),
    proposed_grant_id UUID NOT NULL UNIQUE CHECK (proposed_grant_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    owner_user_id UUID NOT NULL,
    agent_user_id UUID NOT NULL,
    principal_link_id UUID NOT NULL,
    session_family_id UUID NOT NULL CHECK (session_family_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    owner_credential_version BIGINT NOT NULL CHECK (owner_credential_version>=0),
    agent_credential_version BIGINT NOT NULL CHECK (agent_credential_version>=0),
    scope TEXT NOT NULL CHECK (scope='mcp:read'),
    room_ids UUID[] NOT NULL CHECK (mcp_valid_grant_rooms(room_ids)),
    grant_expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    cancelled_at TIMESTAMPTZ,
    CHECK (owner_user_id<>agent_user_id),
    CHECK (grant_expires_at>created_at AND grant_expires_at<=created_at+interval '720 hours'),
    CHECK (expires_at>created_at AND expires_at<=created_at+interval '5 minutes' AND expires_at<=grant_expires_at),
    CHECK (cancelled_at IS NULL OR cancelled_at>=created_at),
    FOREIGN KEY (agent_user_id,owner_user_id) REFERENCES mcp_agent_accounts(agent_user_id,owner_user_id) ON DELETE CASCADE,
    FOREIGN KEY (principal_link_id,owner_user_id) REFERENCES mcp_principal_links(id,owner_user_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX mcp_pending_consent_agent_idx ON mcp_pending_consents(agent_user_id) WHERE cancelled_at IS NULL;
CREATE INDEX mcp_pending_consent_owner_idx ON mcp_pending_consents(owner_user_id);
CREATE INDEX mcp_pending_consent_expiry_idx ON mcp_pending_consents(expires_at);

-- No direct rewrite or live delete/reinsert can revive a cancelled challenge.
-- Actual parent deletion cascades; only expired rows may otherwise be cleaned.
CREATE FUNCTION mcp_pending_consent_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF TG_OP='UPDATE' AND OLD.cancelled_at IS NULL AND NEW.cancelled_at IS NOT NULL AND
       (to_jsonb(OLD)-'cancelled_at')=(to_jsonb(NEW)-'cancelled_at') THEN
        RETURN NEW;
    ELSIF TG_OP='DELETE' THEN
        IF OLD.expires_at<=clock_timestamp() OR NOT EXISTS (
            SELECT 1 FROM public.mcp_agent_accounts WHERE agent_user_id=OLD.agent_user_id AND owner_user_id=OLD.owner_user_id
        ) OR NOT EXISTS (
            SELECT 1 FROM public.mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id
        ) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'MCP pending consent is immutable' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER mcp_pending_consent_immutable BEFORE UPDATE OR DELETE ON mcp_pending_consents
    FOR EACH ROW EXECUTE FUNCTION mcp_pending_consent_guard();
