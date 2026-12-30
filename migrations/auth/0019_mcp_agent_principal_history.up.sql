-- First-grant principal binding survives real owner/agent/link deletion.
-- No raw external identity or user FK is retained. The permanent agent
-- reservation is still authoritative; an agent never acquires a second owner.
-- This prerequisite deliberately does NOT remove lifetime grant uniqueness.
LOCK TABLE mcp_agent_identity_history, mcp_agent_accounts, mcp_principal_links, mcp_grants IN SHARE ROW EXCLUSIVE MODE;

CREATE FUNCTION mcp_agent_principal_digest(issuer TEXT, subject TEXT, client_id TEXT, resource TEXT)
RETURNS BYTEA LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog,public AS $$
    SELECT sha256(convert_to('vault-mcp-agent-principal-v1','UTF8') ||
        int4send(octet_length(convert_to(issuer,'UTF8'))) || convert_to(issuer,'UTF8') ||
        int4send(octet_length(convert_to(subject,'UTF8'))) || convert_to(subject,'UTF8') ||
        int4send(octet_length(convert_to(client_id,'UTF8'))) || convert_to(client_id,'UTF8') ||
        int4send(octet_length(convert_to(resource,'UTF8'))) || convert_to(resource,'UTF8'));
$$;

CREATE TABLE mcp_agent_principal_history (
    agent_user_id UUID PRIMARY KEY,
    identity_state TEXT NOT NULL DEFAULT 'bound' CHECK (identity_state='bound'),
    owner_user_id UUID NOT NULL CHECK (owner_user_id<>'00000000-0000-0000-0000-000000000000'::uuid AND owner_user_id<>agent_user_id),
    principal_digest BYTEA NOT NULL CHECK (octet_length(principal_digest)=32),
    first_grant_id UUID NOT NULL CHECK (first_grant_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (agent_user_id,identity_state) REFERENCES mcp_agent_identity_history(agent_user_id,state)
);

-- Include expired/revoked grants and links: revocation must not erase the
-- historical binding. Do not select an arbitrary winner on corrupt input.
INSERT INTO mcp_agent_principal_history(agent_user_id,owner_user_id,principal_digest,first_grant_id)
SELECT g.agent_user_id,g.owner_user_id,mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri),g.id
FROM mcp_grants g
JOIN mcp_agent_accounts a ON a.agent_user_id=g.agent_user_id AND a.owner_user_id=g.owner_user_id
JOIN mcp_agent_identity_history h ON h.agent_user_id=a.agent_user_id AND h.state='bound'
JOIN mcp_principal_links l ON l.id=g.principal_link_id AND l.owner_user_id=g.owner_user_id;

DO $$
BEGIN
    IF (SELECT count(*) FROM mcp_agent_principal_history) <> (SELECT count(*) FROM mcp_grants) THEN
        RAISE EXCEPTION 'incomplete MCP principal history backfill' USING ERRCODE='23514';
    END IF;
END;
$$;

CREATE FUNCTION mcp_agent_principal_history_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    RAISE EXCEPTION 'MCP agent principal history is permanent' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER mcp_agent_principal_history_immutable BEFORE UPDATE OR DELETE ON mcp_agent_principal_history
    FOR EACH ROW EXECUTE FUNCTION mcp_agent_principal_history_guard();
CREATE TRIGGER mcp_agent_principal_history_no_truncate BEFORE TRUNCATE ON mcp_agent_principal_history
    FOR EACH STATEMENT EXECUTE FUNCTION mcp_agent_principal_history_guard();

-- First binding and grant insertion commit together. The unique agent index
-- serializes competing first binds; no UPDATE/DELETE/UPSERT can reset history.
-- A future new link ID may prove exactly the same external tuple, but a
-- different tuple or owner is never accepted. Grant IDs remain lifetime
-- unique per agent in the live grant table until a separate epoch migration.
CREATE FUNCTION mcp_bind_agent_principal() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE
    identity_digest BYTEA;
BEGIN
    SELECT public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
    INTO identity_digest
    FROM public.mcp_principal_links l
    WHERE l.id=NEW.principal_link_id AND l.owner_user_id=NEW.owner_user_id AND l.revoked_at IS NULL
    FOR SHARE OF l;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'MCP principal link missing or revoked' USING ERRCODE='23514';
    END IF;
    INSERT INTO public.mcp_agent_principal_history(agent_user_id,owner_user_id,principal_digest,first_grant_id)
    VALUES(NEW.agent_user_id,NEW.owner_user_id,identity_digest,NEW.id)
    ON CONFLICT(agent_user_id) DO NOTHING;
    IF NOT EXISTS (
        SELECT 1 FROM public.mcp_agent_principal_history h
        WHERE h.agent_user_id=NEW.agent_user_id AND h.owner_user_id=NEW.owner_user_id
        AND h.principal_digest=identity_digest
    ) THEN
        RAISE EXCEPTION 'MCP agent principal is immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mcp_grant_principal_bind BEFORE INSERT ON mcp_grants
    FOR EACH ROW EXECUTE FUNCTION mcp_bind_agent_principal();
REVOKE ALL ON FUNCTION mcp_bind_agent_principal() FROM PUBLIC;
REVOKE ALL ON TABLE mcp_agent_principal_history FROM PUBLIC;
