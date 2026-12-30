-- A dedicated remote agent is never a reclassified human account. No
-- provisioning path is added by this migration; ordinary users retain the
-- existing default and credential behavior.
ALTER TABLE users ADD COLUMN account_kind TEXT NOT NULL DEFAULT 'human'
    CHECK (account_kind IN ('human', 'mcp_agent'));
ALTER TABLE users ADD CONSTRAINT users_mcp_agent_credentialless CHECK (
    account_kind = 'human' OR (
        password_hash = '!vault-mcp-no-password!' AND
        email::text = id::text || '@mcp-agent.invalid' AND
        email_verified_at IS NULL AND email_verification_required
    )
);
ALTER TABLE users ADD CONSTRAINT users_id_account_kind_unique UNIQUE (id, account_kind);

CREATE FUNCTION mcp_account_kind_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.account_kind IS DISTINCT FROM OLD.account_kind THEN
        RAISE EXCEPTION 'account identity and kind are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER users_account_kind_immutable BEFORE UPDATE OF id, account_kind ON users
    FOR EACH ROW EXECUTE FUNCTION mcp_account_kind_immutable();

-- An agent UUID is permanently reserved at dedicated-user creation, before
-- any ownership can be assigned. History deliberately has no users FK: actual
-- user/owner deletion must not erase the reservation or allow identity reuse.
-- Human inserts use a transient reservation in the same unique index, then
-- remove it before the statement ends. This serializes against concurrent
-- agent reservations without retaining ordinary human UUIDs or relying on
-- snapshot visibility (including at repeatable-read isolation).
CREATE TABLE mcp_agent_identity_history (
    agent_user_id UUID PRIMARY KEY,
    state TEXT NOT NULL CHECK (state IN ('transient', 'unbound', 'bound')),
    reserved_at TIMESTAMPTZ,
    bound_at TIMESTAMPTZ,
    CHECK (
        (state = 'transient' AND reserved_at IS NULL AND bound_at IS NULL)
        OR (state = 'unbound' AND reserved_at IS NOT NULL AND bound_at IS NULL
            AND agent_user_id <> '00000000-0000-0000-0000-000000000000'::uuid)
        OR (state = 'bound' AND reserved_at IS NOT NULL AND bound_at IS NOT NULL
            AND bound_at >= reserved_at
            AND agent_user_id <> '00000000-0000-0000-0000-000000000000'::uuid)
    ),
    UNIQUE (agent_user_id, state)
);

CREATE FUNCTION mcp_agent_history_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.state = 'transient' THEN
            RETURN OLD;
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF OLD.state = 'unbound' AND NEW.state = 'bound' AND
           NEW.agent_user_id = OLD.agent_user_id AND
           NEW.reserved_at IS NOT DISTINCT FROM OLD.reserved_at THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'MCP agent identity history is permanent' USING ERRCODE = '23514';
END;
$$;
CREATE TRIGGER mcp_agent_history_immutable BEFORE UPDATE OR DELETE ON mcp_agent_identity_history
    FOR EACH ROW EXECUTE FUNCTION mcp_agent_history_guard();
CREATE TRIGGER mcp_agent_history_no_truncate BEFORE TRUNCATE ON mcp_agent_identity_history
    FOR EACH STATEMENT EXECUTE FUNCTION mcp_agent_history_guard();

-- Runtime cannot directly mutate history. These narrow trigger functions use
-- the migration owner and a fixed search path, not caller SQL/credentials.
CREATE FUNCTION mcp_reserve_user_identity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.account_kind = 'mcp_agent' THEN
        INSERT INTO public.mcp_agent_identity_history(agent_user_id,state,reserved_at)
        VALUES (NEW.id,'unbound',clock_timestamp());
    ELSE
        INSERT INTO public.mcp_agent_identity_history(agent_user_id,state)
        VALUES (NEW.id,'transient');
        DELETE FROM public.mcp_agent_identity_history
        WHERE agent_user_id=NEW.id AND state='transient';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER users_mcp_identity_reservation BEFORE INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION mcp_reserve_user_identity();
REVOKE ALL ON FUNCTION mcp_reserve_user_identity() FROM PUBLIC;

-- Only an explicitly provisioned, credentialless agent can have an owner.
-- Ownership is immutable and an agent cannot be its own owner.
CREATE TABLE mcp_agent_accounts (
    agent_user_id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL,
    agent_kind TEXT NOT NULL DEFAULT 'mcp_agent' CHECK (agent_kind = 'mcp_agent'),
    identity_state TEXT NOT NULL DEFAULT 'bound' CHECK (identity_state = 'bound'),
    owner_kind TEXT NOT NULL DEFAULT 'human' CHECK (owner_kind = 'human'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    CHECK (agent_user_id <> owner_user_id),
    CHECK (agent_user_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CHECK (owner_user_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    UNIQUE (agent_user_id, owner_user_id),
    FOREIGN KEY (agent_user_id, identity_state) REFERENCES mcp_agent_identity_history(agent_user_id, state),
    FOREIGN KEY (agent_user_id, agent_kind) REFERENCES users(id, account_kind) ON DELETE CASCADE,
    FOREIGN KEY (owner_user_id, owner_kind) REFERENCES users(id, account_kind) ON DELETE CASCADE
);

-- Only a previously unbound dedicated identity can acquire ownership. The
-- row update serializes independent bind attempts; its transaction rolls back
-- if any later ownership/FK check fails. No committed binding can be reused.
CREATE FUNCTION mcp_bind_agent_identity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    UPDATE public.mcp_agent_identity_history SET state='bound',bound_at=clock_timestamp()
    WHERE agent_user_id=NEW.agent_user_id AND state='unbound';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'MCP agent identity is already bound or invalid' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mcp_agent_identity_bind_once BEFORE INSERT ON mcp_agent_accounts
    FOR EACH ROW EXECUTE FUNCTION mcp_bind_agent_identity();
REVOKE ALL ON FUNCTION mcp_bind_agent_identity() FROM PUBLIC;

-- A principal link records an already verified external consent/account-link
-- transaction. No arbitrary email matching or public link creation is added.
CREATE TABLE mcp_principal_links (
    id UUID PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    owner_user_id UUID NOT NULL,
    owner_kind TEXT NOT NULL DEFAULT 'human' CHECK (owner_kind = 'human'),
    issuer TEXT NOT NULL CHECK (octet_length(issuer) BETWEEN 9 AND 512 AND issuer ~ '^https://[^/@?#*[:space:][:cntrl:]]+(/[^?#[:space:][:cntrl:]]*)?$'),
    subject TEXT NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 256 AND subject !~ '[[:space:][:cntrl:]]'),
    oauth_client_id TEXT NOT NULL CHECK (octet_length(oauth_client_id) BETWEEN 1 AND 256 AND oauth_client_id !~ '[[:space:][:cntrl:]]'),
    resource_uri TEXT NOT NULL CHECK (octet_length(resource_uri) BETWEEN 13 AND 512 AND resource_uri ~ '^https://[^/@?#*[:space:][:cntrl:]]+/mcp$'),
    owner_credential_version BIGINT NOT NULL CHECK (owner_credential_version >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    CHECK (owner_user_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    UNIQUE (id, owner_user_id),
    FOREIGN KEY (owner_user_id, owner_kind) REFERENCES users(id, account_kind) ON DELETE CASCADE
);

CREATE UNIQUE INDEX mcp_principal_links_active_unique ON mcp_principal_links(issuer, subject, oauth_client_id, resource_uri) WHERE revoked_at IS NULL;

-- Both link and ownership bindings are write-once, with permanent revocation.
CREATE FUNCTION mcp_binding_revoke_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - 'revoked_at') IS DISTINCT FROM (to_jsonb(OLD) - 'revoked_at') OR
       OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'MCP binding is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mcp_agent_binding_revoke_only BEFORE UPDATE ON mcp_agent_accounts
    FOR EACH ROW EXECUTE FUNCTION mcp_binding_revoke_only();
CREATE TRIGGER mcp_principal_binding_revoke_only BEFORE UPDATE ON mcp_principal_links
    FOR EACH ROW EXECUTE FUNCTION mcp_binding_revoke_only();

-- A bounded one-dimensional UUID array keeps the entire immutable room grant
-- atomic with its identity and expiry. It cannot contain a wildcard, null,
-- zero UUID, duplicates, or an out-of-bounds dimension.
CREATE FUNCTION mcp_valid_grant_rooms(rooms UUID[]) RETURNS BOOLEAN
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT coalesce(array_ndims(rooms) = 1 AND array_lower(rooms, 1) = 1
        AND cardinality(rooms) BETWEEN 1 AND 32
        AND count(room) = cardinality(rooms)
        AND count(DISTINCT room) = cardinality(rooms)
        AND count(*) FILTER (WHERE room = '00000000-0000-0000-0000-000000000000'::uuid) = 0, false)
    FROM unnest(rooms) AS room;
$$;

CREATE TABLE mcp_grants (
    id UUID PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    owner_user_id UUID NOT NULL,
    agent_user_id UUID NOT NULL UNIQUE,
    principal_link_id UUID NOT NULL,
    owner_credential_version BIGINT NOT NULL CHECK (owner_credential_version >= 0),
    agent_credential_version BIGINT NOT NULL CHECK (agent_credential_version >= 0),
    scope TEXT NOT NULL DEFAULT 'mcp:read' CHECK (scope = 'mcp:read'),
    room_ids UUID[] NOT NULL CHECK (mcp_valid_grant_rooms(room_ids)),
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '720 hours'),
    CHECK ((revoked_at IS NULL AND version = 1) OR (revoked_at IS NOT NULL AND revoked_at >= created_at AND version = 2)),
    FOREIGN KEY (agent_user_id, owner_user_id) REFERENCES mcp_agent_accounts(agent_user_id, owner_user_id) ON DELETE CASCADE,
    FOREIGN KEY (principal_link_id, owner_user_id) REFERENCES mcp_principal_links(id, owner_user_id) ON DELETE CASCADE
);
CREATE INDEX mcp_grants_owner_idx ON mcp_grants(owner_user_id);
CREATE INDEX mcp_grants_link_idx ON mcp_grants(principal_link_id);

CREATE FUNCTION mcp_grant_revoke_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - 'revoked_at' - 'version') IS DISTINCT FROM (to_jsonb(OLD) - 'revoked_at' - 'version') OR
       OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.version <> OLD.version + 1 THEN
        RAISE EXCEPTION 'MCP grant is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mcp_grant_revoke_only BEFORE UPDATE ON mcp_grants
    FOR EACH ROW EXECUTE FUNCTION mcp_grant_revoke_only();

-- Do not permit a direct delete/reinsert to resurrect an old revoked binding
-- or grant while its owning parent rows still exist. FK cascades caused by
-- actual user deletion remain allowed; no account provisioning path reuses
-- a previously existing credentialless agent identity.
CREATE FUNCTION mcp_agent_delete_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE id=OLD.agent_user_id) AND
       EXISTS (SELECT 1 FROM users WHERE id=OLD.owner_user_id) THEN
        RAISE EXCEPTION 'revoke MCP agent binding instead of deleting it' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
END;
$$;
CREATE TRIGGER mcp_agent_delete_guard BEFORE DELETE ON mcp_agent_accounts
    FOR EACH ROW EXECUTE FUNCTION mcp_agent_delete_guard();

CREATE FUNCTION mcp_principal_delete_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE id=OLD.owner_user_id) THEN
        RAISE EXCEPTION 'revoke MCP principal binding instead of deleting it' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
END;
$$;
CREATE TRIGGER mcp_principal_delete_guard BEFORE DELETE ON mcp_principal_links
    FOR EACH ROW EXECUTE FUNCTION mcp_principal_delete_guard();

CREATE FUNCTION mcp_grant_delete_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM mcp_agent_accounts WHERE agent_user_id=OLD.agent_user_id AND owner_user_id=OLD.owner_user_id) AND
       EXISTS (SELECT 1 FROM mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id) THEN
        RAISE EXCEPTION 'revoke MCP grant instead of deleting it' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
END;
$$;
CREATE TRIGGER mcp_grant_delete_guard BEFORE DELETE ON mcp_grants
    FOR EACH ROW EXECUTE FUNCTION mcp_grant_delete_guard();
