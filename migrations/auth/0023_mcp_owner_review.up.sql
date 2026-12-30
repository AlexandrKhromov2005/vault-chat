-- Short-lived, one-use owner review/challenge. No raw challenge/password,
-- browser bearer, external assertion, grant authority or public route.
CREATE TABLE mcp_owner_reviews (
    id UUID PRIMARY KEY CHECK(id<>'00000000-0000-0000-0000-000000000000'::uuid),
    challenge_digest BYTEA NOT NULL UNIQUE CHECK(octet_length(challenge_digest)=32),
    owner_user_id UUID NOT NULL,
    agent_user_id UUID NOT NULL,
    principal_link_id UUID NOT NULL,
    session_family_id UUID NOT NULL CHECK(session_family_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    owner_credential_version BIGINT NOT NULL CHECK(owner_credential_version>=0),
    agent_credential_version BIGINT NOT NULL CHECK(agent_credential_version>=0),
    origin TEXT NOT NULL CHECK(octet_length(origin) BETWEEN 9 AND 512 AND origin ~ '^https://[^/@?#*[:space:][:cntrl:]]+$'),
    scope TEXT NOT NULL CHECK(scope='mcp:read'),
    room_ids UUID[] NOT NULL CHECK(mcp_valid_grant_rooms(room_ids)),
    grant_expires_at TIMESTAMPTZ NOT NULL,
    prior_grant_id UUID,
    prior_epoch BIGINT,
    prior_grant_version BIGINT,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    retain_until TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    cancelled_at TIMESTAMPTZ,
    -- Opaque result identifier: no FK to pending, whose normal short-lived
    -- cleanup is independent. The terminal trigger checks exact row on link.
    pending_intent_id UUID UNIQUE,
    CHECK(owner_user_id<>agent_user_id),
    CHECK(grant_expires_at>created_at AND grant_expires_at<=created_at+interval '720 hours'),
    CHECK(expires_at>created_at AND expires_at<=created_at+interval '2 minutes' AND expires_at<=grant_expires_at),
    CHECK(retain_until=created_at+interval '10 minutes'),
    CHECK(claimed_at IS NULL OR (claimed_at>=created_at AND claimed_at<expires_at)),
    CHECK(cancelled_at IS NULL OR (cancelled_at>=created_at AND pending_intent_id IS NULL)),
    CHECK(pending_intent_id IS NULL OR (claimed_at IS NOT NULL AND cancelled_at IS NULL)),
    CHECK(
        (prior_grant_id IS NULL AND prior_epoch IS NULL AND prior_grant_version IS NULL)
        OR (prior_grant_id IS NOT NULL AND prior_epoch IS NOT NULL AND prior_grant_version IS NOT NULL
            AND prior_epoch>0 AND prior_epoch<9223372036854775807 AND prior_grant_version IN (1,2))
    ),
    FOREIGN KEY(agent_user_id,owner_user_id) REFERENCES mcp_agent_accounts(agent_user_id,owner_user_id) ON DELETE CASCADE,
    FOREIGN KEY(principal_link_id,owner_user_id) REFERENCES mcp_principal_links(id,owner_user_id) ON DELETE CASCADE,
    FOREIGN KEY(prior_grant_id,agent_user_id,owner_user_id,prior_epoch)
        REFERENCES mcp_grant_epochs(grant_id,agent_user_id,owner_user_id,epoch)
);
CREATE UNIQUE INDEX mcp_owner_review_agent_idx ON mcp_owner_reviews(agent_user_id)
    WHERE cancelled_at IS NULL AND pending_intent_id IS NULL;
CREATE INDEX mcp_owner_review_owner_idx ON mcp_owner_reviews(owner_user_id);
CREATE INDEX mcp_owner_review_retention_idx ON mcp_owner_reviews(retain_until);

-- Only claim once, cancel before result, or link the exact pending created
-- in the same Auth transaction after current-password verification.
CREATE FUNCTION mcp_owner_review_guard() RETURNS trigger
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
CREATE TRIGGER mcp_owner_review_immutable BEFORE UPDATE OR DELETE ON mcp_owner_reviews
    FOR EACH ROW EXECUTE FUNCTION mcp_owner_review_guard();
