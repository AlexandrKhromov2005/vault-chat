-- Permanent AS assertion replay digest tombstones and opaque intent/grant IDs. Never cascade with
-- owner/agent/grant deletion: issuer+jti must never be accepted twice. No raw
-- assertion, replay identifier, human credential or external principal stored.
CREATE TABLE mcp_consent_assertion_replays (
    digest BYTEA PRIMARY KEY CHECK (octet_length(digest)=32),
    intent_id UUID NOT NULL UNIQUE CHECK (intent_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    proposed_grant_id UUID NOT NULL UNIQUE CHECK (proposed_grant_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    redeemed_at TIMESTAMPTZ NOT NULL,
    assertion_expires_at TIMESTAMPTZ NOT NULL,
    CHECK (assertion_expires_at>redeemed_at AND assertion_expires_at<=redeemed_at+interval '5 minutes')
);
CREATE FUNCTION mcp_consent_assertion_replay_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    RAISE EXCEPTION 'MCP assertion replay history is permanent' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER mcp_consent_assertion_replay_immutable BEFORE UPDATE OR DELETE ON mcp_consent_assertion_replays
    FOR EACH ROW EXECUTE FUNCTION mcp_consent_assertion_replay_guard();
CREATE TRIGGER mcp_consent_assertion_replay_no_truncate BEFORE TRUNCATE ON mcp_consent_assertion_replays
    FOR EACH STATEMENT EXECUTE FUNCTION mcp_consent_assertion_replay_guard();

ALTER TABLE mcp_pending_consents ADD COLUMN redeemed_at TIMESTAMPTZ,
    ADD COLUMN assertion_replay_digest BYTEA REFERENCES mcp_consent_assertion_replays(digest);
ALTER TABLE mcp_pending_consents ADD CONSTRAINT mcp_pending_consent_redemption_check CHECK (
    (redeemed_at IS NULL AND assertion_replay_digest IS NULL)
    OR (
        redeemed_at IS NOT NULL AND assertion_replay_digest IS NOT NULL
        AND cancelled_at IS NULL AND owner_confirmed_at IS NOT NULL
        AND redeemed_at>=owner_confirmed_at AND redeemed_at<expires_at
    )
);
CREATE UNIQUE INDEX mcp_pending_consent_replay_idx ON mcp_pending_consents(assertion_replay_digest) WHERE assertion_replay_digest IS NOT NULL;
DROP INDEX mcp_pending_consent_agent_idx;
CREATE UNIQUE INDEX mcp_pending_consent_agent_idx ON mcp_pending_consents(agent_user_id) WHERE cancelled_at IS NULL AND redeemed_at IS NULL;

-- Terminal redemption requires the exact immutable proposed grant and replay
-- row in the same transaction. Old consent rows cannot be blessed, reset or
-- changed; normal cancellation and expiry cleanup remain available. Existing
-- lifetime unique agent grant constraint is deliberately unchanged.
CREATE OR REPLACE FUNCTION mcp_pending_consent_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        IF OLD.cancelled_at IS NULL AND OLD.redeemed_at IS NULL AND NEW.cancelled_at IS NOT NULL AND NEW.redeemed_at IS NULL AND
           (to_jsonb(OLD)-'cancelled_at')=(to_jsonb(NEW)-'cancelled_at') THEN
            RETURN NEW;
        ELSIF OLD.cancelled_at IS NULL AND OLD.redeemed_at IS NULL AND NEW.cancelled_at IS NULL AND NEW.redeemed_at IS NOT NULL AND
           OLD.owner_confirmation_method='vault-current-password-v1' AND OLD.owner_confirmed_at IS NOT NULL AND
           (to_jsonb(OLD)-'redeemed_at'-'assertion_replay_digest')=(to_jsonb(NEW)-'redeemed_at'-'assertion_replay_digest') AND
           EXISTS (SELECT 1 FROM public.mcp_consent_assertion_replays r
               WHERE r.digest=NEW.assertion_replay_digest AND r.redeemed_at=NEW.redeemed_at
               AND r.intent_id=OLD.id AND r.proposed_grant_id=OLD.proposed_grant_id
               AND r.assertion_expires_at<=OLD.expires_at) AND
           EXISTS (SELECT 1 FROM public.mcp_grants g
               WHERE g.id=OLD.proposed_grant_id AND g.owner_user_id=OLD.owner_user_id AND g.agent_user_id=OLD.agent_user_id
               AND g.principal_link_id=OLD.principal_link_id AND g.owner_credential_version=OLD.owner_credential_version
               AND g.agent_credential_version=OLD.agent_credential_version AND g.scope=OLD.scope AND g.room_ids=OLD.room_ids
               AND g.expires_at=OLD.grant_expires_at AND g.created_at=NEW.redeemed_at AND g.version=1 AND g.revoked_at IS NULL) THEN
            RETURN NEW;
        END IF;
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
