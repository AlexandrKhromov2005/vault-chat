-- Reserve committed grant IDs permanently, before permitting any renewal.
-- C7a owns the permanent principal binding; this migration is append-only
-- epoch history, not a second grant API or permission to replace a grant.
LOCK TABLE mcp_agent_accounts, mcp_agent_principal_history, mcp_grants, mcp_pending_consents, mcp_consent_assertion_replays IN SHARE ROW EXCLUSIVE MODE;

ALTER TABLE mcp_agent_principal_history ADD CONSTRAINT mcp_agent_principal_history_owner_unique UNIQUE(agent_user_id,owner_user_id);
CREATE TABLE mcp_grant_epochs (
    grant_id UUID PRIMARY KEY CHECK (grant_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    agent_user_id UUID,
    owner_user_id UUID,
    epoch BIGINT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    -- Old replay-only IDs can survive an actual owner delete from before C7a.
    -- Reserve their IDs without inventing agent/owner/epoch information.
    CHECK (
        (agent_user_id IS NULL AND owner_user_id IS NULL AND epoch IS NULL)
        OR (agent_user_id IS NOT NULL AND owner_user_id IS NOT NULL AND epoch IS NOT NULL AND epoch=1)
    ),
    UNIQUE(agent_user_id,epoch),
    UNIQUE(grant_id,agent_user_id,owner_user_id),
    FOREIGN KEY(agent_user_id,owner_user_id) REFERENCES mcp_agent_principal_history(agent_user_id,owner_user_id)
);

-- Every C7a first grant ID is authoritative epoch 1, including accounts
-- subsequently deleted. Duplicate first IDs mean pre-0020 ID reuse: fail
-- rather than select a winner. Existing live grants must match that history.
INSERT INTO mcp_grant_epochs(grant_id,agent_user_id,owner_user_id,epoch)
SELECT first_grant_id,agent_user_id,owner_user_id,1 FROM mcp_agent_principal_history;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM mcp_grants g LEFT JOIN mcp_grant_epochs e ON e.grant_id=g.id
        WHERE e.grant_id IS NULL OR e.agent_user_id IS DISTINCT FROM g.agent_user_id OR e.owner_user_id IS DISTINCT FROM g.owner_user_id
    ) OR EXISTS (
        SELECT 1 FROM mcp_agent_principal_history h
        JOIN mcp_agent_accounts a ON a.agent_user_id=h.agent_user_id AND a.owner_user_id=h.owner_user_id
        WHERE NOT EXISTS (SELECT 1 FROM mcp_grants g WHERE g.id=h.first_grant_id AND g.agent_user_id=h.agent_user_id AND g.owner_user_id=h.owner_user_id)
    ) THEN
        RAISE EXCEPTION 'inconsistent MCP grant epoch backfill' USING ERRCODE='23514';
    END IF;
    IF EXISTS (
        SELECT 1 FROM mcp_pending_consents i
        LEFT JOIN mcp_consent_assertion_replays r ON r.digest=i.assertion_replay_digest
        LEFT JOIN mcp_grant_epochs e ON e.grant_id=i.proposed_grant_id
        LEFT JOIN mcp_grants g ON g.id=i.proposed_grant_id
        WHERE i.redeemed_at IS NOT NULL AND (
            r.digest IS NULL OR r.intent_id IS DISTINCT FROM i.id OR r.proposed_grant_id IS DISTINCT FROM i.proposed_grant_id
            OR r.redeemed_at IS DISTINCT FROM i.redeemed_at OR e.agent_user_id IS DISTINCT FROM i.agent_user_id
            OR e.owner_user_id IS DISTINCT FROM i.owner_user_id OR g.agent_user_id IS DISTINCT FROM i.agent_user_id
            OR g.owner_user_id IS DISTINCT FROM i.owner_user_id OR g.created_at IS DISTINCT FROM i.redeemed_at
        )
    ) THEN
        RAISE EXCEPTION 'inconsistent MCP redeemed consent epoch backfill' USING ERRCODE='23514';
    END IF;
END;
$$;

-- An orphan replay ID reserves the global ID even when no historical owner
-- or agent can be reconstructed. If it overlaps a known C7a ID, the global
-- reservation is already present; the replay alone proves no identity.
INSERT INTO mcp_grant_epochs(grant_id)
SELECT r.proposed_grant_id FROM mcp_consent_assertion_replays r
WHERE NOT EXISTS (SELECT 1 FROM mcp_grant_epochs e WHERE e.grant_id=r.proposed_grant_id);

ALTER TABLE mcp_grants ADD CONSTRAINT mcp_grants_epoch_identity_fk
    FOREIGN KEY(id,agent_user_id,owner_user_id) REFERENCES mcp_grant_epochs(grant_id,agent_user_id,owner_user_id);
-- C6d inserts replay before the exact grant in the same transaction. Deferred
-- FK permits that order but prohibits a new committed unreserved replay ID.
ALTER TABLE mcp_consent_assertion_replays ADD CONSTRAINT mcp_consent_replay_epoch_fk
    FOREIGN KEY(proposed_grant_id) REFERENCES mcp_grant_epochs(grant_id) DEFERRABLE INITIALLY DEFERRED;

CREATE FUNCTION mcp_grant_epoch_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    RAISE EXCEPTION 'MCP grant epoch history is permanent' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER mcp_grant_epoch_immutable BEFORE UPDATE OR DELETE ON mcp_grant_epochs
    FOR EACH ROW EXECUTE FUNCTION mcp_grant_epoch_guard();
CREATE TRIGGER mcp_grant_epoch_no_truncate BEFORE TRUNCATE ON mcp_grant_epochs
    FOR EACH STATEMENT EXECUTE FUNCTION mcp_grant_epoch_guard();

CREATE FUNCTION mcp_reserve_grant_epoch() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
    -- No conflict handling: an ID once committed is never reused. Epoch 1
    -- per agent is also still unique even if live parent rows later disappear.
    INSERT INTO public.mcp_grant_epochs(grant_id,agent_user_id,owner_user_id,epoch)
    VALUES(NEW.id,NEW.agent_user_id,NEW.owner_user_id,1);
    RETURN NEW;
END;
$$;
-- PostgreSQL runs same-kind triggers by name. This runs AFTER the earlier
-- mcp_grant_principal_bind trigger has established the exact C7a binding,
-- but BEFORE the grant insert/FK check. Any later failure rolls both back.
CREATE TRIGGER mcp_grant_principal_epoch_reserve BEFORE INSERT ON mcp_grants
    FOR EACH ROW EXECUTE FUNCTION mcp_reserve_grant_epoch();
REVOKE ALL ON FUNCTION mcp_reserve_grant_epoch() FROM PUBLIC;
REVOKE ALL ON TABLE mcp_grant_epochs FROM PUBLIC;
