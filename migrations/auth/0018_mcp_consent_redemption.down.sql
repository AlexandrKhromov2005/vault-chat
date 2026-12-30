-- Do not remove durable assertion replay history after the first redemption.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mcp_consent_assertion_replays) THEN
        RAISE EXCEPTION 'MCP assertion replay history prevents downgrade' USING ERRCODE='23514';
    END IF;
END;
$$;
DROP INDEX mcp_pending_consent_replay_idx;
DROP INDEX mcp_pending_consent_agent_idx;
CREATE UNIQUE INDEX mcp_pending_consent_agent_idx ON mcp_pending_consents(agent_user_id) WHERE cancelled_at IS NULL;
ALTER TABLE mcp_pending_consents DROP CONSTRAINT mcp_pending_consent_redemption_check,
    DROP COLUMN assertion_replay_digest, DROP COLUMN redeemed_at;
DROP TABLE mcp_consent_assertion_replays;
DROP FUNCTION mcp_consent_assertion_replay_guard();
CREATE OR REPLACE FUNCTION mcp_pending_consent_guard() RETURNS trigger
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
