LOCK TABLE mcp_grants, mcp_consent_assertion_replays, mcp_grant_epochs IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mcp_grant_epochs) OR EXISTS (SELECT 1 FROM mcp_grants)
       OR EXISTS (SELECT 1 FROM mcp_consent_assertion_replays) THEN
        RAISE EXCEPTION 'preserve MCP grant epoch history before rollback' USING ERRCODE='23514';
    END IF;
END;
$$;
DROP TRIGGER mcp_grant_principal_epoch_reserve ON mcp_grants;
DROP FUNCTION mcp_reserve_grant_epoch();
ALTER TABLE mcp_consent_assertion_replays DROP CONSTRAINT mcp_consent_replay_epoch_fk;
ALTER TABLE mcp_grants DROP CONSTRAINT mcp_grants_epoch_identity_fk;
DROP TABLE mcp_grant_epochs;
DROP FUNCTION mcp_grant_epoch_guard();
ALTER TABLE mcp_agent_principal_history DROP CONSTRAINT mcp_agent_principal_history_owner_unique;
