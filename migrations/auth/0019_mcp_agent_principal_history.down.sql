-- Rolling back is only safe on an unused feature database. Never erase
-- principal identity history after an actual grant has existed.
LOCK TABLE mcp_grants, mcp_agent_principal_history IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mcp_agent_principal_history) OR EXISTS (SELECT 1 FROM mcp_grants) THEN
        RAISE EXCEPTION 'preserve MCP agent principal history before rollback' USING ERRCODE='23514';
    END IF;
END;
$$;
DROP TRIGGER mcp_grant_principal_bind ON mcp_grants;
DROP FUNCTION mcp_bind_agent_principal();
DROP TABLE mcp_agent_principal_history;
DROP FUNCTION mcp_agent_principal_history_guard();
DROP FUNCTION mcp_agent_principal_digest(TEXT,TEXT,TEXT,TEXT);
