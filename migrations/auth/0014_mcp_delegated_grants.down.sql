-- Never silently turn credentialless agent rows into ordinary human accounts.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE account_kind = 'mcp_agent') OR
       EXISTS (SELECT 1 FROM mcp_agent_identity_history WHERE state <> 'transient') THEN
        RAISE EXCEPTION 'preserve permanent MCP agent identity history before rolling back grants';
    END IF;
END;
$$;
DROP TABLE mcp_grants;
DROP FUNCTION mcp_grant_revoke_only();
DROP FUNCTION mcp_grant_delete_guard();
DROP FUNCTION mcp_valid_grant_rooms(UUID[]);
DROP TABLE mcp_principal_links;
DROP TABLE mcp_agent_accounts;
DROP FUNCTION mcp_bind_agent_identity();
DROP TRIGGER users_mcp_identity_reservation ON users;
DROP FUNCTION mcp_reserve_user_identity();
DROP TABLE mcp_agent_identity_history;
DROP FUNCTION mcp_agent_history_guard();
DROP FUNCTION mcp_binding_revoke_only();
DROP FUNCTION mcp_principal_delete_guard();
DROP FUNCTION mcp_agent_delete_guard();
DROP TRIGGER users_account_kind_immutable ON users;
DROP FUNCTION mcp_account_kind_immutable();
ALTER TABLE users DROP CONSTRAINT users_id_account_kind_unique;
ALTER TABLE users DROP CONSTRAINT users_mcp_agent_credentialless;
ALTER TABLE users DROP COLUMN account_kind;
