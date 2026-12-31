LOCK TABLE mcp_as_transactions IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM mcp_as_transactions WHERE expires_at>clock_timestamp()) THEN RAISE EXCEPTION 'MCP AS transactions still active'; END IF;
END $$;
DROP FUNCTION mcp_start_as_transaction(UUID,BYTEA,TEXT,TEXT,TEXT,TEXT);
DROP TABLE mcp_as_transactions;
DROP FUNCTION mcp_as_start_immutable();
