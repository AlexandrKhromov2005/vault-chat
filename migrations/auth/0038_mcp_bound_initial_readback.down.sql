-- Remove only the read-only observer. Permanent terminal history is unchanged.
DROP FUNCTION mcp_read_bound_initial_result(BYTEA,TEXT,TEXT);
