-- Removing this feature invalidates all short-lived capabilities. No human
-- sessions, grants or permanent dedicated identities are changed.
DROP TABLE mcp_read_capabilities;
DROP FUNCTION mcp_read_capability_guard();
