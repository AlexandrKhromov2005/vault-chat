-- Do not silently drop live owner consent intentions. No grant/session
-- authority was ever created by this table.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mcp_pending_consents WHERE cancelled_at IS NULL AND expires_at>clock_timestamp()) THEN
        RAISE EXCEPTION 'live MCP pending consent prevents downgrade' USING ERRCODE='23514';
    END IF;
END;
$$;
DROP TABLE mcp_pending_consents;
DROP FUNCTION mcp_pending_consent_guard();
