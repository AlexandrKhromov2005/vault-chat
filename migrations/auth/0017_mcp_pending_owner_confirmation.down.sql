-- Do not remove fresh owner confirmation from a live pending intention.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mcp_pending_consents
        WHERE owner_confirmed_at IS NOT NULL AND cancelled_at IS NULL AND expires_at>clock_timestamp()) THEN
        RAISE EXCEPTION 'live MCP owner confirmation prevents downgrade' USING ERRCODE='23514';
    END IF;
END;
$$;
ALTER TABLE mcp_pending_consents DROP CONSTRAINT mcp_pending_owner_confirmation_check,
    DROP COLUMN owner_password_verified_at,
    DROP COLUMN owner_confirmed_at,
    DROP COLUMN owner_confirmation_method;
