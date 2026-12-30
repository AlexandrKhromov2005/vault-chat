LOCK TABLE mcp_pending_consents IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mcp_pending_consents WHERE prior_grant_id IS NOT NULL) THEN
        RAISE EXCEPTION 'preserve MCP renewal proof context before rollback' USING ERRCODE='23514';
    END IF;
END;
$$;
DROP TRIGGER mcp_pending_renewal_binding ON mcp_pending_consents;
DROP FUNCTION mcp_pending_renewal_binding_guard();
ALTER TABLE mcp_pending_consents DROP CONSTRAINT mcp_pending_renewal_redemption_disabled;
ALTER TABLE mcp_pending_consents DROP CONSTRAINT mcp_pending_renewal_prior_fk;
ALTER TABLE mcp_pending_consents DROP CONSTRAINT mcp_pending_renewal_binding_check;
ALTER TABLE mcp_pending_consents DROP COLUMN prior_grant_id, DROP COLUMN prior_epoch, DROP COLUMN prior_grant_version;
ALTER TABLE mcp_grant_epochs DROP CONSTRAINT mcp_grant_epoch_proof_unique;
