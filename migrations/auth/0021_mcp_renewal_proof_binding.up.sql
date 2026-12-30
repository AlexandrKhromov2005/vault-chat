-- Persist the exact prior epoch/grant version for future signed renewal proof.
-- No renewal redemption or BeginRenewal API exists yet. The initial path
-- explicitly excludes these rows and a DB constraint denies terminal status.
ALTER TABLE mcp_grant_epochs ADD CONSTRAINT mcp_grant_epoch_proof_unique UNIQUE(grant_id,agent_user_id,owner_user_id,epoch);
ALTER TABLE mcp_pending_consents ADD COLUMN prior_grant_id UUID,
    ADD COLUMN prior_epoch BIGINT,
    ADD COLUMN prior_grant_version BIGINT;
ALTER TABLE mcp_pending_consents ADD CONSTRAINT mcp_pending_renewal_binding_check CHECK (
    (prior_grant_id IS NULL AND prior_epoch IS NULL AND prior_grant_version IS NULL)
    OR (
        prior_grant_id IS NOT NULL AND prior_epoch IS NOT NULL AND prior_grant_version IS NOT NULL
        AND prior_grant_id<>id AND prior_grant_id<>proposed_grant_id
        AND prior_epoch>0 AND prior_epoch<9223372036854775807
        AND prior_grant_version IN (1,2)
        AND owner_confirmation_method IS NOT NULL AND owner_confirmation_method='vault-current-password-v1'
    )
);
ALTER TABLE mcp_pending_consents ADD CONSTRAINT mcp_pending_renewal_prior_fk
    FOREIGN KEY(prior_grant_id,agent_user_id,owner_user_id,prior_epoch)
    REFERENCES mcp_grant_epochs(grant_id,agent_user_id,owner_user_id,epoch);
-- Deliberate hard stop until the separate atomic renewal transaction exists.
ALTER TABLE mcp_pending_consents ADD CONSTRAINT mcp_pending_renewal_redemption_disabled
    CHECK (prior_grant_id IS NULL OR redeemed_at IS NULL);

-- A synthetic/trusted future renewal proof may snapshot only the existing
-- same-owner exact principal and current revoked/expired prior grant version.
-- This is NOT a fresh owner-password check or AS authorization; the future
-- BeginRenewal and redemption transaction must independently recheck all
-- session/credential/link state under the existing Auth owner lock.
CREATE FUNCTION mcp_pending_renewal_binding_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF NEW.prior_grant_id IS NULL THEN
        RETURN NEW;
    END IF;
    PERFORM 1
    FROM public.mcp_grants g
    JOIN public.mcp_agent_principal_history h ON h.agent_user_id=g.agent_user_id AND h.owner_user_id=g.owner_user_id
    JOIN public.mcp_principal_links l ON l.id=NEW.principal_link_id AND l.owner_user_id=NEW.owner_user_id
    WHERE g.id=NEW.prior_grant_id AND g.agent_user_id=NEW.agent_user_id AND g.owner_user_id=NEW.owner_user_id
    AND g.version=NEW.prior_grant_version AND (g.revoked_at IS NOT NULL OR g.expires_at<=clock_timestamp())
    AND l.revoked_at IS NULL AND h.principal_digest=public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
    FOR SHARE OF g,l;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'MCP renewal prior grant binding denied' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mcp_pending_renewal_binding BEFORE INSERT ON mcp_pending_consents
    FOR EACH ROW EXECUTE FUNCTION mcp_pending_renewal_binding_guard();
