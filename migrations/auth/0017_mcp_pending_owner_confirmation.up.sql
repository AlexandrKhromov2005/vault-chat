-- Existing C6a intentions did NOT authenticate a fresh human password.
-- Never bless those rows during migration. Only newly confirmed intentions
-- can later qualify for a separately reviewed AS assertion/redemption.
ALTER TABLE mcp_pending_consents
    ADD COLUMN owner_password_verified_at TIMESTAMPTZ,
    ADD COLUMN owner_confirmed_at TIMESTAMPTZ,
    ADD COLUMN owner_confirmation_method TEXT;
ALTER TABLE mcp_pending_consents ADD CONSTRAINT mcp_pending_owner_confirmation_check CHECK (
    (owner_password_verified_at IS NULL AND owner_confirmed_at IS NULL AND owner_confirmation_method IS NULL)
    OR (
        owner_password_verified_at IS NOT NULL AND owner_confirmed_at IS NOT NULL AND owner_confirmation_method IS NOT NULL
        AND owner_confirmation_method='vault-current-password-v1'
        AND owner_confirmed_at=created_at
        AND owner_password_verified_at<=owner_confirmed_at
        AND owner_confirmed_at<owner_password_verified_at+interval '30 seconds'
    )
);
-- The existing revoke-only trigger protects these fields as part of the
-- immutable pending row. Old unconfirmed rows cannot be upgraded in place.
