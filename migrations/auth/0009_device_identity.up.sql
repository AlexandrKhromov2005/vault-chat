-- Ed25519 device identity records and single-use enrollment challenges
-- (ADR 0012; issue #199 prerequisite).
CREATE TABLE devices (
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    device_id UUID NOT NULL,
    algorithm TEXT NOT NULL CHECK (algorithm = 'ed25519'),
    public_key BYTEA NOT NULL UNIQUE CHECK (octet_length(public_key) = 32),
    -- Historical enrollment audit, not a lifecycle dependency: deleting a
    -- login session must not erase the device identity or its tombstone.
    enrolled_session_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (user_id, device_id),
    CONSTRAINT devices_revoked_after_creation CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);
CREATE INDEX devices_user_active ON devices (user_id) WHERE revoked_at IS NULL;

-- A record keeps its owner, device id, algorithm, key and enrollment metadata.
-- Revocation cannot be undone by a retry or a direct update.
CREATE FUNCTION devices_keep_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.user_id <> OLD.user_id OR NEW.device_id <> OLD.device_id
        OR NEW.algorithm <> OLD.algorithm OR NEW.public_key <> OLD.public_key
        OR NEW.enrolled_session_id <> OLD.enrolled_session_id OR NEW.created_at <> OLD.created_at
        OR (OLD.revoked_at IS NOT NULL AND
            (NEW.revoked_at IS NULL OR NEW.revoked_at <> OLD.revoked_at)) THEN
        RAISE EXCEPTION 'device identity is immutable after enrollment';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER devices_keep_identity BEFORE UPDATE ON devices
    FOR EACH ROW EXECUTE FUNCTION devices_keep_identity();

CREATE TABLE device_enrollment_challenges (
    challenge_hash BYTEA PRIMARY KEY CHECK (octet_length(challenge_hash) = 32),
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id UUID NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    device_id UUID NOT NULL,
    public_key BYTEA NOT NULL CHECK (octet_length(public_key) = 32),
    audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 512),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (session_id, device_id)
);
CREATE INDEX device_enrollment_challenges_expiry ON device_enrollment_challenges (expires_at);
