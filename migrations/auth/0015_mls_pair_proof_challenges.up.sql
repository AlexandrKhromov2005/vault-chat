-- Disabled initial-pair device proof. The actual operation must consume this
-- challenge inside the same Auth transaction. This is not MLS acceptance.
-- An MLS group identifier denotes one immutable bootstrap globally, even
-- after expiry or deletion of either participant. The earlier room/group
-- uniqueness is intentionally retained. Existing cross-room duplicates make
-- migration fail transactionally; never silently purge or rewrite tombstones.
CREATE UNIQUE INDEX mls_pair_deliveries_global_group_unique ON mls_pair_deliveries(group_id);

CREATE TABLE mls_pair_proof_challenges (
    challenge_hash BYTEA PRIMARY KEY CHECK (octet_length(challenge_hash)=32),
    actor_user_id UUID NOT NULL,
    actor_device_id UUID NOT NULL,
    family_id UUID NOT NULL CHECK (family_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    deployment_id UUID NOT NULL CHECK (deployment_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    intent_digest BYTEA NOT NULL CHECK (octet_length(intent_digest)=32),
    operation SMALLINT NOT NULL CHECK (operation BETWEEN 1 AND 6),
    role SMALLINT NOT NULL CHECK (role IN (1,2)),
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '60 seconds'),
    used_at TIMESTAMPTZ CHECK (used_at >= issued_at AND used_at < expires_at),
    FOREIGN KEY (actor_user_id,actor_device_id) REFERENCES devices(user_id,device_id) ON DELETE CASCADE
);
CREATE INDEX mls_pair_proof_actor_issued ON mls_pair_proof_challenges(actor_user_id,issued_at);
CREATE INDEX mls_pair_proof_expiry ON mls_pair_proof_challenges(expires_at);
CREATE FUNCTION mls_pair_proof_keep_intent() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF (NEW.challenge_hash,NEW.actor_user_id,NEW.actor_device_id,NEW.family_id,NEW.deployment_id,
        NEW.intent_digest,NEW.operation,NEW.role,NEW.issued_at,NEW.expires_at)
        IS DISTINCT FROM
       (OLD.challenge_hash,OLD.actor_user_id,OLD.actor_device_id,OLD.family_id,OLD.deployment_id,
        OLD.intent_digest,OLD.operation,OLD.role,OLD.issued_at,OLD.expires_at)
        OR OLD.used_at IS NOT NULL OR NEW.used_at IS NULL THEN
        RAISE EXCEPTION 'immutable pair proof challenge';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER mls_pair_proof_keep_intent BEFORE UPDATE ON mls_pair_proof_challenges
    FOR EACH ROW EXECUTE FUNCTION mls_pair_proof_keep_intent();
REVOKE ALL ON TABLE mls_pair_proof_challenges FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='auth_app') THEN
        REVOKE ALL ON TABLE mls_pair_proof_challenges FROM auth_app;
    END IF;
END
$$;
