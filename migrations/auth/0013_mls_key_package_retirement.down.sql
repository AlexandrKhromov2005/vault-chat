-- Serialize the irreversible-state check with all writes during rollback.
LOCK TABLE mls_key_packages IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mls_key_packages WHERE retired_at IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot roll back retired key package tombstones because wire cannot be reconstructed';
    END IF;
END
$$;

DROP INDEX IF EXISTS mls_key_packages_retirement;
DROP INDEX IF EXISTS mls_key_packages_eligible;
ALTER TABLE mls_key_packages DROP CONSTRAINT IF EXISTS mls_key_packages_retired_after_publish;
ALTER TABLE mls_key_packages DROP CONSTRAINT IF EXISTS mls_key_packages_wire_state;
ALTER TABLE mls_key_packages DROP COLUMN IF EXISTS retired_at;
ALTER TABLE mls_key_packages ADD CONSTRAINT mls_key_packages_wire_state CHECK (
    (consumed_at IS NULL AND wire IS NOT NULL) OR
    (consumed_at IS NOT NULL AND wire IS NULL)
);
CREATE INDEX mls_key_packages_eligible ON mls_key_packages (user_id, device_id, trust_version, not_after)
    WHERE consumed_at IS NULL;

CREATE OR REPLACE FUNCTION mls_key_packages_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.wire IS NULL OR NEW.consumed_at IS NOT NULL THEN
            RAISE EXCEPTION 'new key package must be unconsumed with wire';
        END IF;
        IF NEW.wire_digest <> sha256(NEW.wire) THEN
            RAISE EXCEPTION 'key package digest must be SHA-256 of wire';
        END IF;
        IF NEW.not_before > clock_timestamp() THEN
            RAISE EXCEPTION 'key package not_before must not be in the future';
        END IF;
        IF NEW.not_after < clock_timestamp() + interval '24 hours' THEN
            RAISE EXCEPTION 'key package must have at least 24 hours remaining';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.user_id <> OLD.user_id OR NEW.device_id <> OLD.device_id
        OR NEW.reference <> OLD.reference OR NEW.wire_digest <> OLD.wire_digest
        OR NEW.trust_version <> OLD.trust_version
        OR NEW.not_before <> OLD.not_before OR NEW.not_after <> OLD.not_after
        OR NEW.published_at <> OLD.published_at THEN
        RAISE EXCEPTION 'key package metadata is immutable';
    END IF;
    IF OLD.consumed_at IS NOT NULL THEN
        IF NEW.consumed_at IS DISTINCT FROM OLD.consumed_at OR NEW.wire IS NOT NULL THEN
            RAISE EXCEPTION 'consumed key package tombstone is immutable';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.consumed_at IS NULL THEN
        IF NEW.wire IS DISTINCT FROM OLD.wire THEN
            RAISE EXCEPTION 'unconsumed key package wire is immutable';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.wire IS NOT NULL THEN
        RAISE EXCEPTION 'consumed key package must clear wire';
    END IF;
    IF NEW.consumed_at < OLD.published_at THEN
        RAISE EXCEPTION 'key package consumption precedes publication';
    END IF;
    RETURN NEW;
END
$$;
