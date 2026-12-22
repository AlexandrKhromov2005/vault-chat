-- Ordinary single-use MLS KeyPackage inventory (ADR 0012; #199).
-- Wire, declared reference and lifetime are untrusted opaque client inputs;
-- Auth enforces only storage bounds, device/trust binding and one-way
-- consumption, not MLS signatures, credentials or client trust.
CREATE TABLE mls_key_packages (
    user_id UUID NOT NULL,
    device_id UUID NOT NULL,
    reference BYTEA NOT NULL CHECK (octet_length(reference) = 32),
    wire_digest BYTEA NOT NULL CHECK (octet_length(wire_digest) = 32),
    wire BYTEA CHECK (wire IS NULL OR octet_length(wire) BETWEEN 1 AND 16384),
    trust_version BIGINT NOT NULL CHECK (trust_version >= 1),
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    consumed_at TIMESTAMPTZ,
    PRIMARY KEY (user_id, device_id, reference),
    CONSTRAINT mls_key_packages_device_fk FOREIGN KEY (user_id, device_id)
        REFERENCES devices (user_id, device_id) ON DELETE CASCADE,
    CONSTRAINT mls_key_packages_wire_digest_unique UNIQUE (user_id, device_id, wire_digest),
    CONSTRAINT mls_key_packages_lifetime CHECK (
        not_after > not_before AND not_after <= not_before + interval '672 hours'
    ),
    CONSTRAINT mls_key_packages_wire_state CHECK (
        (consumed_at IS NULL AND wire IS NOT NULL) OR
        (consumed_at IS NOT NULL AND wire IS NULL)
    ),
    CONSTRAINT mls_key_packages_consumed_after_publish CHECK (
        consumed_at IS NULL OR consumed_at >= published_at
    )
);
CREATE INDEX mls_key_packages_eligible ON mls_key_packages (user_id, device_id, trust_version, not_after)
    WHERE consumed_at IS NULL;

CREATE FUNCTION mls_key_packages_guard() RETURNS trigger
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
CREATE TRIGGER mls_key_packages_guard BEFORE INSERT OR UPDATE ON mls_key_packages
    FOR EACH ROW EXECUTE FUNCTION mls_key_packages_guard();
