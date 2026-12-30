-- PROPOSED, unactivated direct-only initial MLS delivery ledger. Auth owns
-- consumed KeyPackage/device/trust metadata. Structural DB constraints alone
-- are NOT device proof, Chat room authorization, MLS verification or ACK
-- acceptance. No RPC, grant or application-send path in this slice.
ALTER TABLE mls_key_packages ADD COLUMN pair_delivery_binding_id BYTEA;
ALTER TABLE mls_key_packages ADD CONSTRAINT mls_kp_pair_binding_state CHECK (
    pair_delivery_binding_id IS NULL OR (
        octet_length(pair_delivery_binding_id) = 32 AND
        pair_delivery_binding_id <> decode(repeat('00', 32), 'hex') AND
        consumed_at IS NOT NULL AND retired_at IS NULL AND wire IS NULL
    )
);
CREATE UNIQUE INDEX mls_kp_pair_binding_unique ON mls_key_packages (pair_delivery_binding_id)
    WHERE pair_delivery_binding_id IS NOT NULL;

CREATE FUNCTION mls_kp_pair_binding_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.pair_delivery_binding_id IS NOT NULL THEN
            RAISE EXCEPTION 'new key package must be unbound';
        END IF;
    ELSIF NEW.pair_delivery_binding_id IS DISTINCT FROM OLD.pair_delivery_binding_id THEN
        -- Only a fresh pending -> consumed transition can assign a binding.
        -- No legacy consumed/retired row can ever be retroactively claimed.
        IF OLD.pair_delivery_binding_id IS NOT NULL OR OLD.consumed_at IS NOT NULL
            OR OLD.retired_at IS NOT NULL OR OLD.wire IS NULL
            OR NEW.pair_delivery_binding_id IS NULL OR NEW.consumed_at IS NULL
            OR NEW.retired_at IS NOT NULL OR NEW.wire IS NOT NULL THEN
            RAISE EXCEPTION 'invalid key package pair binding transition';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER mls_kp_pair_binding_guard BEFORE INSERT OR UPDATE ON mls_key_packages
    FOR EACH ROW EXECUTE FUNCTION mls_kp_pair_binding_guard();

CREATE TABLE mls_pair_deliveries (
    binding_id BYTEA PRIMARY KEY CHECK (octet_length(binding_id) = 32 AND binding_id <> decode(repeat('00', 32), 'hex')),
    room_id UUID NOT NULL CHECK (room_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    group_id UUID NOT NULL CHECK (group_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    owner_user_id UUID NOT NULL CHECK (owner_user_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    owner_device_id UUID NOT NULL CHECK (owner_device_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    recipient_user_id UUID NOT NULL CHECK (recipient_user_id <> owner_user_id AND recipient_user_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    recipient_device_id UUID NOT NULL CHECK (recipient_device_id <> owner_device_id AND recipient_device_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    owner_trust_version BIGINT NOT NULL CHECK (owner_trust_version >= 1),
    recipient_trust_version BIGINT NOT NULL CHECK (recipient_trust_version >= 1),
    kp_reference BYTEA NOT NULL CHECK (octet_length(kp_reference) = 32 AND kp_reference <> decode(repeat('00', 32), 'hex')),
    kp_wire_digest BYTEA NOT NULL CHECK (octet_length(kp_wire_digest) = 32),
    bound_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > bound_at AND expires_at <= bound_at + interval '24 hours'),
    phase TEXT NOT NULL CHECK (phase IN ('bound', 'published', 'acknowledged', 'expired')),
    manifest_digest BYTEA CHECK (octet_length(manifest_digest) = 32),
    epoch BIGINT CHECK (epoch = 1),
    owner_signature BYTEA CHECK (octet_length(owner_signature) = 64),
    published_at TIMESTAMPTZ CHECK (published_at >= bound_at AND published_at < expires_at),
    commit_length INTEGER CHECK (commit_length BETWEEN 1 AND 131072),
    commit_digest BYTEA CHECK (octet_length(commit_digest) = 32),
    commit_wire BYTEA CHECK (octet_length(commit_wire) = commit_length AND sha256(commit_wire) = commit_digest),
    welcome_length INTEGER CHECK (welcome_length BETWEEN 1 AND 65536),
    welcome_digest BYTEA CHECK (octet_length(welcome_digest) = 32),
    welcome_wire BYTEA CHECK (octet_length(welcome_wire) = welcome_length AND sha256(welcome_wire) = welcome_digest),
    tree_length INTEGER CHECK (tree_length BETWEEN 1 AND 131072),
    tree_digest BYTEA CHECK (octet_length(tree_digest) = 32),
    tree_wire BYTEA CHECK (octet_length(tree_wire) = tree_length AND sha256(tree_wire) = tree_digest),
    ack_digest BYTEA CHECK (octet_length(ack_digest) = 32),
    recipient_signature BYTEA CHECK (octet_length(recipient_signature) = 64),
    acknowledged_at TIMESTAMPTZ CHECK (acknowledged_at >= published_at AND acknowledged_at < expires_at),
    expired_at TIMESTAMPTZ CHECK (expired_at >= expires_at),
    artifacts_purged_at TIMESTAMPTZ CHECK (artifacts_purged_at >= COALESCE(acknowledged_at, expired_at)),
    UNIQUE (room_id, group_id),
    UNIQUE (recipient_user_id, recipient_device_id, kp_reference),
    -- Both sides are historical identities. Do not cascade deletion of an
    -- account/device/KeyPackage into the irreversible delivery tombstone.
    -- Exact consumed KP identity is verified by INSERT trigger and the
    -- deferred reverse KP -> delivery FK in the same transaction.
    CHECK (num_nonnulls(manifest_digest, epoch, owner_signature, published_at,
        commit_length, commit_digest, welcome_length, welcome_digest, tree_length, tree_digest) IN (0, 10)),
    CHECK (num_nonnulls(ack_digest, recipient_signature, acknowledged_at) IN (0, 3)),
    CHECK ((phase = 'bound' AND manifest_digest IS NULL AND ack_digest IS NULL AND expired_at IS NULL)
        OR (phase = 'published' AND manifest_digest IS NOT NULL AND ack_digest IS NULL AND expired_at IS NULL)
        OR (phase = 'acknowledged' AND manifest_digest IS NOT NULL AND ack_digest IS NOT NULL AND expired_at IS NULL)
        OR (phase = 'expired' AND ack_digest IS NULL AND expired_at IS NOT NULL)),
    CHECK ((manifest_digest IS NULL AND artifacts_purged_at IS NULL
            AND num_nonnulls(commit_wire, welcome_wire, tree_wire) = 0)
        OR (manifest_digest IS NOT NULL AND artifacts_purged_at IS NULL
            AND num_nonnulls(commit_wire, welcome_wire, tree_wire) = 3)
        OR (manifest_digest IS NOT NULL AND artifacts_purged_at IS NOT NULL
            AND phase IN ('acknowledged', 'expired') AND num_nonnulls(commit_wire, welcome_wire, tree_wire) = 0))
);
-- Acknowledged remains active: this is delivery acknowledgement, NOT verified
-- MLS Update Commit or permission to create a competing group.
CREATE UNIQUE INDEX mls_pair_deliveries_one_initial_attempt ON mls_pair_deliveries (room_id)
    WHERE phase <> 'expired';
CREATE INDEX mls_pair_deliveries_owner ON mls_pair_deliveries (owner_user_id, owner_device_id);
CREATE INDEX mls_pair_deliveries_recipient ON mls_pair_deliveries (recipient_user_id, recipient_device_id);
CREATE INDEX mls_pair_deliveries_expiry ON mls_pair_deliveries (expires_at) WHERE phase IN ('bound', 'published');

-- A bound consumed KeyPackage cannot commit without its exact delivery row.
-- Deferred only to allow UPDATE consume + INSERT binding in one transaction.
ALTER TABLE mls_key_packages ADD CONSTRAINT mls_kp_pair_delivery_fk
    FOREIGN KEY (pair_delivery_binding_id) REFERENCES mls_pair_deliveries (binding_id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE FUNCTION mls_pair_delivery_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    same_manifest BOOLEAN;
    same_wires BOOLEAN;
BEGIN
    -- Defense in depth for structural fields, not Ed25519/device proof.
    -- Future repository still checks both users under sorted advisory locks.
    IF TG_OP = 'INSERT' OR (NEW.phase IN ('published', 'acknowledged') AND NEW.phase IS DISTINCT FROM OLD.phase) THEN
        IF NOT EXISTS (
            SELECT 1 FROM devices d JOIN device_trust_states t ON t.user_id=d.user_id
            WHERE d.user_id=NEW.owner_user_id AND d.device_id=NEW.owner_device_id AND d.revoked_at IS NULL
                AND t.version=NEW.owner_trust_version
        ) OR NOT EXISTS (
            SELECT 1 FROM devices d JOIN device_trust_states t ON t.user_id=d.user_id
            WHERE d.user_id=NEW.recipient_user_id AND d.device_id=NEW.recipient_device_id AND d.revoked_at IS NULL
                AND t.version=NEW.recipient_trust_version
        ) THEN
            RAISE EXCEPTION 'delivery devices or trust unavailable';
        END IF;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.phase <> 'bound' OR NEW.expires_at <= clock_timestamp()
            OR NEW.bound_at < transaction_timestamp() OR NEW.bound_at > clock_timestamp() OR NOT EXISTS (
            SELECT 1 FROM mls_key_packages kp
            WHERE kp.user_id = NEW.recipient_user_id AND kp.device_id = NEW.recipient_device_id
                AND kp.reference = NEW.kp_reference AND kp.pair_delivery_binding_id = NEW.binding_id
                AND kp.wire_digest = NEW.kp_wire_digest AND kp.trust_version = NEW.recipient_trust_version
                AND kp.consumed_at = NEW.bound_at AND kp.retired_at IS NULL AND kp.wire IS NULL
                AND NEW.expires_at <= kp.not_after - interval '24 hours'
        ) THEN
            RAISE EXCEPTION 'delivery requires exact fresh bound key package';
        END IF;
        RETURN NEW;
    END IF;
    IF ROW(NEW.binding_id, NEW.room_id, NEW.group_id, NEW.owner_user_id, NEW.owner_device_id,
           NEW.recipient_user_id, NEW.recipient_device_id, NEW.owner_trust_version, NEW.recipient_trust_version,
           NEW.kp_reference, NEW.kp_wire_digest, NEW.bound_at, NEW.expires_at)
        IS DISTINCT FROM ROW(OLD.binding_id, OLD.room_id, OLD.group_id, OLD.owner_user_id, OLD.owner_device_id,
           OLD.recipient_user_id, OLD.recipient_device_id, OLD.owner_trust_version, OLD.recipient_trust_version,
           OLD.kp_reference, OLD.kp_wire_digest, OLD.bound_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'delivery binding is immutable';
    END IF;
    same_manifest := ROW(NEW.manifest_digest, NEW.epoch, NEW.owner_signature, NEW.published_at,
        NEW.commit_length, NEW.commit_digest, NEW.welcome_length, NEW.welcome_digest, NEW.tree_length, NEW.tree_digest)
        IS NOT DISTINCT FROM ROW(OLD.manifest_digest, OLD.epoch, OLD.owner_signature, OLD.published_at,
        OLD.commit_length, OLD.commit_digest, OLD.welcome_length, OLD.welcome_digest, OLD.tree_length, OLD.tree_digest);
    same_wires := ROW(NEW.commit_wire, NEW.welcome_wire, NEW.tree_wire)
        IS NOT DISTINCT FROM ROW(OLD.commit_wire, OLD.welcome_wire, OLD.tree_wire);
    IF OLD.phase = 'bound' AND NEW.phase = 'published' AND clock_timestamp() < OLD.expires_at
        AND NEW.published_at <= clock_timestamp() THEN
        RETURN NEW;
    ELSIF OLD.phase = 'published' AND NEW.phase = 'acknowledged' AND same_manifest AND same_wires
        AND NEW.artifacts_purged_at IS NULL AND clock_timestamp() < OLD.expires_at AND NEW.acknowledged_at <= clock_timestamp() THEN
        RETURN NEW;
    ELSIF OLD.phase IN ('bound', 'published') AND NEW.phase = 'expired' AND same_manifest AND same_wires
        AND NEW.artifacts_purged_at IS NULL AND clock_timestamp() >= OLD.expires_at AND NEW.expired_at <= clock_timestamp() THEN
        RETURN NEW;
    ELSIF OLD.phase IN ('acknowledged', 'expired') AND NEW.phase = OLD.phase AND same_manifest
        AND ROW(NEW.ack_digest, NEW.recipient_signature, NEW.acknowledged_at, NEW.expired_at)
            IS NOT DISTINCT FROM ROW(OLD.ack_digest, OLD.recipient_signature, OLD.acknowledged_at, OLD.expired_at)
        AND OLD.artifacts_purged_at IS NULL AND NEW.artifacts_purged_at IS NOT NULL
        AND NEW.artifacts_purged_at <= clock_timestamp() THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'invalid delivery phase transition';
END
$$;
CREATE TRIGGER mls_pair_delivery_guard BEFORE INSERT OR UPDATE ON mls_pair_deliveries
    FOR EACH ROW EXECUTE FUNCTION mls_pair_delivery_guard();
-- Irreversible history survives account deletion and cannot be cleared via
-- ordinary DML. Explicit privileged retention of opaque artifacts is UPDATE
-- only; historical metadata cleanup requires a separately reviewed policy.
CREATE FUNCTION mls_pair_delivery_no_delete() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    RAISE EXCEPTION 'pair delivery tombstones cannot be deleted';
END
$$;
CREATE TRIGGER mls_pair_delivery_no_delete BEFORE DELETE OR TRUNCATE ON mls_pair_deliveries
    FOR EACH STATEMENT EXECUTE FUNCTION mls_pair_delivery_no_delete();

-- Close the migration -> runtime reconciliation window even with externally
-- configured default table grants. The runtime reconciler also revokes ALL.
REVOKE ALL ON TABLE mls_pair_deliveries FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auth_app') THEN
        REVOKE ALL ON TABLE mls_pair_deliveries FROM auth_app;
    END IF;
END
$$;
-- No verified repository/route/provision in this slice; auth_app stays denied.
