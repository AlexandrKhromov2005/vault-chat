-- Opaque client-verified DeviceList/DeviceLink distribution (ADR 0012; #199).
CREATE TABLE device_trust_states (
    user_id UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    version BIGINT NOT NULL CHECK (version >= 1),
    list_wire BYTEA NOT NULL CHECK (octet_length(list_wire) BETWEEN 1 AND 65536),
    link_wire BYTEA CHECK (link_wire IS NULL OR octet_length(link_wire) BETWEEN 1 AND 65536),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT device_trust_bootstrap_without_link CHECK (version > 1 OR link_wire IS NULL)
);

CREATE FUNCTION device_trust_states_monotonic() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.version <> 1 THEN
            RAISE EXCEPTION 'device trust state must bootstrap at version one';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.user_id <> OLD.user_id OR NEW.version <> OLD.version + 1
        OR NEW.updated_at < OLD.updated_at THEN
        RAISE EXCEPTION 'device trust state versions are monotonic';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER device_trust_states_monotonic BEFORE INSERT OR UPDATE ON device_trust_states
    FOR EACH ROW EXECUTE FUNCTION device_trust_states_monotonic();
