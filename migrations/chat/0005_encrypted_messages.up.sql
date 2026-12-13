ALTER TABLE messages
    ADD COLUMN encrypted_envelope BYTEA
    CHECK (octet_length(encrypted_envelope) BETWEEN 1 AND 65536);

CREATE FUNCTION validate_message_encryption() RETURNS trigger
    LANGUAGE plpgsql AS
$$
DECLARE
    room_mode TEXT;
BEGIN
    SELECT encryption_mode INTO STRICT room_mode FROM rooms WHERE id = NEW.room_id;

    IF room_mode = 'plain' AND (
        NEW.encrypted_envelope IS NOT NULL OR
        NEW.text = 'Encrypted message. Update Vault Chat.'
    ) THEN
        RAISE EXCEPTION 'plain room rejects encrypted message payload';
    ELSIF room_mode = 'e2ee_v1' AND (
        NEW.encrypted_envelope IS NULL OR
        NEW.text <> 'Encrypted message. Update Vault Chat.'
    ) THEN
        RAISE EXCEPTION 'encrypted room requires the versioned envelope and fixed placeholder';
    ELSIF room_mode NOT IN ('plain', 'e2ee_v1') THEN
        RAISE EXCEPTION 'unsupported room encryption mode';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER messages_encryption_validation
    BEFORE INSERT OR UPDATE ON messages
    FOR EACH ROW EXECUTE FUNCTION validate_message_encryption();
