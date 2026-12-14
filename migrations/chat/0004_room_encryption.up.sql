ALTER TABLE rooms
    ADD COLUMN encryption_mode TEXT NOT NULL DEFAULT 'plain'
    CHECK (encryption_mode IN ('plain', 'e2ee_v1'));

ALTER TABLE rooms DROP CONSTRAINT rooms_direct_pair;
ALTER TABLE rooms
    ADD CONSTRAINT rooms_direct_pair_mode
    UNIQUE (direct_user_low, direct_user_high, encryption_mode);

CREATE FUNCTION reject_chat_room_encryption_mode_change() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF NEW.encryption_mode IS DISTINCT FROM OLD.encryption_mode THEN
        RAISE EXCEPTION 'chat room encryption mode is immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER rooms_encryption_mode_immutable
    BEFORE UPDATE OF encryption_mode ON rooms
    FOR EACH ROW EXECUTE FUNCTION reject_chat_room_encryption_mode_change();
