DO
$$
BEGIN
    IF EXISTS (SELECT 1 FROM rooms WHERE encryption_mode <> 'plain') THEN
        RAISE EXCEPTION 'cannot remove encryption modes while E2EE rooms exist';
    END IF;
END;
$$;

DROP TRIGGER rooms_encryption_mode_immutable ON rooms;
DROP FUNCTION reject_chat_room_encryption_mode_change();

ALTER TABLE rooms DROP CONSTRAINT rooms_direct_pair_mode;
ALTER TABLE rooms
    ADD CONSTRAINT rooms_direct_pair UNIQUE (direct_user_low, direct_user_high);
ALTER TABLE rooms DROP COLUMN encryption_mode;
