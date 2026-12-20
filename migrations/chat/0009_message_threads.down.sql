-- Rollback refuses to turn replies into messages of the main flow rather than
-- deleting them. The table lock comes first, so no reply of a Chat still
-- serving lands between the check and the drop: such a reply waits and then
-- fails. A weaker lock would deadlock with a reply that holds its root row.
LOCK TABLE messages IN ACCESS EXCLUSIVE MODE;

DO
$$
BEGIN
    IF EXISTS (SELECT 1 FROM messages WHERE thread_root_id IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot remove message threads while replies exist';
    END IF;
END;
$$;

DROP TRIGGER messages_encryption_validation ON messages;
CREATE TRIGGER messages_encryption_validation
    BEFORE INSERT OR UPDATE ON messages
    FOR EACH ROW EXECUTE FUNCTION validate_message_encryption();

DROP INDEX IF EXISTS messages_thread_sequence_idx;
ALTER TABLE messages
    DROP CONSTRAINT messages_replies_check,
    DROP CONSTRAINT messages_thread_check,
    DROP CONSTRAINT messages_thread_root_fkey,
    DROP CONSTRAINT messages_room_message_key;
ALTER TABLE messages
    DROP COLUMN last_reply_at,
    DROP COLUMN last_reply_sequence,
    DROP COLUMN reply_count,
    DROP COLUMN thread_root_id;
