-- Threads of ADR 0017. A reply is a message of the room whose thread_root_id
-- names a top-level message of the same room. The root counts the replies
-- ever posted to it, deleted ones included, and keeps the position and time
-- of the latest; all three change in the transaction of the reply.
ALTER TABLE messages
    ADD COLUMN thread_root_id UUID,
    ADD COLUMN reply_count BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN last_reply_sequence BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN last_reply_at TIMESTAMPTZ;

-- The composite key keeps a reply and its root in one room even if the
-- application check were bypassed, so a reply never touches another room.
ALTER TABLE messages ADD CONSTRAINT messages_room_message_key UNIQUE (room_id, id);
ALTER TABLE messages ADD CONSTRAINT messages_thread_root_fkey
    FOREIGN KEY (room_id, thread_root_id) REFERENCES messages (room_id, id);
ALTER TABLE messages ADD CONSTRAINT messages_thread_check CHECK (
 thread_root_id IS NULL OR (thread_root_id <> id AND reply_count = 0)
);
ALTER TABLE messages ADD CONSTRAINT messages_replies_check CHECK (
 reply_count >= 0 AND (reply_count = 0) = (last_reply_at IS NULL) AND (reply_count = 0) = (last_reply_sequence = 0)
 AND (last_reply_sequence = 0 OR last_reply_sequence > sequence)
);
CREATE INDEX messages_thread_sequence_idx ON messages (thread_root_id, sequence) WHERE thread_root_id IS NOT NULL;

-- Counting a reply changes no payload: only payload writes need the room's
-- encryption mode checked. A plain message stored before 0005 may hold the
-- placeholder text and must still take replies.
DROP TRIGGER messages_encryption_validation ON messages;
CREATE TRIGGER messages_encryption_validation
    BEFORE INSERT OR UPDATE OF room_id, text, encrypted_envelope ON messages
    FOR EACH ROW EXECUTE FUNCTION validate_message_encryption();
