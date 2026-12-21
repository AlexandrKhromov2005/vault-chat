-- Rollback refuses to turn tombstones back into messages rather than deleting
-- them; edited messages keep their current text.
DO
$$
BEGIN
    IF EXISTS (SELECT 1 FROM messages WHERE deleted_at IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot remove message deletion while deleted messages exist';
    END IF;
END;
$$;

ALTER TABLE messages DROP CONSTRAINT messages_edited_check;
ALTER TABLE messages DROP CONSTRAINT messages_tombstone_check;
ALTER TABLE messages DROP CONSTRAINT messages_text_check;
ALTER TABLE messages ADD CONSTRAINT messages_text_check CHECK (
 char_length(text) <= 4096 AND (char_length(text) > 0 OR cardinality(attachment_ids) > 0)
);
ALTER TABLE messages
    DROP COLUMN deleted_by,
    DROP COLUMN deleted_at,
    DROP COLUMN edited_at,
    DROP COLUMN revision;
