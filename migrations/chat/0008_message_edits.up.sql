-- Edits and deletion of ADR 0016. A tombstone keeps the message's identity and
-- place in the room but no content; deleted_by is kept for audit only.
ALTER TABLE messages
    ADD COLUMN revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    ADD COLUMN edited_at TIMESTAMPTZ,
    ADD COLUMN deleted_at TIMESTAMPTZ,
    ADD COLUMN deleted_by UUID CHECK (deleted_by <> '00000000-0000-0000-0000-000000000000');

ALTER TABLE messages DROP CONSTRAINT messages_text_check;
ALTER TABLE messages ADD CONSTRAINT messages_text_check CHECK (
 char_length(text) <= 4096 AND (char_length(text) > 0 OR cardinality(attachment_ids) > 0 OR deleted_at IS NOT NULL)
);
ALTER TABLE messages ADD CONSTRAINT messages_tombstone_check CHECK (
 (deleted_at IS NULL) = (deleted_by IS NULL) AND (deleted_at IS NULL OR (
  text = '' AND cardinality(attachment_ids) = 0 AND encrypted_envelope IS NULL AND revision > 0))
);
ALTER TABLE messages ADD CONSTRAINT messages_edited_check CHECK (edited_at IS NULL OR revision > 0);
