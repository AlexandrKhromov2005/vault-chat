CREATE INDEX messages_text_simple_fts_idx
    ON messages USING GIN (to_tsvector('simple', text));
