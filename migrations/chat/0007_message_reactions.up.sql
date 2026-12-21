-- Reactions of ADR 0015. The state row of a message serializes its reaction
-- changes and counts them; a reaction requires the state row.
CREATE TABLE message_reaction_state (
    message_id UUID PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    version BIGINT NOT NULL CHECK (version >= 0)
);

CREATE TABLE message_reactions (
    message_id UUID NOT NULL REFERENCES message_reaction_state(message_id) ON DELETE CASCADE,
    user_id UUID NOT NULL CHECK (user_id <> '00000000-0000-0000-0000-000000000000'),
    reaction TEXT NOT NULL CHECK (reaction IN (
        'thumbs_up', 'thumbs_down', 'heart', 'laugh', 'surprised', 'sad', 'fire', 'party'
    )),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (message_id, user_id, reaction)
);
