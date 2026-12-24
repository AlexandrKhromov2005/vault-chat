-- Ownership stays in rooms.owner_id; stored roles delegate plain channel adds.
ALTER TABLE room_members
    ADD COLUMN role TEXT NOT NULL DEFAULT 'member'
    CHECK (role IN ('member', 'moderator'));
