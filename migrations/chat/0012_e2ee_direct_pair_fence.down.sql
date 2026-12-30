-- Removing this lifecycle fence would silently permit reassignment/deletion
-- of room identifiers which may already be bound in Auth. Only an empty
-- E2EE direct domain can downgrade locally; coordinated maintenance still
-- must verify Auth state. Never restore unsafe TRUNCATE/TRIGGER grants.
LOCK TABLE rooms, room_members IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM rooms WHERE kind='direct' AND encryption_mode='e2ee_v1') THEN
        RAISE EXCEPTION 'cannot remove E2EE direct pair lifecycle fence while rooms exist';
    END IF;
END
$$;
DROP TRIGGER chat_e2ee_direct_room_complete ON rooms;
DROP FUNCTION chat_e2ee_direct_room_complete();
DROP TRIGGER chat_e2ee_direct_members_immutable ON room_members;
DROP FUNCTION chat_e2ee_direct_members_immutable();
DROP TRIGGER chat_e2ee_direct_room_immutable ON rooms;
DROP FUNCTION chat_e2ee_direct_room_immutable();
