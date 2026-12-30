-- E2EE direct pair lifecycle fence (unactivated pair protocol).
-- No deletion/reassignment of a bound direct room or its two identities by
-- ordinary DML. Privileged restore/TRUNCATE is outside the runtime contract;
-- it requires a coordinated Chat/Auth recovery and routes kept disabled.
-- Freeze writes before validating existing rows; fail rather than repairing
-- or silently enrolling historical participants.
LOCK TABLE rooms, room_members IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM rooms r WHERE r.kind='direct' AND r.encryption_mode='e2ee_v1'
        AND ((SELECT count(*) FROM room_members m WHERE m.room_id=r.id)<>2
            OR NOT EXISTS (SELECT 1 FROM room_members m WHERE m.room_id=r.id AND m.user_id=r.direct_user_low AND m.role='member')
            OR NOT EXISTS (SELECT 1 FROM room_members m WHERE m.room_id=r.id AND m.user_id=r.direct_user_high AND m.role='member'))
    ) THEN
        RAISE EXCEPTION 'inconsistent E2EE direct pair membership; lifecycle fence not applied';
    END IF;
END
$$;

CREATE FUNCTION chat_e2ee_direct_room_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        IF OLD.kind='direct' AND OLD.encryption_mode='e2ee_v1' THEN
            RAISE EXCEPTION 'E2EE direct room cannot be deleted';
        END IF;
        RETURN OLD;
    END IF;
    IF (OLD.kind='direct' AND OLD.encryption_mode='e2ee_v1') OR
       (NEW.kind='direct' AND NEW.encryption_mode='e2ee_v1') THEN
        IF ROW(NEW.id,NEW.kind,NEW.encryption_mode,NEW.private,NEW.direct_user_low,NEW.direct_user_high)
            IS DISTINCT FROM ROW(OLD.id,OLD.kind,OLD.encryption_mode,OLD.private,OLD.direct_user_low,OLD.direct_user_high) THEN
            RAISE EXCEPTION 'E2EE direct pair identity is immutable';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER chat_e2ee_direct_room_immutable BEFORE UPDATE OR DELETE ON rooms
    FOR EACH ROW EXECUTE FUNCTION chat_e2ee_direct_room_immutable();

CREATE FUNCTION chat_e2ee_direct_members_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    new_room rooms%ROWTYPE;
    old_is_direct BOOLEAN;
BEGIN
    IF TG_OP<>'INSERT' THEN
        SELECT EXISTS(SELECT 1 FROM public.rooms r WHERE r.id=OLD.room_id
            AND r.kind='direct' AND r.encryption_mode='e2ee_v1') INTO old_is_direct;
        IF old_is_direct THEN
            IF TG_OP='DELETE' THEN
                RAISE EXCEPTION 'E2EE direct member cannot be deleted';
            END IF;
            IF NEW.room_id IS DISTINCT FROM OLD.room_id OR NEW.user_id IS DISTINCT FROM OLD.user_id
                OR NEW.role<>'member' THEN
                RAISE EXCEPTION 'E2EE direct member identity and ordinary role are immutable';
            END IF;
        END IF;
    END IF;
    IF TG_OP='DELETE' THEN
        RETURN OLD;
    END IF;
    SELECT * INTO new_room FROM public.rooms WHERE id=NEW.room_id;
    IF FOUND AND new_room.kind='direct' AND new_room.encryption_mode='e2ee_v1' THEN
        IF NEW.user_id NOT IN (new_room.direct_user_low,new_room.direct_user_high) OR NEW.role<>'member' THEN
            RAISE EXCEPTION 'E2EE direct member must be an exact ordinary participant';
        END IF;
        IF TG_OP='UPDATE' THEN
            IF NEW.room_id IS DISTINCT FROM OLD.room_id THEN
                RAISE EXCEPTION 'membership cannot move into an E2EE direct room';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER chat_e2ee_direct_members_immutable BEFORE INSERT OR UPDATE OR DELETE ON room_members
    FOR EACH ROW EXECUTE FUNCTION chat_e2ee_direct_members_immutable();

-- A new direct room and both memberships are created atomically by the existing
-- repository. The deferred check rejects a commit with partial enrollment;
-- the immutable rows above preserve this invariant after creation.
CREATE FUNCTION chat_e2ee_direct_room_complete() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.kind='direct' AND NEW.encryption_mode='e2ee_v1' THEN
        IF (SELECT count(*) FROM public.room_members m WHERE m.room_id=NEW.id)<>2
            OR NOT EXISTS (SELECT 1 FROM public.room_members m WHERE m.room_id=NEW.id AND m.user_id=NEW.direct_user_low AND m.role='member')
            OR NOT EXISTS (SELECT 1 FROM public.room_members m WHERE m.room_id=NEW.id AND m.user_id=NEW.direct_user_high AND m.role='member') THEN
            RAISE EXCEPTION 'E2EE direct room requires exactly both ordinary participants at commit';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE CONSTRAINT TRIGGER chat_e2ee_direct_room_complete AFTER INSERT ON rooms
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION chat_e2ee_direct_room_complete();

-- Ordinary row DML cannot remove the fence. Also close TRUNCATE/TRIGGER
-- privileges even if externally supplied defaults/direct grants previously
-- enabled them. An actual migration owner can still perform maintenance;
-- runtime ownership/inherited unsafe grants must fail closed.
REVOKE TRUNCATE, TRIGGER ON TABLE rooms, room_members FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='chat_app') THEN
        REVOKE TRUNCATE, TRIGGER ON TABLE rooms, room_members FROM chat_app;
        IF has_table_privilege('chat_app','public.rooms','TRUNCATE,TRIGGER') OR
           has_table_privilege('chat_app','public.room_members','TRUNCATE,TRIGGER') THEN
            RAISE EXCEPTION 'chat runtime may not bypass E2EE direct pair fence';
        END IF;
    END IF;
END
$$;
