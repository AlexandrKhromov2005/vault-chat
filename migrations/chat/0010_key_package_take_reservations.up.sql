-- Chat-side requester admission budget for future MLS KeyPackage take (#199).
-- Rows hold only actor/peer user UUIDs and the reservation time; no KeyPackage
-- material or secrets are stored. A reservation is committed before any Auth
-- take and is never refunded, retried or reused idempotently.
CREATE TABLE key_package_take_reservations (
    actor_id UUID NOT NULL,
    peer_id UUID NOT NULL,
    reserved_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT key_package_take_reservations_actor_nonzero
        CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT key_package_take_reservations_peer_nonzero
        CHECK (peer_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT key_package_take_reservations_distinct_peer
        CHECK (actor_id <> peer_id)
);

CREATE INDEX key_package_take_reservations_actor_reserved_at_idx
    ON key_package_take_reservations (actor_id, reserved_at);
CREATE INDEX key_package_take_reservations_actor_peer_reserved_at_idx
    ON key_package_take_reservations (actor_id, peer_id, reserved_at);
