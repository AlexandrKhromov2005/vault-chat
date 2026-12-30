-- Do not remove the global group tombstone invariant after a binding exists.
-- The table is irreversible; reverting to room-only uniqueness would permit
-- a later reuse of an expired group's MLS identifier in another room.
LOCK TABLE mls_pair_deliveries IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mls_pair_deliveries) THEN
        RAISE EXCEPTION 'cannot roll back global MLS pair group tombstones';
    END IF;
END
$$;
-- Dropping transient proof challenges invalidates every outstanding nonce.
DROP TABLE mls_pair_proof_challenges;
DROP FUNCTION mls_pair_proof_keep_intent();
DROP INDEX mls_pair_deliveries_global_group_unique;
