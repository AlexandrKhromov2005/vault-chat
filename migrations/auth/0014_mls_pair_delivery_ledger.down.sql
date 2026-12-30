-- Never discard a binding, acknowledgement, expiry or historical consume marker.
LOCK TABLE mls_key_packages, mls_pair_deliveries IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mls_key_packages WHERE pair_delivery_binding_id IS NOT NULL)
        OR EXISTS (SELECT 1 FROM mls_pair_deliveries) THEN
        RAISE EXCEPTION 'cannot roll back irreversible MLS pair delivery ledger';
    END IF;
END
$$;
ALTER TABLE mls_key_packages DROP CONSTRAINT mls_kp_pair_delivery_fk;
DROP TRIGGER mls_pair_delivery_no_delete ON mls_pair_deliveries;
DROP FUNCTION mls_pair_delivery_no_delete();
DROP TRIGGER mls_pair_delivery_guard ON mls_pair_deliveries;
DROP FUNCTION mls_pair_delivery_guard();
DROP TABLE mls_pair_deliveries;
DROP TRIGGER mls_kp_pair_binding_guard ON mls_key_packages;
DROP FUNCTION mls_kp_pair_binding_guard();
DROP INDEX mls_kp_pair_binding_unique;
ALTER TABLE mls_key_packages DROP CONSTRAINT mls_kp_pair_binding_state;
ALTER TABLE mls_key_packages DROP COLUMN pair_delivery_binding_id;
