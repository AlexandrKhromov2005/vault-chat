-- Do not reset outstanding account debt in a running shared deployment.
LOCK TABLE auth_password_budgets IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM auth_password_budgets WHERE next_refill_at>clock_timestamp()) THEN
        RAISE EXCEPTION 'shared password budgets still active';
    END IF;
END $$;
DROP FUNCTION auth_consume_password_budget(BYTEA);
DROP TABLE auth_password_budgets;
