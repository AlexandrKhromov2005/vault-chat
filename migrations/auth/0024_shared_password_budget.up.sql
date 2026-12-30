-- Shared account password-attempt admission. Only a fixed-size digest of the
-- existing case-normalized email key is retained; no account or credential data.
CREATE TABLE auth_password_budgets (
    account_digest BYTEA PRIMARY KEY CHECK (octet_length(account_digest) = 32),
    next_refill_at TIMESTAMPTZ NOT NULL CHECK (isfinite(next_refill_at))
);
CREATE INDEX auth_password_budgets_refill_idx ON auth_password_budgets(next_refill_at);

-- Keep the existing five-token burst, one token per minute refill and 4096
-- key ceiling. Existing keys lock only their own row. New-key allocation is
-- serialized separately; full-table cleanup can remove only fully refilled,
-- unlocked entries, never reset an active account quota. All clocks are DB
-- clocks sampled after lock acquisition, not client/server supplied values.
CREATE FUNCTION auth_consume_password_budget(p_digest BYTEA) RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prior_at TIMESTAMPTZ;
    current_at TIMESTAMPTZ;
BEGIN
    IF p_digest IS NULL OR octet_length(p_digest) <> 32 THEN
        RETURN FALSE;
    END IF;
    SELECT next_refill_at INTO prior_at FROM public.auth_password_budgets
    WHERE account_digest=p_digest FOR UPDATE;
    IF NOT FOUND THEN
        -- Dedicated two-integer advisory namespace, distinct from owner
        -- session locks and other one-integer grant/capability namespaces.
        PERFORM pg_advisory_xact_lock(1635018850, 1885434740);
        SELECT next_refill_at INTO prior_at FROM public.auth_password_budgets
        WHERE account_digest=p_digest FOR UPDATE;
        IF NOT FOUND THEN
            current_at := clock_timestamp();
            IF (SELECT count(*) FROM public.auth_password_budgets) >= 4096 THEN
                DELETE FROM public.auth_password_budgets WHERE account_digest IN (
                    SELECT account_digest FROM public.auth_password_budgets
                    WHERE next_refill_at<=current_at FOR UPDATE SKIP LOCKED
                );
                IF (SELECT count(*) FROM public.auth_password_budgets) >= 4096 THEN
                    RETURN FALSE;
                END IF;
            END IF;
            INSERT INTO public.auth_password_budgets(account_digest,next_refill_at)
            VALUES(p_digest,current_at+interval '1 minute');
            RETURN TRUE;
        END IF;
    END IF;
    current_at := clock_timestamp();
    IF prior_at>current_at+interval '4 minutes' THEN
        RETURN FALSE;
    END IF;
    UPDATE public.auth_password_budgets SET next_refill_at=greatest(prior_at,current_at)+interval '1 minute'
    WHERE account_digest=p_digest;
    RETURN TRUE;
END;
$$;
REVOKE ALL ON FUNCTION auth_consume_password_budget(BYTEA) FROM PUBLIC;
