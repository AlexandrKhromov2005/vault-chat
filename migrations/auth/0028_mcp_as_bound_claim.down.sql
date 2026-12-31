LOCK TABLE mcp_as_transactions IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS(SELECT 1 FROM mcp_as_transactions WHERE bound_claimed_at IS NOT NULL) THEN
        RAISE EXCEPTION 'MCP AS bound claims still retained';
    END IF;
END $$;
DROP FUNCTION mcp_claim_as_bound_review(UUID,UUID,UUID,UUID,BIGINT,TEXT,BYTEA,TIMESTAMPTZ);
ALTER TABLE mcp_as_transactions DROP COLUMN bound_claimed_at;
CREATE OR REPLACE FUNCTION mcp_as_start_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_OP='UPDATE' AND OLD.reserved_review_id IS NULL AND NEW.reserved_review_id IS NOT NULL
       AND OLD.expires_at>clock_timestamp() AND (to_jsonb(OLD)-'reserved_review_id')=(to_jsonb(NEW)-'reserved_review_id') THEN RETURN NEW; END IF;
    IF TG_OP='DELETE' AND (OLD.expires_at<=clock_timestamp() OR NOT EXISTS(
        SELECT 1 FROM public.mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id
    )) THEN RETURN OLD; END IF;
    RAISE EXCEPTION 'MCP AS start immutable' USING ERRCODE='23514';
END;
$$;
