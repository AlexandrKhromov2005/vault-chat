LOCK TABLE mcp_as_transactions,mcp_owner_reviews IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS(SELECT 1 FROM mcp_as_transactions WHERE reserved_review_id IS NOT NULL) OR EXISTS(SELECT 1 FROM mcp_owner_reviews WHERE as_transaction_id IS NOT NULL) THEN
        RAISE EXCEPTION 'MCP AS review reservations still retained';
    END IF;
END $$;
DROP TRIGGER mcp_as_review_reservation ON mcp_owner_reviews;
DROP FUNCTION mcp_as_review_reservation_guard();
ALTER TABLE mcp_owner_reviews DROP COLUMN as_transaction_id;
ALTER TABLE mcp_as_transactions DROP COLUMN reserved_review_id;
CREATE OR REPLACE FUNCTION mcp_as_start_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_OP='DELETE' AND (OLD.expires_at<=clock_timestamp() OR NOT EXISTS(
        SELECT 1 FROM public.mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id
    )) THEN RETURN OLD; END IF;
    RAISE EXCEPTION 'MCP AS start immutable' USING ERRCODE='23514';
END;
$$;
