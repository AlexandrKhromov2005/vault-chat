LOCK TABLE mcp_owner_reviews IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mcp_owner_reviews WHERE retain_until>clock_timestamp()) THEN
        RAISE EXCEPTION 'preserve live MCP owner review status before rollback' USING ERRCODE='23514';
    END IF;
END;
$$;
DROP TABLE mcp_owner_reviews;
DROP FUNCTION mcp_owner_review_guard();
