-- A start is reserved for exactly one nonauthorizing owner review. Keep its
-- reservation even if the review is removed by a genuine agent cascade.
-- No foreign key to the short-lived start: expiry cleanup remains bounded.
ALTER TABLE mcp_as_transactions ADD COLUMN reserved_review_id UUID UNIQUE CHECK(reserved_review_id<>'00000000-0000-0000-0000-000000000000'::uuid);
ALTER TABLE mcp_owner_reviews ADD COLUMN as_transaction_id UUID UNIQUE CHECK(as_transaction_id<>'00000000-0000-0000-0000-000000000000'::uuid);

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

-- Auth owns both tables, but the runtime cannot read or directly update the
-- start table. The fixed trigger validates the exact stored start and reserves
-- it in the same transaction as the review INSERT. No owner/session authority
-- is created by the trigger. Future trusted PrepareBound must verify the human
-- session before INSERT under the same advisory lock.
CREATE FUNCTION mcp_as_review_reservation_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE matched UUID;
BEGIN
    IF TG_OP='UPDATE' THEN
        IF NEW.as_transaction_id IS DISTINCT FROM OLD.as_transaction_id OR
           (OLD.as_transaction_id IS NOT NULL AND (NEW.claimed_at IS NOT NULL OR NEW.pending_intent_id IS NOT NULL)) THEN
            RAISE EXCEPTION 'MCP AS bound review not confirmable' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.as_transaction_id IS NULL THEN RETURN NEW; END IF;
    IF NEW.claimed_at IS NOT NULL OR NEW.cancelled_at IS NOT NULL OR NEW.pending_intent_id IS NOT NULL THEN
        RAISE EXCEPTION 'MCP AS bound review not confirmable' USING ERRCODE='23514';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('auth.sessions:'||NEW.owner_user_id::text,0));
    SELECT a.id INTO matched FROM public.mcp_as_transactions a
    JOIN public.mcp_principal_links l ON l.id=a.principal_link_id AND l.owner_user_id=a.owner_user_id
    JOIN public.users u ON u.id=a.owner_user_id AND u.account_kind='human'
    WHERE a.id=NEW.as_transaction_id AND a.owner_user_id=NEW.owner_user_id AND a.principal_link_id=NEW.principal_link_id
      AND a.owner_credential_version=NEW.owner_credential_version AND a.scope=NEW.scope AND a.reserved_review_id IS NULL
      AND a.principal_digest=public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
      AND l.revoked_at IS NULL AND l.owner_credential_version=a.owner_credential_version
      AND u.email_verified_at IS NOT NULL AND u.credential_version=a.owner_credential_version
      AND NEW.created_at>=a.created_at AND NEW.expires_at<=a.expires_at AND NEW.expires_at>clock_timestamp() AND a.expires_at>clock_timestamp()
    FOR UPDATE OF a FOR SHARE OF l,u;
    IF NOT FOUND THEN RAISE EXCEPTION 'MCP AS review binding denied' USING ERRCODE='23514'; END IF;
    UPDATE public.mcp_as_transactions SET reserved_review_id=NEW.id
    WHERE id=matched AND reserved_review_id IS NULL AND expires_at>clock_timestamp();
    IF NOT FOUND THEN RAISE EXCEPTION 'MCP AS review binding denied' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_as_review_reservation_guard() FROM PUBLIC;
CREATE TRIGGER mcp_as_review_reservation BEFORE INSERT OR UPDATE ON mcp_owner_reviews FOR EACH ROW EXECUTE FUNCTION mcp_as_review_reservation_guard();
