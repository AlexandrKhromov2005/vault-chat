-- Reserve opaque bound provenance in the permanent shared replay ledger.
-- Bound redemption remains disabled; no writer or terminal transition is
-- added. Historical ordinary replay-only IDs remain valid and unchanged.
LOCK TABLE mcp_pending_consents,mcp_grants,mcp_grant_epochs,mcp_consent_assertion_replays IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.mcp_pending_consents p WHERE p.as_transaction_id IS NOT NULL AND (
   EXISTS(SELECT 1 FROM public.mcp_consent_assertion_replays r WHERE r.intent_id=p.id OR r.proposed_grant_id=p.proposed_grant_id)
   OR EXISTS(SELECT 1 FROM public.mcp_grants g WHERE g.id=p.proposed_grant_id)
   OR EXISTS(SELECT 1 FROM public.mcp_grant_epochs e WHERE e.grant_id=p.proposed_grant_id))) THEN
   RAISE EXCEPTION 'inconsistent disabled MCP bound redemption history' USING ERRCODE='23514';
 END IF;
END;
$$;
ALTER TABLE mcp_consent_assertion_replays
 ADD COLUMN as_transaction_id UUID UNIQUE,
 ADD COLUMN as_review_id UUID UNIQUE,
 ADD CONSTRAINT mcp_replay_bound_provenance_pair CHECK ((as_transaction_id IS NULL AND as_review_id IS NULL) OR
   (as_transaction_id IS NOT NULL AND as_review_id IS NOT NULL AND as_transaction_id<>'00000000-0000-0000-0000-000000000000'::uuid AND as_review_id<>'00000000-0000-0000-0000-000000000000'::uuid)),
 ADD CONSTRAINT mcp_replay_bound_redemption_disabled CHECK(as_transaction_id IS NULL AND as_review_id IS NULL);

-- Do not reinterpret a retained bound pending as an ordinary replay. The
-- existing bound terminal prohibition remains independently authoritative.
CREATE FUNCTION mcp_replay_unbound_pending_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.mcp_pending_consents p WHERE (p.id=NEW.intent_id OR p.proposed_grant_id=NEW.proposed_grant_id)
   AND (p.as_transaction_id IS NOT NULL OR p.as_review_id IS NOT NULL)) THEN
   RAISE EXCEPTION 'MCP bound replay storage disabled' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_replay_unbound_pending_guard() FROM PUBLIC;
CREATE TRIGGER mcp_replay_unbound_pending_before_insert BEFORE INSERT ON mcp_consent_assertion_replays
 FOR EACH ROW EXECUTE FUNCTION mcp_replay_unbound_pending_guard();

-- Existing ordinary renewal helper remains ordinary-only at the DB boundary.
CREATE OR REPLACE FUNCTION mcp_insert_renewal_grant(intent UUID,replay BYTEA,redemption_time TIMESTAMPTZ)
RETURNS TABLE(grant_version BIGINT,grant_created_at TIMESTAMPTZ,grant_expires_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE
    owner_id UUID;
BEGIN
    SELECT i.owner_user_id INTO owner_id FROM public.mcp_pending_consents i WHERE i.id=intent AND i.prior_grant_id IS NOT NULL AND i.as_transaction_id IS NULL AND i.as_review_id IS NULL;
    IF NOT FOUND OR octet_length(replay) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'MCP renewal storage denied' USING ERRCODE='23514';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('auth.sessions:' || owner_id::text,0));
    RETURN QUERY
        INSERT INTO public.mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,scope,room_ids,expires_at,created_at,epoch)
        SELECT i.proposed_grant_id,i.owner_user_id,i.agent_user_id,i.principal_link_id,i.owner_credential_version,i.agent_credential_version,
               i.scope,i.room_ids,i.grant_expires_at,redemption_time,i.prior_epoch+1
        FROM public.mcp_pending_consents i
        JOIN public.mcp_consent_assertion_replays r ON r.intent_id=i.id AND r.proposed_grant_id=i.proposed_grant_id
        WHERE i.id=intent AND i.owner_user_id=owner_id AND i.prior_grant_id IS NOT NULL
        AND i.as_transaction_id IS NULL AND i.as_review_id IS NULL
        AND r.as_transaction_id IS NULL AND r.as_review_id IS NULL
        AND i.cancelled_at IS NULL AND i.redeemed_at IS NULL AND i.expires_at>clock_timestamp()
        AND r.digest=replay AND r.redeemed_at=redemption_time AND r.assertion_expires_at>clock_timestamp()
        RETURNING mcp_grants.version,mcp_grants.created_at,mcp_grants.expires_at;
END;
$$;
REVOKE ALL ON FUNCTION mcp_insert_renewal_grant(UUID,BYTEA,TIMESTAMPTZ) FROM PUBLIC;
