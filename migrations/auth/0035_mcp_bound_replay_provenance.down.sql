DO $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.mcp_consent_assertion_replays WHERE as_transaction_id IS NOT NULL OR as_review_id IS NOT NULL) THEN
  RAISE EXCEPTION 'MCP bound replay provenance must remain permanent' USING ERRCODE='23514';
 END IF;
END;
$$;
DROP TRIGGER mcp_replay_unbound_pending_before_insert ON mcp_consent_assertion_replays;
DROP FUNCTION mcp_replay_unbound_pending_guard();
CREATE OR REPLACE FUNCTION mcp_insert_renewal_grant(intent UUID,replay BYTEA,redemption_time TIMESTAMPTZ)
RETURNS TABLE(grant_version BIGINT,grant_created_at TIMESTAMPTZ,grant_expires_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE
    owner_id UUID;
BEGIN
    SELECT i.owner_user_id INTO owner_id FROM public.mcp_pending_consents i WHERE i.id=intent AND i.prior_grant_id IS NOT NULL;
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
        AND i.cancelled_at IS NULL AND i.redeemed_at IS NULL AND i.expires_at>clock_timestamp()
        AND r.digest=replay AND r.redeemed_at=redemption_time AND r.assertion_expires_at>clock_timestamp()
        RETURNING mcp_grants.version,mcp_grants.created_at,mcp_grants.expires_at;
END;
$$;
REVOKE ALL ON FUNCTION mcp_insert_renewal_grant(UUID,BYTEA,TIMESTAMPTZ) FROM PUBLIC;
ALTER TABLE mcp_consent_assertion_replays DROP COLUMN as_transaction_id, DROP COLUMN as_review_id;
