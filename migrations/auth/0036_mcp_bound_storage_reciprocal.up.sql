-- While bound redemption is disabled, independently protect exact bound
-- pending intent/proposed-grant IDs against ordinary storage concurrency.
-- No additional grant writer or terminal permission is introduced.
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

-- Existing Auth uses READ COMMITTED; a stale higher-isolation transaction
-- cannot safely re-read independently committed cross-table state. New
-- keys are held to transaction end; contention fails closed without waits
-- or retries. Grant-only admission has no intent ID and takes only its key.
CREATE FUNCTION mcp_storage_id_admission(p_intent UUID,p_grant UUID) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_grant IS NULL OR p_grant='00000000-0000-0000-0000-000000000000'::uuid OR (p_intent IS NOT NULL AND p_intent='00000000-0000-0000-0000-000000000000'::uuid) THEN
  RAISE EXCEPTION 'MCP storage isolation or identity denied' USING ERRCODE='23514';
 END IF;
 IF p_intent IS NOT NULL THEN
  IF NOT pg_try_advisory_xact_lock(hashtextextended('auth.mcp.intent:'||p_intent::text,0)) THEN
   RAISE EXCEPTION 'MCP storage ID busy' USING ERRCODE='23514';
  END IF;
 END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('auth.mcp.grant:'||p_grant::text,0)) THEN
  RAISE EXCEPTION 'MCP storage ID busy' USING ERRCODE='23514';
 END IF;
END;
$$;
REVOKE ALL ON FUNCTION mcp_storage_id_admission(UUID,UUID) FROM PUBLIC;

CREATE OR REPLACE FUNCTION mcp_as_bound_pending_before_write() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE matched UUID; review_expires TIMESTAMPTZ; proof_verified TIMESTAMPTZ; at_time TIMESTAMPTZ;
BEGIN
    IF TG_OP='UPDATE' THEN
        IF NEW.as_transaction_id IS DISTINCT FROM OLD.as_transaction_id OR NEW.as_review_id IS DISTINCT FROM OLD.as_review_id
           OR (OLD.as_transaction_id IS NOT NULL AND (NEW.redeemed_at IS NOT NULL OR (NEW.cancelled_at IS DISTINCT FROM OLD.cancelled_at AND OLD.expires_at>clock_timestamp()))) THEN
            RAISE EXCEPTION 'MCP AS bound pending terminal disabled' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.as_transaction_id IS NULL AND NEW.as_review_id IS NULL THEN RETURN NEW; END IF;
    IF NEW.as_transaction_id IS NULL OR NEW.as_review_id IS NULL OR NEW.cancelled_at IS NOT NULL OR NEW.redeemed_at IS NOT NULL OR NEW.assertion_replay_digest IS NOT NULL THEN
        RAISE EXCEPTION 'MCP AS bound pending denied' USING ERRCODE='23514';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('auth.sessions:'||NEW.owner_user_id::text,0));
    PERFORM pg_advisory_xact_lock(hashtextextended('auth.mcp.pending-consents',0));
    PERFORM public.mcp_storage_id_admission(NEW.id,NEW.proposed_grant_id);
    IF EXISTS(SELECT 1 FROM public.mcp_consent_assertion_replays r WHERE r.intent_id=NEW.id OR r.proposed_grant_id=NEW.proposed_grant_id)
       OR EXISTS(SELECT 1 FROM public.mcp_grant_epochs g WHERE g.grant_id=NEW.proposed_grant_id)
       OR EXISTS(SELECT 1 FROM public.mcp_grants g WHERE g.id=NEW.proposed_grant_id) THEN
        RAISE EXCEPTION 'MCP bound pending storage conflict' USING ERRCODE='23514';
    END IF;
    IF (SELECT count(*) FROM public.mcp_pending_consents)>=4096 OR (SELECT count(*) FROM public.mcp_pending_consents p WHERE p.owner_user_id=NEW.owner_user_id AND p.cancelled_at IS NULL AND p.redeemed_at IS NULL AND p.expires_at>clock_timestamp())>=8 THEN
        RAISE EXCEPTION 'MCP AS bound pending capacity denied' USING ERRCODE='23514';
    END IF;
    SELECT a.id,r.expires_at,a.bound_password_verified_at INTO matched,review_expires,proof_verified
    FROM public.mcp_owner_reviews r JOIN public.mcp_as_transactions a ON a.id=r.as_transaction_id AND a.reserved_review_id=r.id
    JOIN public.mcp_principal_links l ON l.id=r.principal_link_id AND l.owner_user_id=r.owner_user_id
    JOIN public.users u ON u.id=r.owner_user_id AND u.account_kind='human'
    JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=r.agent_user_id AND owned.owner_user_id=r.owner_user_id
    JOIN public.users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
    WHERE r.id=NEW.as_review_id AND a.id=NEW.as_transaction_id AND r.owner_user_id=NEW.owner_user_id AND r.agent_user_id=NEW.agent_user_id AND r.principal_link_id=NEW.principal_link_id
      AND r.session_family_id=NEW.session_family_id AND r.owner_credential_version=NEW.owner_credential_version AND r.agent_credential_version=NEW.agent_credential_version
      AND r.scope=NEW.scope AND r.room_ids=NEW.room_ids AND r.grant_expires_at=NEW.grant_expires_at
      AND r.prior_grant_id IS NOT DISTINCT FROM NEW.prior_grant_id AND r.prior_epoch IS NOT DISTINCT FROM NEW.prior_epoch AND r.prior_grant_version IS NOT DISTINCT FROM NEW.prior_grant_version
      AND r.claimed_at IS NULL AND r.cancelled_at IS NULL AND r.pending_intent_id IS NULL AND r.bound_pending_intent_id IS NULL AND r.expires_at>clock_timestamp()
      AND a.owner_user_id=r.owner_user_id AND a.principal_link_id=r.principal_link_id AND a.owner_credential_version=r.owner_credential_version AND a.scope=r.scope
      AND a.bound_claimed_at IS NOT NULL AND a.bound_password_verified_at=NEW.owner_password_verified_at AND a.bound_password_confirmed_at IS NOT NULL AND a.bound_pending_intent_id IS NULL
      AND NEW.owner_confirmation_method='vault-current-password-v1' AND NEW.owner_confirmed_at=NEW.created_at AND NEW.created_at>=a.bound_password_confirmed_at
      AND NEW.expires_at<=a.expires_at AND a.expires_at>clock_timestamp()
      AND a.principal_digest=public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
      AND l.revoked_at IS NULL AND l.owner_credential_version=r.owner_credential_version AND u.email_verified_at IS NOT NULL AND u.credential_version=r.owner_credential_version
      AND owned.revoked_at IS NULL AND agent.credential_version=r.agent_credential_version
      AND EXISTS(SELECT 1 FROM public.sessions current WHERE current.user_id=r.owner_user_id AND current.family_id=r.session_family_id AND current.credential_version=r.owner_credential_version AND current.revoked_at IS NULL AND current.expires_at>=NEW.expires_at AND current.expires_at>clock_timestamp())
      AND NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.user_id=r.owner_user_id AND d.enrolled_session_id=r.session_family_id AND d.revoked_at IS NOT NULL)
      AND (r.prior_grant_id IS NOT NULL OR (NOT EXISTS(SELECT 1 FROM public.mcp_grants g WHERE g.agent_user_id=r.agent_user_id)
           AND NOT EXISTS(SELECT 1 FROM public.mcp_agent_principal_history h WHERE h.agent_user_id=r.agent_user_id)))
    FOR UPDATE OF r,a FOR SHARE OF l,u,owned,agent;
    IF NOT FOUND THEN RAISE EXCEPTION 'MCP AS bound pending denied' USING ERRCODE='23514'; END IF;
    at_time:=clock_timestamp();
    IF at_time>=review_expires OR at_time>=NEW.expires_at OR at_time>=proof_verified+interval '30 seconds' OR NEW.created_at>at_time THEN
        RAISE EXCEPTION 'MCP AS bound pending expired' USING ERRCODE='23514';
    END IF;
    UPDATE public.mcp_as_transactions SET bound_pending_intent_id=NEW.id WHERE id=matched AND bound_pending_intent_id IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'MCP AS bound pending denied' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_as_bound_pending_before_write() FROM PUBLIC;

CREATE OR REPLACE FUNCTION mcp_replay_unbound_pending_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.mcp_storage_id_admission(NEW.intent_id,NEW.proposed_grant_id);
 IF EXISTS(SELECT 1 FROM public.mcp_pending_consents p WHERE (p.id=NEW.intent_id OR p.proposed_grant_id=NEW.proposed_grant_id)
   AND (p.as_transaction_id IS NOT NULL OR p.as_review_id IS NOT NULL)) THEN
   RAISE EXCEPTION 'MCP bound replay storage disabled' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_replay_unbound_pending_guard() FROM PUBLIC;

-- Sort before existing mcp_grant_principal_bind/epoch reserve. Never add a
-- blocking owner advisory or row lock here: ordinary Create has row shares
-- before its INSERT trigger. The exact-ID try lock is the only new lock.
CREATE FUNCTION mcp_grant_exact_id_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.mcp_storage_id_admission(NULL,NEW.id);
 IF EXISTS(SELECT 1 FROM public.mcp_pending_consents p WHERE p.proposed_grant_id=NEW.id AND (p.as_transaction_id IS NOT NULL OR p.as_review_id IS NOT NULL)) THEN
  RAISE EXCEPTION 'MCP bound grant storage disabled' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_grant_exact_id_guard() FROM PUBLIC;
CREATE TRIGGER mcp_grant_exact_id_before_insert BEFORE INSERT ON mcp_grants FOR EACH ROW EXECUTE FUNCTION mcp_grant_exact_id_guard();
