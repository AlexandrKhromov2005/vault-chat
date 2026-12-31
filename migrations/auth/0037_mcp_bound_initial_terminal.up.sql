-- Internal initial-only storage; Auth Go verifies signed bound evidence.
-- The public proof admission Handler remains nonauthorizing and unregistered.
LOCK TABLE mcp_pending_consents,mcp_grants,mcp_grant_epochs,mcp_consent_assertion_replays IN SHARE ROW EXCLUSIVE MODE;
ALTER TABLE mcp_consent_assertion_replays DROP CONSTRAINT mcp_replay_bound_redemption_disabled;
CREATE OR REPLACE FUNCTION mcp_as_bound_pending_before_write() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE matched UUID; review_expires TIMESTAMPTZ; proof_verified TIMESTAMPTZ; at_time TIMESTAMPTZ;
BEGIN
    IF TG_OP='UPDATE' THEN
        IF NEW.as_transaction_id IS DISTINCT FROM OLD.as_transaction_id OR NEW.as_review_id IS DISTINCT FROM OLD.as_review_id
           OR (OLD.as_transaction_id IS NOT NULL AND (NEW.cancelled_at IS DISTINCT FROM OLD.cancelled_at AND OLD.expires_at>clock_timestamp()))
           OR (OLD.as_transaction_id IS NOT NULL AND NEW.redeemed_at IS NOT NULL AND NOT (
              OLD.redeemed_at IS NULL AND OLD.cancelled_at IS NULL AND NEW.cancelled_at IS NULL AND OLD.prior_grant_id IS NULL
              AND EXISTS(SELECT 1 FROM public.mcp_consent_assertion_replays replay JOIN public.mcp_as_transactions a ON a.id=replay.as_transaction_id
               JOIN public.mcp_owner_reviews r ON r.id=replay.as_review_id AND r.as_transaction_id=a.id
               WHERE replay.digest=NEW.assertion_replay_digest AND replay.intent_id=OLD.id AND replay.proposed_grant_id=OLD.proposed_grant_id
               AND replay.as_transaction_id=OLD.as_transaction_id AND replay.as_review_id=OLD.as_review_id AND replay.redeemed_at=NEW.redeemed_at
               AND a.bound_pending_intent_id=OLD.id AND r.bound_pending_intent_id=OLD.id AND a.reserved_review_id=r.id AND a.expires_at>clock_timestamp()
               AND OLD.expires_at>clock_timestamp() AND replay.assertion_expires_at>clock_timestamp()))) THEN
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
 IF NEW.as_transaction_id IS NOT NULL OR NEW.as_review_id IS NOT NULL THEN
  IF NOT EXISTS(SELECT 1 FROM public.mcp_as_transactions a
   JOIN public.mcp_pending_consents p ON p.id=a.bound_pending_intent_id
   JOIN public.mcp_principal_links l ON l.id=p.principal_link_id
   CROSS JOIN LATERAL public.mcp_as_proof_context(a.handle_digest,l.issuer,l.resource_uri) current
   WHERE a.id=NEW.as_transaction_id AND a.reserved_review_id=NEW.as_review_id AND p.as_review_id=NEW.as_review_id
   AND current.transaction_id=a.id AND current.intent_id=NEW.intent_id AND current.proposed_grant_id=NEW.proposed_grant_id AND current.prior_grant_id IS NULL
   AND NEW.redeemed_at>=current.pending_created_at AND NEW.redeemed_at<=clock_timestamp() AND NEW.assertion_expires_at<=current.pending_expires_at AND NEW.assertion_expires_at>clock_timestamp()) THEN
   RAISE EXCEPTION 'MCP bound replay storage denied' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF EXISTS(SELECT 1 FROM public.mcp_pending_consents p WHERE (p.id=NEW.intent_id OR p.proposed_grant_id=NEW.proposed_grant_id)
   AND (p.as_transaction_id IS NOT NULL OR p.as_review_id IS NOT NULL)) THEN
   RAISE EXCEPTION 'MCP bound replay storage disabled' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_replay_unbound_pending_guard() FROM PUBLIC;

CREATE OR REPLACE FUNCTION mcp_grant_exact_id_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.mcp_storage_id_admission(NULL,NEW.id);
 IF EXISTS(SELECT 1 FROM public.mcp_pending_consents p WHERE p.proposed_grant_id=NEW.id AND (p.as_transaction_id IS NOT NULL OR p.as_review_id IS NOT NULL)) THEN
  IF NOT EXISTS(SELECT 1 FROM public.mcp_pending_consents p JOIN public.mcp_consent_assertion_replays replay ON replay.intent_id=p.id AND replay.proposed_grant_id=p.proposed_grant_id AND replay.as_transaction_id=p.as_transaction_id AND replay.as_review_id=p.as_review_id
      JOIN public.mcp_as_transactions a ON a.id=p.as_transaction_id JOIN public.mcp_principal_links l ON l.id=p.principal_link_id
      CROSS JOIN LATERAL public.mcp_as_proof_context(a.handle_digest,l.issuer,l.resource_uri) current
      WHERE p.proposed_grant_id=NEW.id AND p.prior_grant_id IS NULL AND current.intent_id=p.id AND current.transaction_id=a.id AND current.proposed_grant_id=NEW.id
       AND NEW.owner_user_id=p.owner_user_id AND NEW.agent_user_id=p.agent_user_id AND NEW.principal_link_id=p.principal_link_id AND NEW.owner_credential_version=p.owner_credential_version AND NEW.agent_credential_version=p.agent_credential_version
       AND NEW.scope=p.scope AND NEW.room_ids=p.room_ids AND NEW.expires_at=p.grant_expires_at AND NEW.created_at=replay.redeemed_at AND NEW.epoch=1 AND NEW.version=1 AND NEW.revoked_at IS NULL AND replay.assertion_expires_at>clock_timestamp()) THEN
   RAISE EXCEPTION 'MCP bound grant storage disabled' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_grant_exact_id_guard() FROM PUBLIC;

-- A bound replay is permanent; only an exact initial terminal tuple can commit.
CREATE FUNCTION mcp_bound_initial_final_valid(p_replay BYTEA) RETURNS BOOLEAN
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
SELECT EXISTS(SELECT 1 FROM public.mcp_consent_assertion_replays replay
 JOIN public.mcp_pending_consents p ON p.id=replay.intent_id AND p.proposed_grant_id=replay.proposed_grant_id AND p.as_transaction_id=replay.as_transaction_id AND p.as_review_id=replay.as_review_id
 JOIN public.mcp_as_transactions a ON a.id=p.as_transaction_id AND a.reserved_review_id=p.as_review_id AND a.bound_pending_intent_id=p.id
 JOIN public.mcp_owner_reviews r ON r.id=p.as_review_id AND r.as_transaction_id=a.id AND r.bound_pending_intent_id=p.id
 JOIN public.mcp_grants g ON g.id=p.proposed_grant_id AND g.owner_user_id=p.owner_user_id AND g.agent_user_id=p.agent_user_id AND g.principal_link_id=p.principal_link_id AND g.owner_credential_version=p.owner_credential_version AND g.agent_credential_version=p.agent_credential_version AND g.scope=p.scope AND g.room_ids=p.room_ids AND g.expires_at=p.grant_expires_at AND g.created_at=p.redeemed_at
 JOIN public.mcp_grant_epochs epochs ON epochs.grant_id=g.id AND epochs.owner_user_id=g.owner_user_id AND epochs.agent_user_id=g.agent_user_id AND epochs.epoch=1
 JOIN public.mcp_agent_principal_history h ON h.agent_user_id=p.agent_user_id AND h.owner_user_id=p.owner_user_id AND h.first_grant_id=g.id
 JOIN public.mcp_principal_links l ON l.id=p.principal_link_id AND l.owner_user_id=p.owner_user_id
 JOIN public.users u ON u.id=p.owner_user_id AND u.account_kind='human'
 JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=p.agent_user_id AND owned.owner_user_id=p.owner_user_id
 JOIN public.users agent ON agent.id=p.agent_user_id AND agent.account_kind='mcp_agent'
 CROSS JOIN ts
 WHERE replay.digest=p_replay AND replay.as_transaction_id IS NOT NULL AND replay.as_review_id IS NOT NULL
 AND p.prior_grant_id IS NULL AND p.prior_epoch IS NULL AND p.prior_grant_version IS NULL AND p.cancelled_at IS NULL AND p.redeemed_at=replay.redeemed_at AND p.assertion_replay_digest=replay.digest
 AND p.created_at<=p.redeemed_at AND p.redeemed_at<=ts.now AND p.redeemed_at<p.expires_at AND replay.assertion_expires_at<=p.expires_at AND replay.assertion_expires_at>ts.now AND p.expires_at>ts.now AND p.grant_expires_at>ts.now
 AND a.expires_at>ts.now AND p.expires_at<=a.expires_at AND r.retain_until>ts.now AND r.cancelled_at IS NULL
 AND a.owner_user_id=p.owner_user_id AND a.principal_link_id=p.principal_link_id AND a.owner_credential_version=p.owner_credential_version AND a.scope=p.scope AND p.scope='mcp:read'
 AND r.owner_user_id=p.owner_user_id AND r.agent_user_id=p.agent_user_id AND r.principal_link_id=p.principal_link_id AND r.session_family_id=p.session_family_id AND r.owner_credential_version=p.owner_credential_version AND r.agent_credential_version=p.agent_credential_version AND r.scope=p.scope AND r.room_ids=p.room_ids AND r.grant_expires_at=p.grant_expires_at AND r.prior_grant_id IS NULL AND r.prior_epoch IS NULL AND r.prior_grant_version IS NULL
 AND a.bound_claimed_at IS NOT NULL AND a.bound_password_verified_at=p.owner_password_verified_at AND a.bound_password_confirmed_at<=p.created_at AND p.owner_confirmed_at=p.created_at AND p.owner_confirmation_method='vault-current-password-v1'
 AND l.revoked_at IS NULL AND l.owner_credential_version=p.owner_credential_version AND u.email_verified_at IS NOT NULL AND u.credential_version=p.owner_credential_version AND owned.revoked_at IS NULL AND agent.credential_version=p.agent_credential_version
 AND a.principal_digest=public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri) AND h.principal_digest=a.principal_digest
 AND g.epoch=1 AND g.version=1 AND g.revoked_at IS NULL
 AND EXISTS(SELECT 1 FROM public.sessions s WHERE s.user_id=p.owner_user_id AND s.family_id=p.session_family_id AND s.credential_version=p.owner_credential_version AND s.revoked_at IS NULL AND s.expires_at>ts.now)
 AND NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.user_id=p.owner_user_id AND d.enrolled_session_id=p.session_family_id AND d.revoked_at IS NOT NULL))
$$;
REVOKE ALL ON FUNCTION mcp_bound_initial_final_valid(BYTEA) FROM PUBLIC;
CREATE FUNCTION mcp_bound_initial_complete_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.mcp_bound_initial_final_valid(NEW.digest) THEN
  RAISE EXCEPTION 'MCP bound initial terminal incomplete' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_bound_initial_complete_guard() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER mcp_bound_initial_terminal_at_commit AFTER INSERT ON mcp_consent_assertion_replays
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN(NEW.as_transaction_id IS NOT NULL)
 EXECUTE FUNCTION mcp_bound_initial_complete_guard();

-- Runtime calls this only after verification against its own current locked
-- snapshot. The database derives every grant field from that snapshot and
-- independently enforces the complete all-or-nothing relation. It does not
-- pretend to verify AS cryptography; the Auth runtime identity is trusted.
CREATE FUNCTION mcp_commit_bound_initial(p_handle BYTEA,p_issuer TEXT,p_resource TEXT,p_transaction UUID,p_review UUID,p_intent UUID,p_grant UUID,p_nonce BYTEA,p_replay BYTEA,p_issued TIMESTAMPTZ,p_expiry TIMESTAMPTZ)
RETURNS TABLE(grant_id UUID,grant_version BIGINT,grant_created_at TIMESTAMPTZ,grant_expires_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE s RECORD; at_time TIMESTAMPTZ; stored RECORD;
BEGIN
 IF octet_length(p_handle) IS DISTINCT FROM 32 OR octet_length(p_nonce) IS DISTINCT FROM 32 OR octet_length(p_replay) IS DISTINCT FROM 32 OR p_issued IS NULL OR p_expiry IS NULL OR p_issued<>date_trunc('second',p_issued) OR p_expiry<>date_trunc('second',p_expiry) THEN
  RAISE EXCEPTION 'MCP bound initial storage denied' USING ERRCODE='23514';
 END IF;
 SELECT * INTO s FROM public.mcp_as_bound_expected(p_handle,p_issuer,p_resource,true);
 IF NOT FOUND OR s.transaction_id IS DISTINCT FROM p_transaction OR s.review_id IS DISTINCT FROM p_review OR s.intent_id IS DISTINCT FROM p_intent OR s.proposed_grant_id IS DISTINCT FROM p_grant OR s.nonce_digest IS DISTINCT FROM p_nonce OR s.prior_grant_id IS NOT NULL OR s.prior_epoch IS NOT NULL OR s.prior_version IS NOT NULL THEN
  RAISE EXCEPTION 'MCP bound initial storage denied' USING ERRCODE='23514';
 END IF;
 PERFORM public.mcp_storage_id_admission(s.intent_id,s.proposed_grant_id);
 at_time:=clock_timestamp();
 IF p_issued<s.pending_created_at OR p_issued>at_time OR p_expiry<=at_time OR p_expiry<=p_issued OR p_expiry-p_issued>interval '5 minutes' OR p_expiry>s.pending_expires_at OR s.session_expiry<=at_time OR s.as_expiry<=at_time OR s.grant_expires_at<=at_time THEN
  RAISE EXCEPTION 'MCP bound initial expiry denied' USING ERRCODE='23514';
 END IF;
 INSERT INTO public.mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at,as_transaction_id,as_review_id)
 VALUES(p_replay,s.intent_id,s.proposed_grant_id,at_time,p_expiry,s.transaction_id,s.review_id);
 INSERT INTO public.mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,scope,room_ids,expires_at,created_at)
 VALUES(s.proposed_grant_id,s.owner_id,s.agent_id,s.link_id,s.owner_cv,s.agent_cv,s.scope,s.room_ids,s.grant_expires_at,at_time)
 RETURNING mcp_grants.id,mcp_grants.version,mcp_grants.created_at,mcp_grants.expires_at INTO stored;
 UPDATE public.mcp_pending_consents SET redeemed_at=at_time,assertion_replay_digest=p_replay
 WHERE id=s.intent_id AND as_transaction_id=s.transaction_id AND as_review_id=s.review_id AND redeemed_at IS NULL AND cancelled_at IS NULL;
 IF NOT FOUND OR NOT public.mcp_bound_initial_final_valid(p_replay) OR stored.id IS DISTINCT FROM s.proposed_grant_id OR stored.version IS DISTINCT FROM 1::bigint OR stored.created_at IS DISTINCT FROM at_time OR stored.expires_at IS DISTINCT FROM s.grant_expires_at THEN
  RAISE EXCEPTION 'MCP bound initial terminal incomplete' USING ERRCODE='23514';
 END IF;
 RETURN QUERY SELECT stored.id,stored.version,stored.created_at,stored.expires_at;
END;
$$;
REVOKE ALL ON FUNCTION mcp_commit_bound_initial(BYTEA,TEXT,TEXT,UUID,UUID,UUID,UUID,BYTEA,BYTEA,TIMESTAMPTZ,TIMESTAMPTZ) FROM PUBLIC;
