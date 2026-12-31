-- Bound pending is only a nonauthorizing storage contract. Ordinary redemption
-- remains disabled for it independently of the ephemeral AS reservation.
ALTER TABLE mcp_pending_consents ADD COLUMN as_transaction_id UUID UNIQUE, ADD COLUMN as_review_id UUID UNIQUE;
ALTER TABLE mcp_pending_consents ADD CONSTRAINT mcp_pending_as_pair CHECK(
    (as_transaction_id IS NULL AND as_review_id IS NULL) OR
    (as_transaction_id IS NOT NULL AND as_review_id IS NOT NULL AND as_transaction_id<>'00000000-0000-0000-0000-000000000000'::uuid AND as_review_id<>'00000000-0000-0000-0000-000000000000'::uuid));
ALTER TABLE mcp_as_transactions ADD COLUMN bound_pending_intent_id UUID UNIQUE CHECK(bound_pending_intent_id IS NULL OR (bound_pending_intent_id<>'00000000-0000-0000-0000-000000000000'::uuid AND bound_password_confirmed_at IS NOT NULL));
ALTER TABLE mcp_owner_reviews ADD COLUMN bound_pending_intent_id UUID UNIQUE CHECK(bound_pending_intent_id IS NULL OR (bound_pending_intent_id<>'00000000-0000-0000-0000-000000000000'::uuid AND as_transaction_id IS NOT NULL AND claimed_at IS NULL AND cancelled_at IS NULL AND pending_intent_id IS NULL));
-- Bound result is terminal for review capacity, but not a grant. Do not
-- let the ordinary unfinished-review index or expiry cancellation retain it.
DROP INDEX mcp_owner_review_agent_idx;
CREATE UNIQUE INDEX mcp_owner_review_agent_idx ON mcp_owner_reviews(agent_user_id)
    WHERE cancelled_at IS NULL AND pending_intent_id IS NULL AND bound_pending_intent_id IS NULL;

CREATE OR REPLACE FUNCTION mcp_as_start_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_OP='UPDATE' AND OLD.reserved_review_id IS NULL AND NEW.reserved_review_id IS NOT NULL
       AND OLD.expires_at>clock_timestamp() AND (to_jsonb(OLD)-'reserved_review_id')=(to_jsonb(NEW)-'reserved_review_id') THEN RETURN NEW; END IF;
    IF TG_OP='UPDATE' AND OLD.reserved_review_id IS NOT NULL AND OLD.bound_claimed_at IS NULL AND NEW.bound_claimed_at IS NOT NULL
       AND OLD.expires_at>clock_timestamp() AND NEW.bound_claimed_at<OLD.expires_at
       AND (to_jsonb(OLD)-'bound_claimed_at')=(to_jsonb(NEW)-'bound_claimed_at') THEN RETURN NEW; END IF;
    IF TG_OP='UPDATE' AND OLD.bound_claimed_at IS NOT NULL AND OLD.bound_password_verified_at IS NULL AND OLD.bound_password_confirmed_at IS NULL
       AND NEW.bound_password_verified_at IS NOT NULL AND NEW.bound_password_confirmed_at IS NOT NULL AND OLD.expires_at>clock_timestamp()
       AND (to_jsonb(OLD)-'bound_password_verified_at'-'bound_password_confirmed_at')=(to_jsonb(NEW)-'bound_password_verified_at'-'bound_password_confirmed_at') THEN RETURN NEW; END IF;
    IF TG_OP='UPDATE' AND OLD.bound_password_confirmed_at IS NOT NULL AND OLD.bound_pending_intent_id IS NULL AND NEW.bound_pending_intent_id IS NOT NULL
       AND OLD.expires_at>clock_timestamp() AND clock_timestamp()<OLD.bound_password_verified_at+interval '30 seconds'
       AND (to_jsonb(OLD)-'bound_pending_intent_id')=(to_jsonb(NEW)-'bound_pending_intent_id') THEN RETURN NEW; END IF;
    IF TG_OP='DELETE' AND (OLD.expires_at<=clock_timestamp() OR NOT EXISTS(
        SELECT 1 FROM public.mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id
    )) THEN RETURN OLD; END IF;
    RAISE EXCEPTION 'MCP AS start immutable' USING ERRCODE='23514';
END;
$$;
CREATE OR REPLACE FUNCTION mcp_owner_review_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        IF OLD.claimed_at IS NULL AND OLD.cancelled_at IS NULL AND OLD.pending_intent_id IS NULL
           AND NEW.claimed_at IS NOT NULL AND NEW.cancelled_at IS NULL AND NEW.pending_intent_id IS NULL
           AND NEW.claimed_at<OLD.expires_at
           AND (to_jsonb(OLD)-'claimed_at')=(to_jsonb(NEW)-'claimed_at') THEN
            RETURN NEW;
        ELSIF OLD.cancelled_at IS NULL AND OLD.pending_intent_id IS NULL AND OLD.bound_pending_intent_id IS NULL AND NEW.cancelled_at IS NOT NULL
           AND (to_jsonb(OLD)-'cancelled_at')=(to_jsonb(NEW)-'cancelled_at') THEN
            RETURN NEW;
        ELSIF OLD.claimed_at IS NOT NULL AND OLD.cancelled_at IS NULL AND OLD.pending_intent_id IS NULL
           AND NEW.pending_intent_id IS NOT NULL AND OLD.expires_at>clock_timestamp()
           AND (to_jsonb(OLD)-'pending_intent_id')=(to_jsonb(NEW)-'pending_intent_id')
           AND EXISTS (
               SELECT 1 FROM public.mcp_pending_consents p WHERE p.id=NEW.pending_intent_id
               AND p.owner_user_id=OLD.owner_user_id AND p.agent_user_id=OLD.agent_user_id AND p.principal_link_id=OLD.principal_link_id
               AND p.session_family_id=OLD.session_family_id AND p.owner_credential_version=OLD.owner_credential_version
               AND p.agent_credential_version=OLD.agent_credential_version AND p.scope=OLD.scope AND p.room_ids=OLD.room_ids
               AND p.grant_expires_at=OLD.grant_expires_at
               AND p.prior_grant_id IS NOT DISTINCT FROM OLD.prior_grant_id
               AND p.prior_epoch IS NOT DISTINCT FROM OLD.prior_epoch
               AND p.prior_grant_version IS NOT DISTINCT FROM OLD.prior_grant_version
               AND p.owner_confirmation_method='vault-current-password-v1' AND p.owner_password_verified_at>=OLD.claimed_at
               AND p.owner_confirmed_at<OLD.expires_at AND p.cancelled_at IS NULL AND p.redeemed_at IS NULL
           ) THEN
            RETURN NEW;
        ELSIF OLD.as_transaction_id IS NOT NULL AND OLD.bound_pending_intent_id IS NULL AND NEW.bound_pending_intent_id IS NOT NULL
           AND OLD.cancelled_at IS NULL AND OLD.pending_intent_id IS NULL AND OLD.claimed_at IS NULL AND OLD.expires_at>clock_timestamp()
           AND (to_jsonb(OLD)-'bound_pending_intent_id')=(to_jsonb(NEW)-'bound_pending_intent_id')
           AND EXISTS(SELECT 1 FROM public.mcp_pending_consents p WHERE p.id=NEW.bound_pending_intent_id AND p.as_transaction_id=OLD.as_transaction_id AND p.as_review_id=OLD.id)
           THEN RETURN NEW;
        END IF;
    ELSIF TG_OP='DELETE' THEN
        IF OLD.retain_until<=clock_timestamp() OR NOT EXISTS (
            SELECT 1 FROM public.mcp_agent_accounts WHERE agent_user_id=OLD.agent_user_id AND owner_user_id=OLD.owner_user_id
        ) OR NOT EXISTS (
            SELECT 1 FROM public.mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id
        ) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'MCP owner review is immutable' USING ERRCODE='23514';
END;
$$;
CREATE OR REPLACE FUNCTION mcp_as_bound_review_status(p_review UUID,p_owner UUID,p_session UUID,p_family UUID,p_cv BIGINT,p_origin TEXT)
RETURNS TEXT LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
SELECT CASE
    WHEN r.bound_pending_intent_id IS NOT NULL THEN CASE
      WHEN p.id IS NULL OR p.expires_at<=ts.now THEN 'expired'
      WHEN p.cancelled_at IS NOT NULL THEN 'cancelled'
      ELSE 'pending' END
    WHEN r.cancelled_at IS NOT NULL THEN 'cancelled'
    WHEN r.expires_at<=ts.now OR a.id IS NULL OR a.expires_at<=ts.now THEN 'expired'
    WHEN a.bound_password_verified_at IS NOT NULL AND ts.now>=a.bound_password_verified_at+interval '30 seconds' THEN 'expired'
    WHEN a.bound_password_verified_at IS NOT NULL AND a.bound_password_confirmed_at IS NOT NULL THEN 'password_verified'
    WHEN a.bound_claimed_at IS NOT NULL THEN 'claimed'
    ELSE 'ready' END
FROM public.mcp_owner_reviews r
JOIN public.mcp_principal_links l ON l.id=r.principal_link_id AND l.owner_user_id=r.owner_user_id
JOIN public.users u ON u.id=r.owner_user_id AND u.account_kind='human'
JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=r.agent_user_id AND owned.owner_user_id=r.owner_user_id
JOIN public.users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
LEFT JOIN public.mcp_as_transactions a ON a.id=r.as_transaction_id AND a.reserved_review_id=r.id AND a.owner_user_id=r.owner_user_id
    AND a.principal_link_id=r.principal_link_id AND a.owner_credential_version=r.owner_credential_version AND a.scope=r.scope
    AND a.principal_digest=public.mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
LEFT JOIN public.mcp_pending_consents p ON p.id=r.bound_pending_intent_id AND p.as_transaction_id=r.as_transaction_id AND p.as_review_id=r.id AND p.owner_user_id=r.owner_user_id AND p.redeemed_at IS NULL
CROSS JOIN ts
WHERE r.id=p_review AND r.as_transaction_id IS NOT NULL AND r.owner_user_id=p_owner AND r.session_family_id=p_family AND r.owner_credential_version=p_cv AND r.origin=p_origin
  AND owned.revoked_at IS NULL AND agent.credential_version=r.agent_credential_version
  AND r.retain_until>ts.now AND u.email_verified_at IS NOT NULL AND u.credential_version=p_cv AND l.revoked_at IS NULL AND l.owner_credential_version=p_cv
  AND EXISTS(SELECT 1 FROM public.sessions original JOIN public.sessions current ON current.family_id=original.family_id AND current.user_id=original.user_id
       WHERE original.id=p_session AND original.user_id=p_owner AND original.family_id=p_family AND original.credential_version=p_cv
         AND current.credential_version=p_cv AND current.revoked_at IS NULL AND current.expires_at>ts.now)
$$;

-- The runtime's bound INSERT must be exact current owner password evidence,
-- not a generic pending marker. Acquire the owner and existing global pending
-- capacity locks before allocating a row. Both marker updates are atomic;
-- the deferred guard below additionally catches skipped INSERTs on conflict.
CREATE FUNCTION mcp_as_bound_pending_before_write() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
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
CREATE TRIGGER mcp_as_bound_pending_before BEFORE INSERT OR UPDATE ON mcp_pending_consents FOR EACH ROW EXECUTE FUNCTION mcp_as_bound_pending_before_write();

CREATE FUNCTION mcp_as_bound_pending_after_insert() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NEW.as_transaction_id IS NULL THEN RETURN NEW; END IF;
    UPDATE public.mcp_owner_reviews SET bound_pending_intent_id=NEW.id WHERE id=NEW.as_review_id AND as_transaction_id=NEW.as_transaction_id AND bound_pending_intent_id IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'MCP AS bound pending review link denied' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_as_bound_pending_after_insert() FROM PUBLIC;
CREATE TRIGGER mcp_as_bound_pending_after AFTER INSERT ON mcp_pending_consents FOR EACH ROW EXECUTE FUNCTION mcp_as_bound_pending_after_insert();

CREATE FUNCTION mcp_as_bound_pending_complete_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM public.mcp_as_transactions a JOIN public.mcp_owner_reviews r ON r.id=a.reserved_review_id AND r.as_transaction_id=a.id AND r.bound_pending_intent_id=a.bound_pending_intent_id
       JOIN public.mcp_pending_consents p ON p.id=a.bound_pending_intent_id AND p.as_transaction_id=a.id AND p.as_review_id=r.id
       JOIN public.mcp_principal_links l ON l.id=p.principal_link_id AND l.owner_user_id=p.owner_user_id
       JOIN public.users u ON u.id=p.owner_user_id AND u.account_kind='human'
       JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=p.agent_user_id AND owned.owner_user_id=p.owner_user_id
       JOIN public.users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
       WHERE a.id=NEW.id AND a.bound_pending_intent_id=NEW.bound_pending_intent_id AND a.expires_at>clock_timestamp()
         AND r.cancelled_at IS NULL AND r.expires_at>clock_timestamp() AND p.cancelled_at IS NULL AND p.redeemed_at IS NULL AND p.expires_at>clock_timestamp()
         AND clock_timestamp()<a.bound_password_verified_at+interval '30 seconds'
         AND p.owner_user_id=a.owner_user_id AND p.principal_link_id=a.principal_link_id AND p.owner_credential_version=a.owner_credential_version
         AND u.email_verified_at IS NOT NULL AND u.credential_version=p.owner_credential_version AND l.revoked_at IS NULL AND l.owner_credential_version=p.owner_credential_version
         AND owned.revoked_at IS NULL AND agent.credential_version=p.agent_credential_version
         AND EXISTS(SELECT 1 FROM public.sessions current WHERE current.user_id=p.owner_user_id AND current.family_id=p.session_family_id AND current.credential_version=p.owner_credential_version AND current.revoked_at IS NULL AND current.expires_at>=p.expires_at AND current.expires_at>clock_timestamp())
         AND NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.user_id=p.owner_user_id AND d.enrolled_session_id=p.session_family_id AND d.revoked_at IS NOT NULL)
         AND ((p.prior_grant_id IS NULL AND NOT EXISTS(SELECT 1 FROM public.mcp_grants g WHERE g.agent_user_id=p.agent_user_id)
              AND NOT EXISTS(SELECT 1 FROM public.mcp_agent_principal_history h WHERE h.agent_user_id=p.agent_user_id))
           OR (p.prior_grant_id IS NOT NULL AND EXISTS(SELECT 1 FROM public.mcp_grants g JOIN public.mcp_grant_epochs e ON e.grant_id=g.id AND e.owner_user_id=g.owner_user_id AND e.agent_user_id=g.agent_user_id
               WHERE g.id=p.prior_grant_id AND g.owner_user_id=p.owner_user_id AND g.agent_user_id=p.agent_user_id AND e.epoch=p.prior_epoch AND g.version=p.prior_grant_version
                 AND (g.revoked_at IS NOT NULL OR g.expires_at<=clock_timestamp())
                 AND NOT EXISTS(SELECT 1 FROM public.mcp_grant_epochs later WHERE later.agent_user_id=g.agent_user_id AND later.epoch>e.epoch)
                 AND NOT EXISTS(SELECT 1 FROM public.mcp_grants other WHERE other.agent_user_id=g.agent_user_id AND other.id<>g.id AND other.revoked_at IS NULL))))) THEN
        RAISE EXCEPTION 'MCP AS bound pending incomplete' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_as_bound_pending_complete_guard() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER mcp_as_bound_pending_complete AFTER UPDATE ON mcp_as_transactions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
WHEN (OLD.bound_pending_intent_id IS NULL AND NEW.bound_pending_intent_id IS NOT NULL) EXECUTE FUNCTION mcp_as_bound_pending_complete_guard();
