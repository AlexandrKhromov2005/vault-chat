-- The verified renewal transaction, exact epoch reservation and terminal
-- pending proof checks must deploy atomically. Never replace lifetime
-- uniqueness in an earlier migration without these guards.
LOCK TABLE mcp_agent_principal_history,mcp_grant_epochs,mcp_grants,mcp_pending_consents,mcp_consent_assertion_replays IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM mcp_grants g LEFT JOIN mcp_grant_epochs e ON e.grant_id=g.id
        WHERE e.epoch IS DISTINCT FROM 1::bigint OR e.agent_user_id IS DISTINCT FROM g.agent_user_id OR e.owner_user_id IS DISTINCT FROM g.owner_user_id
    ) OR EXISTS (SELECT 1 FROM mcp_grant_epochs WHERE epoch IS NOT NULL AND epoch<>1)
       OR EXISTS (SELECT 1 FROM mcp_pending_consents WHERE prior_grant_id IS NOT NULL AND redeemed_at IS NOT NULL) THEN
        RAISE EXCEPTION 'inconsistent pre-renewal grant history' USING ERRCODE='23514';
    END IF;
END;
$$;

ALTER TABLE mcp_grant_epochs DROP CONSTRAINT mcp_grant_epochs_check;
ALTER TABLE mcp_grant_epochs ADD CONSTRAINT mcp_grant_epochs_shape CHECK (
    (agent_user_id IS NULL AND owner_user_id IS NULL AND epoch IS NULL)
    OR (agent_user_id IS NOT NULL AND owner_user_id IS NOT NULL AND epoch IS NOT NULL AND epoch>=1)
);
ALTER TABLE mcp_grants ADD COLUMN epoch BIGINT NOT NULL DEFAULT 1 CHECK(epoch>=1);
ALTER TABLE mcp_grants ADD CONSTRAINT mcp_grants_exact_epoch_fk FOREIGN KEY(id,agent_user_id,owner_user_id,epoch)
    REFERENCES mcp_grant_epochs(grant_id,agent_user_id,owner_user_id,epoch);
ALTER TABLE mcp_grants DROP CONSTRAINT mcp_grants_agent_user_id_key;
CREATE UNIQUE INDEX mcp_grants_one_unrevoked_agent_idx ON mcp_grants(agent_user_id) WHERE revoked_at IS NULL;

-- The existing C7a principal trigger runs first. This trigger is the second
-- independent PostgreSQL boundary: noninitial epochs require the exact
-- immutable current pending context and replay, not an arbitrary new grant
-- ID, scope/rooms or a generic application INSERT. Actual signature/password
-- verification is Auth-owned application logic, not proof by SQL alone.
CREATE OR REPLACE FUNCTION mcp_reserve_grant_epoch() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE
    snapshot record;
    previous record;
BEGIN
    IF NEW.epoch=1 THEN
        INSERT INTO public.mcp_grant_epochs(grant_id,agent_user_id,owner_user_id,epoch)
        VALUES(NEW.id,NEW.agent_user_id,NEW.owner_user_id,1);
        RETURN NEW;
    END IF;
    IF NEW.epoch IS NULL OR NEW.epoch<2 OR NEW.version<>1 OR NEW.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'MCP renewal epoch denied' USING ERRCODE='23514';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('auth.sessions:' || NEW.owner_user_id::text,0));
    SELECT i.prior_grant_id,i.prior_epoch,i.prior_grant_version,i.expires_at AS pending_expiry,
           current.expires_at AS session_expiry,r.assertion_expires_at
    INTO snapshot
    FROM public.mcp_pending_consents i
    JOIN public.mcp_consent_assertion_replays r ON r.intent_id=i.id AND r.proposed_grant_id=i.proposed_grant_id
    JOIN public.users owner ON owner.id=i.owner_user_id AND owner.account_kind='human'
    JOIN public.sessions current ON current.user_id=owner.id AND current.family_id=i.session_family_id
    JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=i.agent_user_id AND owned.owner_user_id=i.owner_user_id
    JOIN public.users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
    JOIN public.mcp_principal_links link ON link.id=i.principal_link_id AND link.owner_user_id=i.owner_user_id
    JOIN public.mcp_agent_principal_history h ON h.agent_user_id=i.agent_user_id AND h.owner_user_id=i.owner_user_id
    WHERE i.proposed_grant_id=NEW.id AND i.owner_user_id=NEW.owner_user_id AND i.agent_user_id=NEW.agent_user_id
    AND i.prior_grant_id IS NOT NULL AND i.prior_epoch=NEW.epoch-1
    AND i.principal_link_id=NEW.principal_link_id AND i.owner_credential_version=NEW.owner_credential_version
    AND i.agent_credential_version=NEW.agent_credential_version AND i.scope=NEW.scope AND i.room_ids=NEW.room_ids
    AND i.grant_expires_at=NEW.expires_at AND NEW.expires_at>clock_timestamp()
    AND i.cancelled_at IS NULL AND i.redeemed_at IS NULL AND i.expires_at>clock_timestamp()
    AND i.owner_confirmation_method='vault-current-password-v1' AND i.owner_confirmed_at IS NOT NULL AND i.owner_password_verified_at IS NOT NULL
    AND r.redeemed_at=NEW.created_at AND NEW.created_at>=i.owner_confirmed_at AND NEW.created_at<=clock_timestamp()
    AND r.assertion_expires_at<=i.expires_at AND r.assertion_expires_at>clock_timestamp()
    AND owner.email_verified_at IS NOT NULL AND owner.credential_version=i.owner_credential_version
    AND current.revoked_at IS NULL AND current.expires_at>clock_timestamp() AND current.credential_version=owner.credential_version
    AND agent.credential_version=i.agent_credential_version AND owned.revoked_at IS NULL
    AND link.revoked_at IS NULL AND link.owner_credential_version=owner.credential_version
    AND h.principal_digest=public.mcp_agent_principal_digest(link.issuer,link.subject,link.oauth_client_id,link.resource_uri)
    AND NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.user_id=owner.id AND d.enrolled_session_id=i.session_family_id AND d.revoked_at IS NOT NULL)
    FOR UPDATE OF i FOR SHARE OF owner,current,owned,agent,link;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'MCP renewal context denied' USING ERRCODE='23514';
    END IF;
    SELECT g.version,g.revoked_at,g.expires_at INTO previous
    FROM public.mcp_grants g
    WHERE g.id=snapshot.prior_grant_id AND g.agent_user_id=NEW.agent_user_id AND g.owner_user_id=NEW.owner_user_id
    AND g.epoch=snapshot.prior_epoch AND g.version=snapshot.prior_grant_version
    FOR UPDATE OF g;
    IF NOT FOUND OR EXISTS (
        SELECT 1 FROM public.mcp_grant_epochs e WHERE e.agent_user_id=NEW.agent_user_id AND e.epoch>snapshot.prior_epoch
    ) OR EXISTS (
        SELECT 1 FROM public.mcp_grants g WHERE g.agent_user_id=NEW.agent_user_id AND g.id<>snapshot.prior_grant_id AND g.revoked_at IS NULL
    ) THEN
        RAISE EXCEPTION 'MCP renewal prior epoch denied' USING ERRCODE='23514';
    END IF;
    -- The prior row may have waited on a concurrent revoke or capability
    -- operation. Recheck actual wall time after every preceding lock.
    IF snapshot.pending_expiry<=clock_timestamp() OR snapshot.session_expiry<=clock_timestamp()
       OR snapshot.assertion_expires_at<=clock_timestamp() OR NEW.expires_at<=clock_timestamp() THEN
        RAISE EXCEPTION 'MCP renewal context expired' USING ERRCODE='23514';
    END IF;
    IF previous.version=1 AND previous.revoked_at IS NULL AND previous.expires_at<=NEW.created_at THEN
        UPDATE public.mcp_grants SET revoked_at=NEW.created_at,version=2
        WHERE id=snapshot.prior_grant_id AND version=1 AND revoked_at IS NULL;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'MCP renewal prior retirement failed' USING ERRCODE='23514';
        END IF;
    ELSIF previous.version=2 AND previous.revoked_at IS NOT NULL AND previous.revoked_at<=NEW.created_at THEN
        -- Already explicitly revoked: do not rewrite historical revocation.
        NULL;
    ELSE
        RAISE EXCEPTION 'MCP renewal prior grant remains active' USING ERRCODE='23514';
    END IF;
    INSERT INTO public.mcp_grant_epochs(grant_id,agent_user_id,owner_user_id,epoch)
    VALUES(NEW.id,NEW.agent_user_id,NEW.owner_user_id,NEW.epoch);
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mcp_reserve_grant_epoch() FROM PUBLIC;

-- A dedicated storage operation derives every grant field from the selected
-- exact pending/replay record. Auth's runtime role has no direct INSERT
-- privilege on the epoch column after normal runtime provisioning.
CREATE FUNCTION mcp_insert_renewal_grant(intent UUID,replay BYTEA,redemption_time TIMESTAMPTZ)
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

ALTER TABLE mcp_pending_consents DROP CONSTRAINT mcp_pending_renewal_redemption_disabled;

CREATE OR REPLACE FUNCTION mcp_pending_consent_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        IF OLD.cancelled_at IS NULL AND OLD.redeemed_at IS NULL AND NEW.cancelled_at IS NOT NULL AND NEW.redeemed_at IS NULL AND
           (to_jsonb(OLD)-'cancelled_at')=(to_jsonb(NEW)-'cancelled_at') THEN
            RETURN NEW;
        ELSIF OLD.cancelled_at IS NULL AND OLD.redeemed_at IS NULL AND NEW.cancelled_at IS NULL AND NEW.redeemed_at IS NOT NULL AND
           OLD.owner_confirmation_method='vault-current-password-v1' AND OLD.owner_confirmed_at IS NOT NULL AND
           (to_jsonb(OLD)-'redeemed_at'-'assertion_replay_digest')=(to_jsonb(NEW)-'redeemed_at'-'assertion_replay_digest') AND
           EXISTS (SELECT 1 FROM public.mcp_consent_assertion_replays r
               WHERE r.digest=NEW.assertion_replay_digest AND r.redeemed_at=NEW.redeemed_at
               AND r.intent_id=OLD.id AND r.proposed_grant_id=OLD.proposed_grant_id
               AND r.assertion_expires_at<=OLD.expires_at) AND
           EXISTS (SELECT 1 FROM public.mcp_grants g
               WHERE g.id=OLD.proposed_grant_id AND g.owner_user_id=OLD.owner_user_id AND g.agent_user_id=OLD.agent_user_id
               AND g.principal_link_id=OLD.principal_link_id AND g.owner_credential_version=OLD.owner_credential_version
               AND g.agent_credential_version=OLD.agent_credential_version AND g.scope=OLD.scope AND g.room_ids=OLD.room_ids
               AND g.expires_at=OLD.grant_expires_at AND g.created_at=NEW.redeemed_at AND g.version=1 AND g.revoked_at IS NULL
               AND (
                   (OLD.prior_grant_id IS NULL AND g.epoch=1)
                   OR (OLD.prior_grant_id IS NOT NULL AND g.epoch=OLD.prior_epoch+1 AND EXISTS (
                       SELECT 1 FROM public.mcp_grants p
                       WHERE p.id=OLD.prior_grant_id AND p.owner_user_id=OLD.owner_user_id AND p.agent_user_id=OLD.agent_user_id
                       AND p.epoch=OLD.prior_epoch AND p.version=2 AND p.revoked_at IS NOT NULL
                       AND ((OLD.prior_grant_version=1 AND p.revoked_at=NEW.redeemed_at)
                            OR (OLD.prior_grant_version=2 AND p.revoked_at<=NEW.redeemed_at))
                   ))
               )) THEN
            RETURN NEW;
        END IF;
    ELSIF TG_OP='DELETE' THEN
        IF OLD.expires_at<=clock_timestamp() OR NOT EXISTS (
            SELECT 1 FROM public.mcp_agent_accounts WHERE agent_user_id=OLD.agent_user_id AND owner_user_id=OLD.owner_user_id
        ) OR NOT EXISTS (
            SELECT 1 FROM public.mcp_principal_links WHERE id=OLD.principal_link_id AND owner_user_id=OLD.owner_user_id
        ) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'MCP pending consent is immutable' USING ERRCODE='23514';
END;
$$;

-- No call can commit just the new live grant/epoch/replay and omit the
-- exact terminal pending transition. The final current-state check also
-- prevents a same-transaction revocation/expiry from being skipped.
CREATE FUNCTION mcp_renewal_terminal_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.mcp_grants g
        JOIN public.mcp_pending_consents i ON i.proposed_grant_id=g.id
        JOIN public.mcp_consent_assertion_replays r ON r.digest=i.assertion_replay_digest AND r.intent_id=i.id AND r.proposed_grant_id=g.id
        JOIN public.users owner ON owner.id=i.owner_user_id AND owner.account_kind='human'
        JOIN public.sessions current ON current.user_id=owner.id AND current.family_id=i.session_family_id
        JOIN public.mcp_agent_accounts owned ON owned.agent_user_id=i.agent_user_id AND owned.owner_user_id=i.owner_user_id
        JOIN public.users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
        JOIN public.mcp_principal_links link ON link.id=i.principal_link_id AND link.owner_user_id=i.owner_user_id
        WHERE g.id=NEW.id AND g.epoch=NEW.epoch AND g.owner_user_id=i.owner_user_id AND g.agent_user_id=i.agent_user_id
        AND g.principal_link_id=i.principal_link_id AND g.owner_credential_version=i.owner_credential_version
        AND g.agent_credential_version=i.agent_credential_version AND g.scope=i.scope AND g.room_ids=i.room_ids
        AND i.prior_grant_id IS NOT NULL AND i.prior_epoch+1=g.epoch AND i.cancelled_at IS NULL
        AND i.redeemed_at=g.created_at AND r.redeemed_at=g.created_at
        AND i.expires_at>clock_timestamp() AND r.assertion_expires_at>clock_timestamp()
        AND g.expires_at=i.grant_expires_at AND g.expires_at>clock_timestamp() AND g.revoked_at IS NULL AND g.version=1
        AND owner.email_verified_at IS NOT NULL AND owner.credential_version=i.owner_credential_version
        AND current.revoked_at IS NULL AND current.expires_at>clock_timestamp() AND current.credential_version=owner.credential_version
        AND agent.credential_version=i.agent_credential_version AND owned.revoked_at IS NULL
        AND link.revoked_at IS NULL AND link.owner_credential_version=owner.credential_version
        AND NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.user_id=owner.id AND d.enrolled_session_id=i.session_family_id AND d.revoked_at IS NOT NULL)
    ) THEN
        RAISE EXCEPTION 'MCP renewal terminal proof missing or stale' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER mcp_renewal_terminal_at_commit AFTER INSERT ON mcp_grants
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.epoch>1)
    EXECUTE FUNCTION mcp_renewal_terminal_guard();
