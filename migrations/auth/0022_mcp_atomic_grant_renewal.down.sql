LOCK TABLE mcp_grant_epochs,mcp_grants,mcp_pending_consents IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mcp_grant_epochs WHERE epoch>1)
       OR EXISTS (SELECT 1 FROM mcp_grants WHERE epoch>1)
       OR EXISTS (SELECT 1 FROM mcp_pending_consents WHERE prior_grant_id IS NOT NULL AND redeemed_at IS NOT NULL) THEN
        RAISE EXCEPTION 'preserve MCP renewal epoch history before rollback' USING ERRCODE='23514';
    END IF;
END;
$$;
DROP TRIGGER mcp_renewal_terminal_at_commit ON mcp_grants;
DROP FUNCTION mcp_renewal_terminal_guard();
DROP FUNCTION mcp_insert_renewal_grant(UUID,BYTEA,TIMESTAMPTZ);
ALTER TABLE mcp_pending_consents ADD CONSTRAINT mcp_pending_renewal_redemption_disabled CHECK(prior_grant_id IS NULL OR redeemed_at IS NULL);
DROP INDEX mcp_grants_one_unrevoked_agent_idx;
ALTER TABLE mcp_grants ADD CONSTRAINT mcp_grants_agent_user_id_key UNIQUE(agent_user_id);
ALTER TABLE mcp_grants DROP CONSTRAINT mcp_grants_exact_epoch_fk;
ALTER TABLE mcp_grants DROP COLUMN epoch;
ALTER TABLE mcp_grant_epochs DROP CONSTRAINT mcp_grant_epochs_shape;
ALTER TABLE mcp_grant_epochs ADD CONSTRAINT mcp_grant_epochs_check CHECK (
    (agent_user_id IS NULL AND owner_user_id IS NULL AND epoch IS NULL)
    OR (agent_user_id IS NOT NULL AND owner_user_id IS NOT NULL AND epoch IS NOT NULL AND epoch=1)
);

CREATE OR REPLACE FUNCTION mcp_reserve_grant_epoch() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
    -- No conflict handling: an ID once committed is never reused. Epoch 1
    -- per agent is also still unique even if live parent rows later disappear.
    INSERT INTO public.mcp_grant_epochs(grant_id,agent_user_id,owner_user_id,epoch)
    VALUES(NEW.id,NEW.agent_user_id,NEW.owner_user_id,1);
    RETURN NEW;
END;
$$;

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
               AND g.expires_at=OLD.grant_expires_at AND g.created_at=NEW.redeemed_at AND g.version=1 AND g.revoked_at IS NULL) THEN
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
