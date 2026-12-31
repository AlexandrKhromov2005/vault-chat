package repository

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent"
)

// MCPConsentRedeemer is an Auth-owned internal redemption primitive. It has
// no public registration, route, AS transport or account provisioning. The
// concrete verifier is configured by trusted Auth composition, never by an
// assertion sender. Initial and renewal proofs have distinct entry points.
type MCPConsentRedeemer struct {
	repo     *MCPConsentRepository
	verifier *mcpconsent.Verifier
}

// NewMCPConsentRedeemer requires the configured strict AS assertion verifier.
func NewMCPConsentRedeemer(pool *pgxpool.Pool, verifier *mcpconsent.Verifier) (*MCPConsentRedeemer, error) {
	if pool == nil || verifier == nil {
		return nil, ErrMCPConsentUnavailable
	}
	return &MCPConsentRedeemer{repo: NewMCPConsentRepository(pool), verifier: verifier}, nil
}

type redemptionState struct {
	expected                   mcpconsent.Expected
	family, linkID             string
	ownerVersion, agentVersion int64
	sessionExpiry              time.Time
}

// loadConsentRedemption obtains the expected proof context exclusively from
// Auth's own database. The selected ID does not authorize or choose binding;
// the verified assertion must match all of it. Lock=true is only used after
// acquiring the existing Auth owner/session advisory lock.
func loadConsentRedemption(ctx context.Context, q rowQuerier, intentID string, lock, renewal bool) (redemptionState, error) {
	var state redemptionState
	i := &state.expected.Pending
	i.ID = intentID
	var digest []byte
	query := `SELECT i.proposed_grant_id::text,i.owner_user_id::text,i.agent_user_id::text,link.issuer,link.subject,link.oauth_client_id,link.resource_uri,
i.room_ids::text[],i.scope,i.grant_expires_at,i.created_at,i.expires_at,i.owner_password_verified_at,i.owner_confirmed_at,i.owner_confirmation_method,
i.nonce_digest,i.session_family_id::text,i.principal_link_id::text,i.owner_credential_version,i.agent_credential_version,current.expires_at,
coalesce(i.prior_grant_id::text,''),coalesce(i.prior_epoch,0),coalesce(i.prior_grant_version,0)
FROM mcp_pending_consents i
JOIN users owner ON owner.id=i.owner_user_id AND owner.account_kind='human'
JOIN sessions current ON current.user_id=owner.id AND current.family_id=i.session_family_id
JOIN mcp_agent_accounts owned ON owned.agent_user_id=i.agent_user_id AND owned.owner_user_id=i.owner_user_id
JOIN users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
JOIN mcp_principal_links link ON link.id=i.principal_link_id AND link.owner_user_id=i.owner_user_id
WHERE i.id=$1::uuid AND i.as_transaction_id IS NULL AND i.as_review_id IS NULL AND i.cancelled_at IS NULL AND i.redeemed_at IS NULL AND i.expires_at>clock_timestamp()
AND i.owner_confirmation_method='vault-current-password-v1' AND i.owner_password_verified_at IS NOT NULL AND i.owner_confirmed_at IS NOT NULL
AND owner.email_verified_at IS NOT NULL AND owner.credential_version=i.owner_credential_version
AND current.revoked_at IS NULL AND current.expires_at>clock_timestamp() AND current.credential_version=owner.credential_version
AND agent.credential_version=i.agent_credential_version AND owned.revoked_at IS NULL
AND link.revoked_at IS NULL AND link.owner_credential_version=owner.credential_version
AND NOT EXISTS(SELECT 1 FROM devices d WHERE d.user_id=owner.id AND d.enrolled_session_id=i.session_family_id AND d.revoked_at IS NOT NULL)
`
	if renewal {
		query += ` AND i.prior_grant_id IS NOT NULL`
	} else {
		query += ` AND i.prior_grant_id IS NULL
AND NOT EXISTS(SELECT 1 FROM mcp_grants g WHERE g.agent_user_id=i.agent_user_id)
AND NOT EXISTS(SELECT 1 FROM mcp_agent_principal_history h WHERE h.agent_user_id=i.agent_user_id)`
	}
	if lock {
		query += ` FOR UPDATE OF i FOR SHARE OF owner,current,owned,agent,link`
	}
	err := q.QueryRow(ctx, query, intentID).Scan(&i.ProposedGrantID, &i.OwnerID, &i.AgentID, &i.Principal.Issuer, &i.Principal.Subject, &i.Principal.ClientID, &i.Principal.Resource,
		&i.RoomIDs, &i.Scope, &i.GrantExpiresAt, &i.CreatedAt, &i.ExpiresAt, &i.OwnerPasswordVerifiedAt, &i.OwnerConfirmedAt, &i.OwnerConfirmationMethod,
		&digest, &state.family, &state.linkID, &state.ownerVersion, &state.agentVersion, &state.sessionExpiry,
		&i.Renewal.PriorGrantID, &i.Renewal.PriorEpoch, &i.Renewal.PriorVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, ErrMCPConsentDenied
	}
	if err != nil {
		return state, ErrMCPConsentUnavailable
	}
	if len(digest) != 32 || !mcpCanonicalID(state.family) || !mcpCanonicalID(state.linkID) {
		return state, ErrMCPConsentDenied
	}
	copy(state.expected.NonceDigest[:], digest)
	return state, nil
}

// Redeem accepts only a signed AS consent assertion for an existing pending
// intent. It is an Auth-internal primitive, not a public endpoint; a future
// authenticated AS backchannel must be separately authorized to invoke it.
// Loading an ID alone proves nothing. Verify the configured issuer's
// assertion against DB evidence, then atomically recheck and commit grant,
// persistent issuer+jti replay digest and terminal pending state.
func (r *MCPConsentRedeemer) Redeem(ctx context.Context, intentID, assertion string) (*domain.MCPGrant, error) {
	return r.redeem(ctx, intentID, assertion, false)
}

// RedeemRenewal accepts only the distinct signed renewal proof for a current
// password-confirmed renewal intention. It never infers or replaces the
// approved prior epoch. No public activation or AS transport is wired here.
func (r *MCPConsentRedeemer) RedeemRenewal(ctx context.Context, intentID, assertion string) (*domain.MCPGrant, error) {
	return r.redeem(ctx, intentID, assertion, true)
}

func (r *MCPConsentRedeemer) redeem(ctx context.Context, intentID, assertion string, renewal bool) (*domain.MCPGrant, error) {
	if !mcpCanonicalID(intentID) || len(assertion) == 0 || len(assertion) > 8<<10 || ctx.Err() != nil {
		return nil, ErrMCPConsentDenied
	}
	state, err := loadConsentRedemption(ctx, r.repo.sessions.pool, intentID, false, renewal)
	if err != nil {
		return nil, consentError(err)
	}
	evidence, err := r.verifier.Verify(ctx, assertion, state.expected)
	if err != nil || evidence == nil {
		return nil, ErrMCPConsentDenied
	}
	return r.redeemVerified(ctx, evidence, renewal)
}

func (r *MCPConsentRedeemer) redeemVerified(ctx context.Context, evidence *mcpconsent.AssertionEvidence, renewal bool) (*domain.MCPGrant, error) {
	if evidence == nil {
		return nil, ErrMCPConsentDenied
	}
	approved := evidence.Pending()
	digest := evidence.ReplayDigest()
	if !mcpCanonicalID(approved.OwnerID) || !mcpCanonicalID(approved.ID) || digest == ([32]byte{}) || renewal != (approved.Renewal != (domain.MCPConsentRenewal{})) {
		return nil, ErrMCPConsentDenied
	}
	var grant domain.MCPGrant
	err := r.repo.sessions.withUserLock(ctx, approved.OwnerID, func(tx pgx.Tx) error {
		state, err := loadConsentRedemption(ctx, tx, approved.ID, true, renewal)
		if err != nil {
			return err
		}
		if !sameConsentIntent(approved, state.expected.Pending) || evidence.NonceDigest() != state.expected.NonceDigest {
			return ErrMCPConsentDenied
		}
		if err = lockConsentDevices(ctx, tx, approved.OwnerID, state.family); err != nil {
			return err
		}
		if renewal {
			if err = lockConsentRenewalPrior(ctx, tx, approved.OwnerID, approved.AgentID, approved.Renewal, true); err != nil {
				return err
			}
		}
		now, err := redemptionTime(ctx, tx, state, evidence)
		if err != nil {
			return err
		}
		// The permanent replay digest is globally unique for this exact issuer+jti.
		// Any later conflict rolls this insertion back together with the grant and
		// pending transition. No standalone assertion consumption is exposed.
		if _, err = tx.Exec(ctx, `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at)
VALUES($1,$2::uuid,$3::uuid,$4,$5)`, digest[:], approved.ID, approved.ProposedGrantID, now, evidence.ExpiresAt()); err != nil {
			return redemptionStorageError(err)
		}
		grant = domain.MCPGrant{ID: approved.ProposedGrantID, OwnerID: approved.OwnerID, AgentID: approved.AgentID, Principal: approved.Principal, RoomIDs: append([]string(nil), approved.RoomIDs...), Scope: approved.Scope}
		if renewal {
			// Runtime cannot INSERT a noninitial epoch directly. The narrow
			// definer operation derives every grant field from the locked
			// exact pending/replay row; the epoch trigger atomically retires
			// an expired prior before reserving the next permanent ID.
			err = tx.QueryRow(ctx, `SELECT grant_version,grant_created_at,grant_expires_at
FROM public.mcp_insert_renewal_grant($1::uuid,$2::bytea,$3::timestamptz)`, approved.ID, digest[:], now).
				Scan(&grant.Version, &grant.CreatedAt, &grant.ExpiresAt)
		} else {
			err = tx.QueryRow(ctx, `INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,scope,room_ids,expires_at,created_at)
VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8::uuid[],$9,$10)
RETURNING version,created_at,expires_at`, grant.ID, grant.OwnerID, grant.AgentID, state.linkID, state.ownerVersion, state.agentVersion, grant.Scope, grant.RoomIDs, approved.GrantExpiresAt, now).
				Scan(&grant.Version, &grant.CreatedAt, &grant.ExpiresAt)
		}
		if err != nil {
			return redemptionStorageError(err)
		}
		if grant.Version != 1 || !grant.CreatedAt.Equal(now) || !grant.ExpiresAt.Equal(approved.GrantExpiresAt) {
			return ErrMCPConsentDenied
		}
		tag, err := tx.Exec(ctx, `UPDATE mcp_pending_consents SET redeemed_at=$2,assertion_replay_digest=$3
WHERE id=$1::uuid AND cancelled_at IS NULL AND redeemed_at IS NULL`, approved.ID, now, digest[:])
		if err != nil {
			return redemptionStorageError(err)
		}
		if tag.RowsAffected() != 1 {
			return ErrMCPConsentDenied
		}
		// Actual wall clock after all row/index locks and writes, before commit.
		_, err = redemptionTime(ctx, tx, state, evidence)
		return err
	})
	if err != nil {
		if mcpDeniedConstraint(err) {
			return nil, ErrMCPConsentDenied
		}
		return nil, consentError(err)
	}
	return &grant, nil
}

func sameConsentIntent(a, b domain.MCPPendingConsent) bool {
	return a.ID == b.ID && a.ProposedGrantID == b.ProposedGrantID && a.OwnerID == b.OwnerID && a.AgentID == b.AgentID && a.Principal == b.Principal && a.Scope == b.Scope && slices.Equal(a.RoomIDs, b.RoomIDs) &&
		a.GrantExpiresAt.Equal(b.GrantExpiresAt) && a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt) && a.OwnerPasswordVerifiedAt.Equal(b.OwnerPasswordVerifiedAt) &&
		a.OwnerConfirmedAt.Equal(b.OwnerConfirmedAt) && a.OwnerConfirmationMethod == b.OwnerConfirmationMethod && a.Renewal == b.Renewal
}

// Consent is password+login-family bound, not a claim about a specific physical
// device. Conservatively deny if any enrolled device of that family has been
// revoked. Device revocation already uses the same Auth owner advisory lock;
// row shares also keep existing device rows stable for this transaction.
func lockConsentDevices(ctx context.Context, tx pgx.Tx, ownerID, family string) error {
	rows, err := tx.Query(ctx, `SELECT revoked_at FROM devices WHERE user_id=$1::uuid AND enrolled_session_id=$2::uuid FOR SHARE`, ownerID, family)
	if err != nil {
		return ErrMCPConsentUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var revoked *time.Time
		if err = rows.Scan(&revoked); err != nil {
			return ErrMCPConsentUnavailable
		}
		if revoked != nil {
			return ErrMCPConsentDenied
		}
	}
	if rows.Err() != nil {
		return ErrMCPConsentUnavailable
	}
	return nil
}

func redemptionTime(ctx context.Context, tx pgx.Tx, state redemptionState, e *mcpconsent.AssertionEvidence) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, ErrMCPConsentUnavailable
	}
	p := state.expected.Pending
	if ctx.Err() != nil || !p.ExpiresAt.After(now) || !p.GrantExpiresAt.After(now) || !state.sessionExpiry.After(now) || !e.ExpiresAt().After(now) ||
		e.ExpiresAt().After(p.ExpiresAt) || e.IssuedAt().Before(p.CreatedAt) || e.IssuedAt().After(now) || !e.ExpiresAt().After(e.IssuedAt()) || e.ExpiresAt().Sub(e.IssuedAt()) > 5*time.Minute {
		return time.Time{}, ErrMCPConsentDenied
	}
	return now, nil
}

func redemptionStorageError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return ErrMCPConsentDenied
	}
	return ErrMCPConsentUnavailable
}
