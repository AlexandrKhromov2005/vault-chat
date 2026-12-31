package repository

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

const (
	consentNoncePrefix = "mcp-consent1."
	consentCleanup     = 128
	consentGlobalLimit = 4096
	consentOwnerLimit  = 8
)

var (
	// ErrMCPConsentDenied masks missing, foreign, expired, cancelled or stale consent.
	ErrMCPConsentDenied = errors.New("repository: MCP pending consent denied")
	// ErrMCPConsentUnavailable masks storage and random-source failures.
	ErrMCPConsentUnavailable = errors.New("repository: MCP pending consent unavailable")
)

// MCPConsentRepository stores nonauthorizing, short-lived owner intentions.
// There is deliberately no redemption/grant/provisioning API. BeginConfirmed requires Auth-internal actual current-password confirmation
// and an exact owner intention. This repository rechecks the verified family,
// credential version, freshness and current state. AS backchannel assertion
// verification/atomic redemption remain separate later gates.
type MCPConsentRepository struct{ sessions *SessionRepository }

// NewMCPConsentRepository uses only the Auth database pool.
func NewMCPConsentRepository(pool *pgxpool.Pool) *MCPConsentRepository {
	return &MCPConsentRepository{sessions: NewSessionRepository(pool)}
}

type consentOwner struct {
	family    string
	version   int64
	expiresAt time.Time
}

// Lock order is the existing Auth login-family advisory lock, human and
// current session rows, then consent capacity/agent/principal/intent. Normal
// logout/rotation/email credential changes use the same user advisory lock.
func currentConsentOwner(ctx context.Context, tx pgx.Tx, ownerID, sessionID string) (consentOwner, error) {
	var o consentOwner
	err := tx.QueryRow(ctx, `SELECT original.family_id::text,owner.credential_version,current.expires_at
FROM sessions original JOIN sessions current ON current.family_id=original.family_id AND current.user_id=original.user_id
JOIN users owner ON owner.id=current.user_id
WHERE original.id=$1::uuid AND original.user_id=$2::uuid AND owner.account_kind='human' AND owner.email_verified_at IS NOT NULL
AND original.credential_version=owner.credential_version AND current.credential_version=owner.credential_version
AND current.revoked_at IS NULL AND current.expires_at>clock_timestamp()
FOR SHARE OF owner,original,current`, sessionID, ownerID).Scan(&o.family, &o.version, &o.expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return o, ErrMCPConsentDenied
	}
	if err != nil {
		return o, ErrMCPConsentUnavailable
	}
	if !mcpCanonicalID(o.family) {
		return o, ErrMCPConsentDenied
	}
	return o, nil
}

func consentDigest(secret [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("vault-chat:mcp-pending-consent:v1\x00"), secret[:]...))
}

func parseConsentNonce(token string) ([32]byte, bool) {
	var secret [32]byte
	if !strings.HasPrefix(token, consentNoncePrefix) || len(token) != len(consentNoncePrefix)+base64.RawURLEncoding.EncodedLen(len(secret)) {
		return secret, false
	}
	encoded := strings.TrimPrefix(token, consentNoncePrefix)
	n, err := base64.RawURLEncoding.Strict().Decode(secret[:], []byte(encoded))
	return secret, err == nil && n == len(secret) && base64.RawURLEncoding.EncodeToString(secret[:]) == encoded
}

// BeginConfirmed creates one password-confirmed pending consent for a pre-existing, owned credentialless
// agent with a current externally verified principal link and NO prior grant.
// Both IDs and nonce are server-generated; only the domain-separated digest
// is stored. The nonce is a challenge correlation value, not an access token.
// Grant renewal, principal linking, account provisioning and AS redemption
// remain unsupported in this initial slice.
func (r *MCPConsentRepository) BeginConfirmed(ctx context.Context, confirmation domain.MCPConsentConfirmation, request domain.MCPConsentRequest) (*domain.MCPPendingConsent, string, error) {
	return r.beginConfirmed(ctx, confirmation, request, domain.MCPConsentRenewal{}, nil)
}

// BeginRenewalConfirmed accepts only the freshly password-confirmed exact
// prior context. It independently locks/rechecks the current latest epoch
// and creates an immutable pending row, not a grant. Initial confirmation
// cannot enter this path; the bound renewal row cannot be redeemed yet.
func (r *MCPConsentRepository) BeginRenewalConfirmed(ctx context.Context, confirmation domain.MCPConsentConfirmation, request domain.MCPRenewalConsentRequest) (*domain.MCPPendingConsent, string, error) {
	prior := request.Prior
	if !mcpCanonicalID(prior.PriorGrantID) || prior.PriorEpoch <= 0 || prior.PriorEpoch >= 1<<63-1 || (prior.PriorVersion != 1 && prior.PriorVersion != 2) {
		return nil, "", ErrMCPConsentDenied
	}
	return r.beginConfirmed(ctx, confirmation, request.Consent, prior, nil)
}

func (r *MCPConsentRepository) beginConfirmed(ctx context.Context, confirmation domain.MCPConsentConfirmation, request domain.MCPConsentRequest, renewal domain.MCPConsentRenewal, review *domain.MCPReviewClaim) (*domain.MCPPendingConsent, string, error) {
	verifiedOwnerID, verifiedSessionID := confirmation.OwnerID, confirmation.SessionID
	now := time.Now()
	if confirmation.CredentialVersion < 0 || !mcpCanonicalID(confirmation.SessionFamilyID) || confirmation.PasswordVerifiedAt.IsZero() || confirmation.PasswordVerifiedAt.After(now) ||
		!now.Before(confirmation.PasswordVerifiedAt.Add(30*time.Second)) || !confirmation.AccessExpiresAt.After(now) {
		return nil, "", ErrMCPConsentDenied
	}
	if !mcpCanonicalID(verifiedOwnerID) || !mcpCanonicalID(verifiedSessionID) || !mcpCanonicalID(request.AgentID) || verifiedOwnerID == request.AgentID ||
		!mcpValidPrincipal(request.Principal) || !mcpValidRoomSet(request.RoomIDs) || request.Scope != mcpReadScope || request.GrantExpiresAt.IsZero() {
		return nil, "", ErrMCPConsentDenied
	}
	intentID, err := uuid.NewRandom()
	if err != nil {
		return nil, "", ErrMCPConsentUnavailable
	}
	grantID, err := uuid.NewRandom()
	if err != nil {
		return nil, "", ErrMCPConsentUnavailable
	}
	var secret [32]byte
	if _, err = rand.Read(secret[:]); err != nil {
		return nil, "", ErrMCPConsentUnavailable
	}
	digest := consentDigest(secret)
	intent := domain.MCPPendingConsent{ID: intentID.String(), ProposedGrantID: grantID.String(), OwnerID: verifiedOwnerID, AgentID: request.AgentID, Principal: request.Principal, RoomIDs: append([]string(nil), request.RoomIDs...), Scope: request.Scope, Renewal: renewal}
	err = r.sessions.withUserLock(ctx, verifiedOwnerID, func(tx pgx.Tx) error {
		owner, err := currentConsentOwner(ctx, tx, verifiedOwnerID, verifiedSessionID)
		if err != nil {
			return err
		}
		if owner.family != confirmation.SessionFamilyID || owner.version != confirmation.CredentialVersion {
			return ErrMCPConsentDenied
		}
		if review != nil {
			if err = lockedReview(ctx, tx, confirmation, *review); err != nil {
				return err
			}
		}
		if err = reserveConsentCapacity(ctx, tx, verifiedOwnerID, request.AgentID); err != nil {
			return err
		}
		var priorID, priorEpoch, priorVersion any
		if renewal != (domain.MCPConsentRenewal{}) {
			if err = lockConsentDevices(ctx, tx, verifiedOwnerID, owner.family); err != nil {
				return err
			}
			if err = lockConsentRenewalPrior(ctx, tx, verifiedOwnerID, request.AgentID, renewal, false); err != nil {
				return err
			}
			priorID, priorEpoch, priorVersion = renewal.PriorGrantID, renewal.PriorEpoch, renewal.PriorVersion
		}
		// Use one database instant for both deadlines; the pending window cannot
		// outlast current login expiry or the proposed grant itself.
		const query = `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_pending_consents
(id,nonce_digest,proposed_grant_id,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,scope,room_ids,grant_expires_at,created_at,expires_at,owner_password_verified_at,owner_confirmed_at,owner_confirmation_method,prior_grant_id,prior_epoch,prior_grant_version)
SELECT $1::uuid,$2,$3::uuid,owned.owner_user_id,agent.id,link.id,$4::uuid,$5,agent.credential_version,$6,$7::uuid[],$8,ts.now,
least(ts.now+interval '5 minutes',$8::timestamptz,$9::timestamptz),$16::timestamptz,ts.now,'vault-current-password-v1',$18::uuid,$19::bigint,$20::bigint
FROM mcp_agent_accounts owned JOIN users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
JOIN mcp_principal_links link ON link.owner_user_id=owned.owner_user_id CROSS JOIN ts
WHERE owned.owner_user_id=$10::uuid AND agent.id=$11::uuid AND owned.revoked_at IS NULL
AND link.issuer=$12 AND link.subject=$13 AND link.oauth_client_id=$14 AND link.resource_uri=$15
AND link.revoked_at IS NULL AND link.owner_credential_version=$5
AND $8::timestamptz>ts.now AND $8::timestamptz<=ts.now+interval '720 hours' AND $9::timestamptz>ts.now
AND $16::timestamptz<=ts.now AND ts.now<$16::timestamptz+interval '30 seconds' AND $17::timestamptz>ts.now
AND (
 ($18::uuid IS NULL AND NOT EXISTS(SELECT 1 FROM mcp_grants g WHERE g.agent_user_id=agent.id)
  AND NOT EXISTS(SELECT 1 FROM mcp_agent_principal_history h WHERE h.agent_user_id=agent.id))
 OR $18::uuid IS NOT NULL
)
FOR SHARE OF owned,agent,link
RETURNING grant_expires_at,created_at,expires_at,owner_password_verified_at,owner_confirmed_at,owner_confirmation_method`
		err = tx.QueryRow(ctx, query, intent.ID, digest[:], intent.ProposedGrantID, owner.family, owner.version, intent.Scope, intent.RoomIDs, request.GrantExpiresAt, owner.expiresAt,
			verifiedOwnerID, intent.AgentID, intent.Principal.Issuer, intent.Principal.Subject, intent.Principal.ClientID, intent.Principal.Resource, confirmation.PasswordVerifiedAt, confirmation.AccessExpiresAt, priorID, priorEpoch, priorVersion).
			Scan(&intent.GrantExpiresAt, &intent.CreatedAt, &intent.ExpiresAt, &intent.OwnerPasswordVerifiedAt, &intent.OwnerConfirmedAt, &intent.OwnerConfirmationMethod)
		if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
			return ErrMCPConsentDenied
		}
		if err != nil {
			return ErrMCPConsentUnavailable
		}
		if err = checkConsentConfirmationFreshness(ctx, tx, confirmation); err != nil {
			return err
		}
		if review != nil {
			if err = linkReviewPending(ctx, tx, review.ID, intent.ID); err != nil {
				return err
			}
		}
		return checkConsentExpiry(ctx, tx, intent.ExpiresAt)
	})
	if err != nil {
		return nil, "", consentError(err)
	}
	return &intent, consentNoncePrefix + base64.RawURLEncoding.EncodeToString(secret[:]), nil
}

// lockConsentRenewalPrior runs only under the current owner/session advisory
// lock. No proof can silently target a different or newer epoch. The grant
// row share lock serializes against the existing explicit revoke path, and
// the later INSERT trigger independently checks the exact principal binding.
func lockConsentRenewalPrior(ctx context.Context, tx pgx.Tx, ownerID, agentID string, prior domain.MCPConsentRenewal, exclusive bool) error {
	var matched string
	query := `SELECT g.id::text FROM mcp_grants g
JOIN mcp_grant_epochs e ON e.grant_id=g.id AND e.owner_user_id=g.owner_user_id AND e.agent_user_id=g.agent_user_id
WHERE g.id=$1::uuid AND g.owner_user_id=$2::uuid AND g.agent_user_id=$3::uuid
AND e.epoch=$4 AND g.version=$5 AND (g.revoked_at IS NOT NULL OR g.expires_at<=clock_timestamp())
AND NOT EXISTS(SELECT 1 FROM mcp_grant_epochs later WHERE later.agent_user_id=g.agent_user_id AND later.epoch>e.epoch)
AND NOT EXISTS(SELECT 1 FROM mcp_grants other WHERE other.agent_user_id=g.agent_user_id AND other.id<>g.id AND other.revoked_at IS NULL)
`
	if exclusive {
		query += " FOR UPDATE OF g"
	} else {
		query += " FOR SHARE OF g"
	}
	err := tx.QueryRow(ctx, query, prior.PriorGrantID, ownerID, agentID, prior.PriorEpoch, prior.PriorVersion).Scan(&matched)
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return ErrMCPConsentDenied
	}
	if err != nil {
		return ErrMCPConsentUnavailable
	}
	if matched != prior.PriorGrantID {
		return ErrMCPConsentDenied
	}
	return nil
}

func reserveConsentCapacity(ctx context.Context, tx pgx.Tx, ownerID, agentID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.mcp.pending-consents',0))`); err != nil {
		return ErrMCPConsentUnavailable
	}
	// The indexed pending slot must be releasable after expiry even when the
	// global bounded cleanup batch does not include this agent's expired row.
	if _, err := tx.Exec(ctx, `UPDATE mcp_pending_consents SET cancelled_at=clock_timestamp()
WHERE owner_user_id=$1::uuid AND agent_user_id=$2::uuid AND cancelled_at IS NULL AND redeemed_at IS NULL AND expires_at<=clock_timestamp()`, ownerID, agentID); err != nil {
		return ErrMCPConsentUnavailable
	}
	if _, err := tx.Exec(ctx, `WITH expired AS (SELECT id FROM mcp_pending_consents WHERE expires_at<=clock_timestamp()
ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED) DELETE FROM mcp_pending_consents c USING expired e WHERE c.id=e.id`, consentCleanup); err != nil {
		return ErrMCPConsentUnavailable
	}
	var total, perOwner int
	if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE owner_user_id=$1::uuid AND cancelled_at IS NULL AND redeemed_at IS NULL AND expires_at>clock_timestamp()) FROM mcp_pending_consents`, ownerID).Scan(&total, &perOwner); err != nil {
		return ErrMCPConsentUnavailable
	}
	if total >= consentGlobalLimit || perOwner >= consentOwnerLimit {
		return ErrMCPConsentDenied
	}
	return nil
}

func checkConsentExpiry(ctx context.Context, tx pgx.Tx, expiry time.Time) error {
	var current bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()<$1::timestamptz`, expiry).Scan(&current); err != nil {
		return ErrMCPConsentUnavailable
	}
	if !current {
		return ErrMCPConsentDenied
	}
	return nil
}

func checkConsentConfirmationFreshness(ctx context.Context, tx pgx.Tx, confirmation domain.MCPConsentConfirmation) error {
	var current bool
	if err := tx.QueryRow(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
SELECT $1::timestamptz<=ts.now AND ts.now<$1::timestamptz+interval '30 seconds' AND ts.now<$2::timestamptz FROM ts`, confirmation.PasswordVerifiedAt, confirmation.AccessExpiresAt).Scan(&current); err != nil {
		return ErrMCPConsentUnavailable
	}
	if !current {
		return ErrMCPConsentDenied
	}
	return nil
}

// InspectPending returns only a nonauthorizing snapshot for the same verified
// owner login family and nonce. It rejects cancelled, expired or stale state,
// even if the caller retained a previously valid challenge. Repeated pending
// inspections do NOT redeem or consume anything: a separately reviewed AS
// assertion and atomic grant mutation are required before redemption exists.
func (r *MCPConsentRepository) InspectPending(ctx context.Context, verifiedOwnerID, verifiedSessionID, intentID, nonce string) (*domain.MCPPendingConsent, error) {
	secret, ok := parseConsentNonce(nonce)
	if !ok || !mcpCanonicalID(verifiedOwnerID) || !mcpCanonicalID(verifiedSessionID) || !mcpCanonicalID(intentID) {
		return nil, ErrMCPConsentDenied
	}
	digest := consentDigest(secret)
	intent := domain.MCPPendingConsent{ID: intentID, OwnerID: verifiedOwnerID}
	err := r.sessions.withUserLock(ctx, verifiedOwnerID, func(tx pgx.Tx) error {
		owner, err := currentConsentOwner(ctx, tx, verifiedOwnerID, verifiedSessionID)
		if err != nil {
			return err
		}
		const query = `SELECT i.proposed_grant_id::text,i.agent_user_id::text,link.issuer,link.subject,link.oauth_client_id,link.resource_uri,i.room_ids::text[],i.scope,i.grant_expires_at,i.created_at,i.expires_at,i.owner_password_verified_at,i.owner_confirmed_at,i.owner_confirmation_method
FROM mcp_pending_consents i
JOIN mcp_agent_accounts owned ON owned.agent_user_id=i.agent_user_id AND owned.owner_user_id=i.owner_user_id
JOIN users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
JOIN mcp_principal_links link ON link.id=i.principal_link_id AND link.owner_user_id=i.owner_user_id
WHERE i.id=$1::uuid AND i.as_transaction_id IS NULL AND i.as_review_id IS NULL AND i.prior_grant_id IS NULL AND i.nonce_digest=$2 AND i.owner_user_id=$3::uuid AND i.session_family_id=$4::uuid
AND i.owner_credential_version=$5 AND link.owner_credential_version=$5 AND agent.credential_version=i.agent_credential_version
AND i.cancelled_at IS NULL AND i.redeemed_at IS NULL AND i.expires_at>clock_timestamp() AND owned.revoked_at IS NULL AND link.revoked_at IS NULL
AND i.owner_confirmation_method='vault-current-password-v1' AND i.owner_password_verified_at IS NOT NULL AND i.owner_confirmed_at IS NOT NULL
AND NOT EXISTS(SELECT 1 FROM mcp_grants g WHERE g.agent_user_id=i.agent_user_id)
FOR SHARE OF i,owned,agent,link`
		err = tx.QueryRow(ctx, query, intentID, digest[:], verifiedOwnerID, owner.family, owner.version).
			Scan(&intent.ProposedGrantID, &intent.AgentID, &intent.Principal.Issuer, &intent.Principal.Subject, &intent.Principal.ClientID, &intent.Principal.Resource, &intent.RoomIDs, &intent.Scope, &intent.GrantExpiresAt, &intent.CreatedAt, &intent.ExpiresAt, &intent.OwnerPasswordVerifiedAt, &intent.OwnerConfirmedAt, &intent.OwnerConfirmationMethod)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMCPConsentDenied
		}
		if err != nil {
			return ErrMCPConsentUnavailable
		}
		return checkConsentExpiry(ctx, tx, intent.ExpiresAt)
	})
	if err != nil {
		return nil, consentError(err)
	}
	return &intent, nil
}

// Cancel permanently invalidates the challenge. A current verified owner
// session may cancel even if it is a different login family; it cannot use
// that family to inspect/complete the old pending intention.
func (r *MCPConsentRepository) Cancel(ctx context.Context, verifiedOwnerID, verifiedSessionID, intentID string) error {
	if !mcpCanonicalID(verifiedOwnerID) || !mcpCanonicalID(verifiedSessionID) || !mcpCanonicalID(intentID) {
		return ErrMCPConsentDenied
	}
	err := r.sessions.withUserLock(ctx, verifiedOwnerID, func(tx pgx.Tx) error {
		if _, err := currentConsentOwner(ctx, tx, verifiedOwnerID, verifiedSessionID); err != nil {
			return err
		}
		var cancelled, redeemed *time.Time
		err := tx.QueryRow(ctx, `SELECT cancelled_at,redeemed_at FROM mcp_pending_consents WHERE id=$1::uuid AND owner_user_id=$2::uuid AND as_transaction_id IS NULL AND as_review_id IS NULL FOR UPDATE`, intentID, verifiedOwnerID).Scan(&cancelled, &redeemed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMCPConsentDenied
		}
		if err != nil {
			return ErrMCPConsentUnavailable
		}
		if redeemed != nil {
			return ErrMCPConsentDenied
		}
		if cancelled != nil {
			return nil
		}
		if _, err = tx.Exec(ctx, `UPDATE mcp_pending_consents SET cancelled_at=clock_timestamp() WHERE id=$1::uuid AND owner_user_id=$2::uuid`, intentID, verifiedOwnerID); err != nil {
			return ErrMCPConsentUnavailable
		}
		return nil
	})
	return consentError(err)
}

func consentError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrMCPConsentDenied) {
		return ErrMCPConsentDenied
	}
	return ErrMCPConsentUnavailable
}
