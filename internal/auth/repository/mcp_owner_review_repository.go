package repository

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

const reviewChallengePrefix = "mcp-review1."

// MCPReviewRepository is an opt-in Auth owner-review store for one configured
// browser origin. No HTTP adapter, external AS link or grant mint is exposed.
type MCPReviewRepository struct {
	consents *MCPConsentRepository
	origin   string
}

// NewMCPReviewRepository requires a canonical configured HTTPS origin. It is
// not inferred from a browser Host or forwarded header.
func NewMCPReviewRepository(pool *pgxpool.Pool, origin string) (*MCPReviewRepository, error) {
	u, err := url.Parse(origin)
	if pool == nil || err != nil || !mcpHTTPS(origin, false) || u.Path != "" || u.RawPath != "" {
		return nil, ErrMCPConsentUnavailable
	}
	return &MCPReviewRepository{consents: NewMCPConsentRepository(pool), origin: origin}, nil
}

func validReviewOwner(o domain.MCPReviewOwner) bool {
	return mcpCanonicalID(o.OwnerID) && mcpCanonicalID(o.SessionID) && mcpCanonicalID(o.SessionFamilyID) &&
		o.CredentialVersion >= 0 && o.AccessExpiresAt.After(time.Now())
}

func validReviewRequest(o domain.MCPReviewOwner, req domain.MCPReviewRequest) bool {
	c, p := req.Consent, req.Prior
	if !mcpCanonicalID(c.AgentID) || c.AgentID == o.OwnerID || !mcpValidPrincipal(c.Principal) ||
		!mcpValidRoomSet(c.RoomIDs) || c.Scope != mcpReadScope || c.GrantExpiresAt.IsZero() {
		return false
	}
	return p == (domain.MCPConsentRenewal{}) || (mcpCanonicalID(p.PriorGrantID) && p.PriorEpoch > 0 &&
		p.PriorEpoch < 1<<63-1 && (p.PriorVersion == 1 || p.PriorVersion == 2))
}

func reviewDigest(secret [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("vault-chat:mcp-owner-review:v1\x00"), secret[:]...))
}

func parseReviewChallenge(challenge string) ([32]byte, bool) {
	var secret [32]byte
	if !strings.HasPrefix(challenge, reviewChallengePrefix) || len(challenge) != len(reviewChallengePrefix)+base64.RawURLEncoding.EncodedLen(len(secret)) {
		return secret, false
	}
	encoded := strings.TrimPrefix(challenge, reviewChallengePrefix)
	n, err := base64.RawURLEncoding.Strict().Decode(secret[:], []byte(encoded))
	return secret, err == nil && n == len(secret) && base64.RawURLEncoding.EncodeToString(secret[:]) == encoded
}

func reviewCurrentOwner(ctx context.Context, tx pgx.Tx, o domain.MCPReviewOwner) (consentOwner, error) {
	owner, err := currentConsentOwner(ctx, tx, o.OwnerID, o.SessionID)
	if err != nil {
		return owner, err
	}
	if owner.family != o.SessionFamilyID || owner.version != o.CredentialVersion {
		return owner, ErrMCPConsentDenied
	}
	if err = checkConsentExpiry(ctx, tx, o.AccessExpiresAt); err != nil {
		return owner, err
	}
	return owner, nil
}

func reviewPriorArgs(prior domain.MCPConsentRenewal) (id, epoch, version any) {
	if prior != (domain.MCPConsentRenewal{}) {
		return prior.PriorGrantID, prior.PriorEpoch, prior.PriorVersion
	}
	return nil, nil, nil
}

// Prepare records exactly what the current human owner can review, without
// a pending consent or grant. A renewal must name the current exact prior
// epoch/version, and no new room membership is created by a review.
func (r *MCPReviewRepository) Prepare(ctx context.Context, o domain.MCPReviewOwner, origin string, request domain.MCPReviewRequest) (*domain.MCPConsentReview, string, error) {
	return r.prepare(ctx, o, origin, request, "")
}

// PrepareBound derives the external principal from the exact current Auth-owned
// AS start under the owner lock. It reserves a nonauthorizing review only;
// generic Claim/BeginReviewedConfirmed continue to deny bound rows.
func (r *MCPReviewRepository) PrepareBound(ctx context.Context, o domain.MCPReviewOwner, origin string, request domain.MCPBoundReviewRequest) (*domain.MCPConsentReview, string, error) {
	if !mcpCanonicalID(request.TransactionID) {
		return nil, "", ErrMCPConsentDenied
	}
	return r.prepare(ctx, o, origin, request.Decision(), request.TransactionID)
}

func (r *MCPReviewRepository) prepare(ctx context.Context, o domain.MCPReviewOwner, origin string, request domain.MCPReviewRequest, transactionID string) (*domain.MCPConsentReview, string, error) {
	if origin != r.origin || !validReviewOwner(o) || (transactionID == "" && !validReviewRequest(o, request)) ||
		(transactionID != "" && (!mcpCanonicalID(request.Consent.AgentID) || !mcpValidRoomSet(request.Consent.RoomIDs))) {
		return nil, "", ErrMCPConsentDenied
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, "", ErrMCPConsentUnavailable
	}
	var secret [32]byte
	if _, err = rand.Read(secret[:]); err != nil {
		return nil, "", ErrMCPConsentUnavailable
	}
	digest := reviewDigest(secret)
	request.Consent.RoomIDs = append([]string(nil), request.Consent.RoomIDs...)
	request.Consent.GrantExpiresAt = request.Consent.GrantExpiresAt.Truncate(time.Microsecond)
	review := domain.MCPConsentReview{ID: id.String(), ASTransactionID: transactionID, Request: request}
	c := &review.Request.Consent
	err = r.consents.sessions.withUserLock(ctx, o.OwnerID, func(tx pgx.Tx) error {
		owner, err := reviewCurrentOwner(ctx, tx, o)
		if err != nil {
			return err
		}
		if err = reserveReviewCapacity(ctx, tx, o.OwnerID, c.AgentID); err != nil {
			return err
		}
		var boundID, boundExpires any
		if transactionID != "" {
			var expiry time.Time
			if err = tx.QueryRow(ctx, `SELECT issuer,subject,client_id,resource_uri,expires_at FROM public.mcp_resolve_as_review_start($1::uuid,$2::uuid,$3)`, transactionID, o.OwnerID, owner.version).Scan(&c.Principal.Issuer, &c.Principal.Subject, &c.Principal.ClientID, &c.Principal.Resource, &expiry); err != nil {
				return reviewStorageError(err)
			}
			boundID, boundExpires = transactionID, expiry
			if !validReviewRequest(o, review.Request) {
				return ErrMCPConsentDenied
			}
		}
		if request.Prior != (domain.MCPConsentRenewal{}) {
			if err = lockConsentDevices(ctx, tx, o.OwnerID, owner.family); err != nil {
				return err
			}
			if err = lockConsentRenewalPrior(ctx, tx, o.OwnerID, c.AgentID, request.Prior, false); err != nil {
				return err
			}
		}
		priorID, priorEpoch, priorVersion := reviewPriorArgs(request.Prior)
		const query = `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_owner_reviews
(id,challenge_digest,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,
origin,scope,room_ids,grant_expires_at,prior_grant_id,prior_epoch,prior_grant_version,created_at,expires_at,retain_until,as_transaction_id)
SELECT $1::uuid,$2,owned.owner_user_id,agent.id,link.id,$3::uuid,$4,agent.credential_version,
$5,$6,$7::uuid[],$8,$16::uuid,$17::bigint,$18::bigint,ts.now,
least(ts.now+interval '2 minutes',$8::timestamptz,$9::timestamptz,$19::timestamptz,$21::timestamptz),ts.now+interval '10 minutes',$20::uuid
FROM mcp_agent_accounts owned JOIN users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
JOIN mcp_principal_links link ON link.owner_user_id=owned.owner_user_id CROSS JOIN ts
WHERE owned.owner_user_id=$10::uuid AND agent.id=$11::uuid AND owned.revoked_at IS NULL
AND link.issuer=$12 AND link.subject=$13 AND link.oauth_client_id=$14 AND link.resource_uri=$15
AND link.revoked_at IS NULL AND link.owner_credential_version=$4
AND $8::timestamptz>ts.now AND $8::timestamptz<=ts.now+interval '720 hours' AND $9::timestamptz>ts.now AND $19::timestamptz>ts.now
AND NOT EXISTS(SELECT 1 FROM mcp_pending_consents p WHERE p.agent_user_id=agent.id AND p.cancelled_at IS NULL AND p.redeemed_at IS NULL AND p.expires_at>ts.now)
AND (
 ($16::uuid IS NULL AND NOT EXISTS(SELECT 1 FROM mcp_grants g WHERE g.agent_user_id=agent.id)
  AND NOT EXISTS(SELECT 1 FROM mcp_agent_principal_history h WHERE h.agent_user_id=agent.id))
 OR ($16::uuid IS NOT NULL AND EXISTS (SELECT 1 FROM mcp_agent_principal_history h WHERE h.agent_user_id=agent.id
     AND h.owner_user_id=owned.owner_user_id AND h.principal_digest=mcp_agent_principal_digest(link.issuer,link.subject,link.oauth_client_id,link.resource_uri)))
)
FOR SHARE OF owned,agent,link
RETURNING grant_expires_at,created_at,expires_at`
		err = tx.QueryRow(ctx, query, review.ID, digest[:], owner.family, owner.version, r.origin, c.Scope, c.RoomIDs, c.GrantExpiresAt, owner.expiresAt,
			o.OwnerID, c.AgentID, c.Principal.Issuer, c.Principal.Subject, c.Principal.ClientID, c.Principal.Resource,
			priorID, priorEpoch, priorVersion, o.AccessExpiresAt, boundID, boundExpires).Scan(&review.Request.Consent.GrantExpiresAt, &review.CreatedAt, &review.ExpiresAt)
		if err != nil {
			return reviewStorageError(err)
		}
		return checkConsentExpiry(ctx, tx, review.ExpiresAt)
	})
	if err != nil {
		return nil, "", consentError(err)
	}
	return &review, reviewChallengePrefix + base64.RawURLEncoding.EncodeToString(secret[:]), nil
}

func reserveReviewCapacity(ctx context.Context, tx pgx.Tx, ownerID, agentID string) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('auth.mcp.owner-reviews',0))"); err != nil {
		return ErrMCPConsentUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE mcp_owner_reviews SET cancelled_at=clock_timestamp()
WHERE owner_user_id=$1::uuid AND agent_user_id=$2::uuid AND cancelled_at IS NULL AND pending_intent_id IS NULL AND bound_pending_intent_id IS NULL AND expires_at<=clock_timestamp()`, ownerID, agentID); err != nil {
		return ErrMCPConsentUnavailable
	}
	if _, err := tx.Exec(ctx, `WITH expired AS (SELECT id FROM mcp_owner_reviews WHERE retain_until<=clock_timestamp()
ORDER BY retain_until LIMIT $1 FOR UPDATE SKIP LOCKED) DELETE FROM mcp_owner_reviews r USING expired e WHERE r.id=e.id`, consentCleanup); err != nil {
		return ErrMCPConsentUnavailable
	}
	var total, perOwner int
	if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE owner_user_id=$1::uuid AND cancelled_at IS NULL AND pending_intent_id IS NULL AND bound_pending_intent_id IS NULL AND expires_at>clock_timestamp()) FROM mcp_owner_reviews`, ownerID).Scan(&total, &perOwner); err != nil {
		return ErrMCPConsentUnavailable
	}
	if total >= consentGlobalLimit || perOwner >= consentOwnerLimit {
		return ErrMCPConsentDenied
	}
	return nil
}

// Claim consumes the one-use challenge before the expensive password check.
// A failure burns the review; a new explicit review is required. Only the
// locked stored request is returned, never a caller's revised room/AS body.
func (r *MCPReviewRepository) Claim(ctx context.Context, o domain.MCPReviewOwner, origin, reviewID, challenge string) (*domain.MCPReviewClaim, error) {
	return r.claim(ctx, o, origin, reviewID, challenge, false, false)
}

// ClaimBound consumes only the exact AS-bound challenge under the current
// owner lock. It is not password evidence or a pending/ordinary consent.
func (r *MCPReviewRepository) ClaimBound(ctx context.Context, o domain.MCPReviewOwner, origin, reviewID, challenge string) (*domain.MCPReviewClaim, error) {
	return r.claim(ctx, o, origin, reviewID, challenge, true, false)
}

// ClaimBoundInitial rejects stored renewal reviews before any one-use claim.
func (r *MCPReviewRepository) ClaimBoundInitial(ctx context.Context, o domain.MCPReviewOwner, origin, reviewID, challenge string) (*domain.MCPReviewClaim, error) {
	return r.claim(ctx, o, origin, reviewID, challenge, true, true)
}

func (r *MCPReviewRepository) claim(ctx context.Context, o domain.MCPReviewOwner, origin, reviewID, challenge string, bound, initialOnly bool) (*domain.MCPReviewClaim, error) {
	secret, ok := parseReviewChallenge(challenge)
	if !ok || origin != r.origin || !validReviewOwner(o) || !mcpCanonicalID(reviewID) {
		return nil, ErrMCPConsentDenied
	}
	claim := domain.MCPReviewClaim{ID: reviewID, Origin: r.origin, Digest: reviewDigest(secret)}
	c, p := &claim.Request.Consent, &claim.Request.Prior
	err := r.consents.sessions.withUserLock(ctx, o.OwnerID, func(tx pgx.Tx) error {
		owner, err := reviewCurrentOwner(ctx, tx, o)
		if err != nil {
			return err
		}
		const query = `SELECT r.agent_user_id::text,link.issuer,link.subject,link.oauth_client_id,link.resource_uri,r.scope,r.room_ids::text[],r.grant_expires_at,
coalesce(r.prior_grant_id::text,''),coalesce(r.prior_epoch,0),coalesce(r.prior_grant_version,0),coalesce(r.as_transaction_id::text,'')
FROM mcp_owner_reviews r
JOIN mcp_agent_accounts owned ON owned.agent_user_id=r.agent_user_id AND owned.owner_user_id=r.owner_user_id
JOIN users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
JOIN mcp_principal_links link ON link.id=r.principal_link_id AND link.owner_user_id=r.owner_user_id
WHERE r.id=$1::uuid AND r.challenge_digest=$2 AND r.owner_user_id=$3::uuid AND r.session_family_id=$4::uuid AND r.owner_credential_version=$5
AND r.origin=$6 AND (r.as_transaction_id IS NOT NULL)=$7::boolean AND (NOT $8::boolean OR r.prior_grant_id IS NULL) AND r.claimed_at IS NULL AND r.cancelled_at IS NULL AND r.pending_intent_id IS NULL AND r.expires_at>clock_timestamp()
AND owned.revoked_at IS NULL AND agent.credential_version=r.agent_credential_version AND link.revoked_at IS NULL AND link.owner_credential_version=$5
AND NOT EXISTS(SELECT 1 FROM mcp_pending_consents p WHERE p.agent_user_id=r.agent_user_id AND p.cancelled_at IS NULL AND p.redeemed_at IS NULL AND p.expires_at>clock_timestamp())
AND (r.prior_grant_id IS NOT NULL OR (
    NOT EXISTS(SELECT 1 FROM mcp_grants g WHERE g.agent_user_id=r.agent_user_id)
    AND NOT EXISTS(SELECT 1 FROM mcp_agent_principal_history h WHERE h.agent_user_id=r.agent_user_id)
))
FOR UPDATE OF r FOR SHARE OF owned,agent,link`
		err = tx.QueryRow(ctx, query, reviewID, claim.Digest[:], o.OwnerID, owner.family, owner.version, r.origin, bound, initialOnly).
			Scan(&c.AgentID, &c.Principal.Issuer, &c.Principal.Subject, &c.Principal.ClientID, &c.Principal.Resource, &c.Scope, &c.RoomIDs, &c.GrantExpiresAt,
				&p.PriorGrantID, &p.PriorEpoch, &p.PriorVersion, &claim.ASTransactionID)
		if err != nil {
			return reviewStorageError(err)
		}
		if !validReviewRequest(o, claim.Request) {
			return ErrMCPConsentDenied
		}
		if *p != (domain.MCPConsentRenewal{}) {
			if err = lockConsentDevices(ctx, tx, o.OwnerID, owner.family); err != nil {
				return err
			}
			if err = lockConsentRenewalPrior(ctx, tx, o.OwnerID, c.AgentID, *p, false); err != nil {
				return err
			}
		}
		if bound {
			if !mcpCanonicalID(claim.ASTransactionID) {
				return ErrMCPConsentDenied
			}
			var claimed *time.Time
			if err = tx.QueryRow(ctx, `SELECT public.mcp_claim_as_bound_review($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)`, reviewID, o.OwnerID, o.SessionID, owner.family, owner.version, r.origin, claim.Digest[:], o.AccessExpiresAt).Scan(&claimed); err != nil {
				return reviewStorageError(err)
			}
			if claimed == nil {
				return ErrMCPConsentDenied
			}
			claim.BoundClaimedAt = *claimed
			return nil
		}
		tag, err := tx.Exec(ctx, `UPDATE mcp_owner_reviews SET claimed_at=clock_timestamp()
WHERE id=$1::uuid AND claimed_at IS NULL AND cancelled_at IS NULL AND pending_intent_id IS NULL AND expires_at>clock_timestamp() AND $2::timestamptz>clock_timestamp()`,
			reviewID, o.AccessExpiresAt)
		if err != nil {
			return reviewStorageError(err)
		}
		if tag.RowsAffected() != 1 {
			return ErrMCPConsentDenied
		}
		return nil
	})
	if err != nil {
		return nil, consentError(err)
	}
	return &claim, nil
}

// BeginReviewedConfirmed uses the same bounded current-password confirmation
// and atomically links the exact claimed review to the newly stored pending
// intent. It does not expose a grant or AS authorization.
func (r *MCPReviewRepository) BeginReviewedConfirmed(ctx context.Context, confirmation domain.MCPConsentConfirmation, claim domain.MCPReviewClaim) (*domain.MCPPendingConsent, string, error) {
	if claim.Origin != r.origin || !mcpCanonicalID(claim.ID) || claim.Digest == ([32]byte{}) || claim.ASTransactionID != "" || !claim.BoundClaimedAt.IsZero() {
		return nil, "", ErrMCPConsentDenied
	}
	owner := domain.MCPReviewOwner{OwnerID: confirmation.OwnerID, SessionID: confirmation.SessionID, SessionFamilyID: confirmation.SessionFamilyID,
		CredentialVersion: confirmation.CredentialVersion, AccessExpiresAt: confirmation.AccessExpiresAt}
	if !validReviewRequest(owner, claim.Request) {
		return nil, "", ErrMCPConsentDenied
	}
	return r.consents.beginConfirmed(ctx, confirmation, claim.Request.Consent, claim.Request.Prior, &claim)
}

// lockedReview matches the exact stored review after actual password proof,
// under the same owner advisory lock as pending creation. There is no
// request-body override: mismatched claim fields cannot authorize anything.
func lockedReview(ctx context.Context, tx pgx.Tx, confirmation domain.MCPConsentConfirmation, claim domain.MCPReviewClaim) error {
	c, p := claim.Request.Consent, claim.Request.Prior
	priorID, priorEpoch, priorVersion := reviewPriorArgs(p)
	var matched string
	err := tx.QueryRow(ctx, `SELECT r.id::text FROM mcp_owner_reviews r
JOIN mcp_principal_links link ON link.id=r.principal_link_id AND link.owner_user_id=r.owner_user_id
WHERE r.id=$1::uuid AND r.challenge_digest=$2 AND r.owner_user_id=$3::uuid AND r.session_family_id=$4::uuid AND r.owner_credential_version=$5
AND r.origin=$6 AND r.agent_user_id=$7::uuid AND link.issuer=$8 AND link.subject=$9 AND link.oauth_client_id=$10 AND link.resource_uri=$11
AND r.scope=$12 AND r.room_ids=$13::uuid[] AND r.grant_expires_at=$14::timestamptz
AND r.prior_grant_id IS NOT DISTINCT FROM $15::uuid AND r.prior_epoch IS NOT DISTINCT FROM $16::bigint AND r.prior_grant_version IS NOT DISTINCT FROM $17::bigint
AND r.as_transaction_id IS NULL AND r.claimed_at IS NOT NULL AND r.claimed_at<=$18::timestamptz AND r.cancelled_at IS NULL AND r.pending_intent_id IS NULL AND r.expires_at>clock_timestamp()
FOR UPDATE OF r`, claim.ID, claim.Digest[:], confirmation.OwnerID, confirmation.SessionFamilyID, confirmation.CredentialVersion,
		claim.Origin, c.AgentID, c.Principal.Issuer, c.Principal.Subject, c.Principal.ClientID, c.Principal.Resource,
		c.Scope, c.RoomIDs, c.GrantExpiresAt, priorID, priorEpoch, priorVersion, confirmation.PasswordVerifiedAt).Scan(&matched)
	if err != nil {
		return reviewStorageError(err)
	}
	if matched != claim.ID {
		return ErrMCPConsentDenied
	}
	return nil
}

func linkReviewPending(ctx context.Context, tx pgx.Tx, reviewID, pendingID string) error {
	tag, err := tx.Exec(ctx, `UPDATE mcp_owner_reviews SET pending_intent_id=$2::uuid
WHERE id=$1::uuid AND claimed_at IS NOT NULL AND cancelled_at IS NULL AND pending_intent_id IS NULL AND expires_at>clock_timestamp()`, reviewID, pendingID)
	if err != nil {
		return reviewStorageError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrMCPConsentDenied
	}
	return nil
}

// Status allows only the exact current login family to read nonauthorizing
// status. A lost confirmation response is not a request to resend passwords.
func (r *MCPReviewRepository) Status(ctx context.Context, o domain.MCPReviewOwner, origin, reviewID string) (*domain.MCPReviewStatus, error) {
	if origin != r.origin || !validReviewOwner(o) || !mcpCanonicalID(reviewID) {
		return nil, ErrMCPConsentDenied
	}
	var status domain.MCPReviewStatus
	err := r.consents.sessions.withUserLock(ctx, o.OwnerID, func(tx pgx.Tx) error {
		owner, err := reviewCurrentOwner(ctx, tx, o)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT CASE WHEN pending_intent_id IS NOT NULL THEN 'pending'
WHEN cancelled_at IS NOT NULL THEN 'cancelled' WHEN expires_at<=clock_timestamp() THEN 'expired'
WHEN claimed_at IS NOT NULL THEN 'claimed' ELSE 'ready' END,coalesce(pending_intent_id::text,'')
FROM mcp_owner_reviews WHERE id=$1::uuid AND owner_user_id=$2::uuid AND session_family_id=$3::uuid AND owner_credential_version=$4 AND origin=$5
AND as_transaction_id IS NULL AND retain_until>clock_timestamp()`, reviewID, o.OwnerID, owner.family, owner.version, r.origin).Scan(&status.State, &status.PendingID)
		if err != nil {
			return reviewStorageError(err)
		}
		return nil
	})
	if err != nil {
		return nil, consentError(err)
	}
	return &status, nil
}

// Cancel invalidates an unfinished review. It does not revoke a grant or
// cancel a separately committed pending consent.
// BoundStatus exposes only the exact current owner's nonauthorizing bound
// review state. Ordinary Status deliberately excludes bound reviews.
func (r *MCPReviewRepository) BoundStatus(ctx context.Context, o domain.MCPReviewOwner, origin, reviewID string) (*domain.MCPBoundReviewStatus, error) {
	return r.boundStatus(ctx, o, origin, reviewID, false)
}

// BoundInitialStatus preserves the internal renewal-only status boundary.
func (r *MCPReviewRepository) BoundInitialStatus(ctx context.Context, o domain.MCPReviewOwner, origin, reviewID string) (*domain.MCPBoundReviewStatus, error) {
	return r.boundStatus(ctx, o, origin, reviewID, true)
}

func (r *MCPReviewRepository) boundStatus(ctx context.Context, o domain.MCPReviewOwner, origin, reviewID string, initialOnly bool) (*domain.MCPBoundReviewStatus, error) {
	if origin != r.origin || !validReviewOwner(o) || !mcpCanonicalID(reviewID) {
		return nil, ErrMCPConsentDenied
	}
	var status domain.MCPBoundReviewStatus
	err := r.consents.sessions.withUserLock(ctx, o.OwnerID, func(tx pgx.Tx) error {
		owner, err := reviewCurrentOwner(ctx, tx, o)
		if err != nil {
			return err
		}
		var state *string
		err = tx.QueryRow(ctx, `SELECT public.mcp_as_bound_review_status($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5,$6)
WHERE NOT $7::boolean OR EXISTS(SELECT 1 FROM mcp_owner_reviews WHERE id=$1::uuid AND owner_user_id=$2::uuid AND session_family_id=$4::uuid AND owner_credential_version=$5 AND origin=$6 AND as_transaction_id IS NOT NULL AND prior_grant_id IS NULL)`, reviewID, o.OwnerID, o.SessionID, owner.family, owner.version, r.origin, initialOnly).Scan(&state)
		if err != nil {
			return reviewStorageError(err)
		}
		if state == nil {
			return ErrMCPConsentDenied
		}
		switch *state {
		case "ready", "claimed", "password_verified", "expired", "cancelled":
			status.State = *state
		case "pending":
			// The fixed status projection already checked exact live pending
			// state. Under the same current-owner lock return only its opaque
			// retained result ID, never a nonce or AS credential.
			err = tx.QueryRow(ctx, `SELECT bound_pending_intent_id::text FROM mcp_owner_reviews WHERE id=$1::uuid AND owner_user_id=$2::uuid AND session_family_id=$3::uuid AND owner_credential_version=$4 AND origin=$5 AND as_transaction_id IS NOT NULL AND bound_pending_intent_id IS NOT NULL`, reviewID, o.OwnerID, owner.family, owner.version, r.origin).Scan(&status.PendingID)
			if err != nil {
				return reviewStorageError(err)
			}
			if !mcpCanonicalID(status.PendingID) {
				return ErrMCPConsentUnavailable
			}
			status.State = *state
		default:
			return ErrMCPConsentUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, consentError(err)
	}
	return &status, nil
}

func (r *MCPReviewRepository) Cancel(ctx context.Context, o domain.MCPReviewOwner, origin, reviewID string) error {
	if origin != r.origin || !validReviewOwner(o) || !mcpCanonicalID(reviewID) {
		return ErrMCPConsentDenied
	}
	err := r.consents.sessions.withUserLock(ctx, o.OwnerID, func(tx pgx.Tx) error {
		owner, err := reviewCurrentOwner(ctx, tx, o)
		if err != nil {
			return err
		}
		var cancelled *time.Time
		err = tx.QueryRow(ctx, `SELECT cancelled_at FROM mcp_owner_reviews
WHERE id=$1::uuid AND owner_user_id=$2::uuid AND session_family_id=$3::uuid AND owner_credential_version=$4 AND origin=$5
AND pending_intent_id IS NULL AND bound_pending_intent_id IS NULL AND retain_until>clock_timestamp() FOR UPDATE`, reviewID, o.OwnerID, owner.family, owner.version, r.origin).Scan(&cancelled)
		if err != nil {
			return reviewStorageError(err)
		}
		if cancelled != nil {
			return nil
		}
		_, err = tx.Exec(ctx, "UPDATE mcp_owner_reviews SET cancelled_at=clock_timestamp() WHERE id=$1::uuid", reviewID)
		if err != nil {
			return reviewStorageError(err)
		}
		return nil
	})
	return consentError(err)
}

func reviewStorageError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return ErrMCPConsentDenied
	}
	return ErrMCPConsentUnavailable
}
