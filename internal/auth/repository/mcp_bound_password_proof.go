package repository

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

// RecordBoundPasswordProof persists only the trusted current-password snapshot
// after rechecking the exact bound review, session, principal and AS claim.
// This never creates pending consent, a grant, session or token.
func (r *MCPReviewRepository) RecordBoundPasswordProof(ctx context.Context, confirmation domain.MCPConsentConfirmation, claim domain.MCPReviewClaim) error {
	return r.withBoundPasswordContext(ctx, confirmation, claim, func(tx pgx.Tx, owner consentOwner) error {
		o := confirmation
		var recorded *time.Time
		err := tx.QueryRow(ctx, `SELECT public.mcp_record_as_bound_password_proof($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6,$7,$8,$9,$10,$11)`, claim.ID, claim.ASTransactionID, o.OwnerID, o.SessionID, owner.family, owner.version, r.origin, claim.Digest[:], claim.BoundClaimedAt, confirmation.PasswordVerifiedAt, confirmation.AccessExpiresAt).Scan(&recorded)
		if err != nil {
			return reviewStorageError(err)
		}
		if recorded == nil {
			return ErrMCPConsentDenied
		}
		return checkConsentExpiry(ctx, tx, owner.expiresAt)
	})
}

// withBoundPasswordContext shares exact current-owner, review and renewal
// validation under one owner transaction. Its callback may only use this tx.
func (r *MCPReviewRepository) withBoundPasswordContext(ctx context.Context, confirmation domain.MCPConsentConfirmation, claim domain.MCPReviewClaim, write func(pgx.Tx, consentOwner) error) error {
	o := domain.MCPReviewOwner{OwnerID: confirmation.OwnerID, SessionID: confirmation.SessionID, SessionFamilyID: confirmation.SessionFamilyID,
		CredentialVersion: confirmation.CredentialVersion, AccessExpiresAt: confirmation.AccessExpiresAt}
	now := time.Now()
	if claim.Origin != r.origin || !mcpCanonicalID(claim.ID) || !mcpCanonicalID(claim.ASTransactionID) || claim.Digest == ([32]byte{}) || claim.BoundClaimedAt.IsZero() ||
		!validReviewOwner(o) || !validReviewRequest(o, claim.Request) || confirmation.PasswordVerifiedAt.Before(claim.BoundClaimedAt) || confirmation.PasswordVerifiedAt.After(now) || !now.Before(confirmation.PasswordVerifiedAt.Add(30*time.Second)) {
		return ErrMCPConsentDenied
	}
	err := r.consents.sessions.withUserLock(ctx, o.OwnerID, func(tx pgx.Tx) error {
		owner, err := reviewCurrentOwner(ctx, tx, o)
		if err != nil {
			return err
		}
		c, p := claim.Request.Consent, claim.Request.Prior
		priorID, priorEpoch, priorVersion := reviewPriorArgs(p)
		var matched string
		err = tx.QueryRow(ctx, `SELECT r.id::text FROM mcp_owner_reviews r
JOIN mcp_principal_links link ON link.id=r.principal_link_id AND link.owner_user_id=r.owner_user_id
WHERE r.id=$1::uuid AND r.challenge_digest=$2 AND r.owner_user_id=$3::uuid AND r.session_family_id=$4::uuid AND r.owner_credential_version=$5
AND r.origin=$6 AND r.agent_user_id=$7::uuid AND link.issuer=$8 AND link.subject=$9 AND link.oauth_client_id=$10 AND link.resource_uri=$11
AND r.scope=$12 AND r.room_ids=$13::uuid[] AND r.grant_expires_at=$14::timestamptz
AND r.prior_grant_id IS NOT DISTINCT FROM $15::uuid AND r.prior_epoch IS NOT DISTINCT FROM $16::bigint AND r.prior_grant_version IS NOT DISTINCT FROM $17::bigint
AND r.as_transaction_id=$18::uuid AND r.claimed_at IS NULL AND r.cancelled_at IS NULL AND r.pending_intent_id IS NULL AND r.expires_at>clock_timestamp()
FOR UPDATE OF r`, claim.ID, claim.Digest[:], o.OwnerID, owner.family, owner.version, r.origin, c.AgentID, c.Principal.Issuer, c.Principal.Subject, c.Principal.ClientID, c.Principal.Resource, c.Scope, c.RoomIDs, c.GrantExpiresAt, priorID, priorEpoch, priorVersion, claim.ASTransactionID).Scan(&matched)
		if err != nil {
			return reviewStorageError(err)
		}
		if matched != claim.ID {
			return ErrMCPConsentDenied
		}
		if p != (domain.MCPConsentRenewal{}) {
			if err = lockConsentDevices(ctx, tx, o.OwnerID, owner.family); err != nil {
				return err
			}
			if err = lockConsentRenewalPrior(ctx, tx, o.OwnerID, c.AgentID, p, false); err != nil {
				return err
			}
		}
		if err = checkConsentConfirmationFreshness(ctx, tx, confirmation); err != nil {
			return err
		}
		if err = write(tx, owner); err != nil {
			return err
		}
		if err = checkConsentConfirmationFreshness(ctx, tx, confirmation); err != nil {
			return err
		}
		return checkConsentExpiry(ctx, tx, owner.expiresAt)
	})
	return consentError(err)
}
