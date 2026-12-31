package repository

import (
	"context"
	"crypto/rand"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

// BeginBoundPendingConfirmed atomically records current-password evidence
// and creates only its exact nonauthorizing bound pending intent. The caller
// is trusted Auth with a current-password snapshot from the same request.
// This repository-only operation has no service or wire endpoint. A prior
// proof-only state cannot be upgraded and no raw nonce is returned.
func (r *MCPReviewRepository) BeginBoundPendingConfirmed(ctx context.Context, confirmation domain.MCPConsentConfirmation, claim domain.MCPReviewClaim) (string, error) {
	pendingID, err := uuid.NewRandom()
	if err != nil {
		return "", ErrMCPConsentUnavailable
	}
	grantID, err := uuid.NewRandom()
	if err != nil {
		return "", ErrMCPConsentUnavailable
	}
	var secret [32]byte
	if _, err = rand.Read(secret[:]); err != nil {
		return "", ErrMCPConsentUnavailable
	}
	digest := consentDigest(secret)
	clear(secret[:])
	err = r.withBoundPasswordContext(ctx, confirmation, claim, func(tx pgx.Tx, owner consentOwner) error {
		if err := reserveConsentCapacity(ctx, tx, confirmation.OwnerID, claim.Request.Consent.AgentID); err != nil {
			return err
		}
		var receipt *string
		err := tx.QueryRow(ctx, `SELECT public.mcp_prepare_bound_pending($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6,$7,$8,$9,$10,$11,$12::uuid,$13::uuid,$14)::text`, claim.ID, claim.ASTransactionID, confirmation.OwnerID, confirmation.SessionID, owner.family, owner.version, r.origin, claim.Digest[:], claim.BoundClaimedAt, confirmation.PasswordVerifiedAt, confirmation.AccessExpiresAt, pendingID.String(), grantID.String(), digest[:]).Scan(&receipt)
		if err != nil {
			return reviewStorageError(err)
		}
		if receipt == nil || *receipt != pendingID.String() {
			return ErrMCPConsentDenied
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return pendingID.String(), nil
}
