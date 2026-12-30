package repository

import (
	"context"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

// AckPairDelivery returns only the exact committed registered recipient
// signature receipt. Existing private action verifies both owner and recipient
// signatures, exact current devices/trust, nonce, family, and DB clock.
func (r *SessionRepository) AckPairDelivery(ctx context.Context, s PairAdmissionScope, n [32]byte, outer, inner [64]byte) (pairdelivery.AckReceipt, error) {
	if s.Intent.Operation != validator.PairProofAck || s.Intent.Role != validator.PairProofRecipient {
		return pairdelivery.AckReceipt{}, ErrPairAdmissionInvalid
	}
	out, e := r.acknowledgePairDelivery(ctx, s.private(), n, outer[:], inner[:])
	if e != nil {
		return pairdelivery.AckReceipt{}, pairAdmissionError(e)
	}
	d, e := validator.PairDeliveryAckDigestForIntent(s.Intent)
	if e != nil || out.binding != s.Intent.Binding || out.manifest != s.Intent.Manifest || out.ackDigest != d || out.recipientSignature != inner || out.acknowledgedAt.IsZero() || !out.expiresAt.After(out.acknowledgedAt) {
		return pairdelivery.AckReceipt{}, ErrPairAdmissionUnavailable
	}
	return pairdelivery.AckReceipt{Binding: out.binding, Manifest: out.manifest, AckDigest: out.ackDigest, RecipientSignature: out.recipientSignature, AcknowledgedAt: out.acknowledgedAt, ExpiresAt: out.expiresAt}, nil
}
