package repository

import (
	"context"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

// PublishPairDelivery returns only the persisted receipt. Auth validates
// exact signed owner artifacts and the proof in one authoritative transaction.
func (r *SessionRepository) PublishPairDelivery(ctx context.Context, s PairAdmissionScope, n [32]byte, sig [64]byte, a pairdelivery.PublishArtifacts) (pairdelivery.PublishReceipt, error) {
	if s.Intent.Operation != validator.PairProofPublish || s.Intent.Role != validator.PairProofOwner || pairdelivery.ValidatePublishArtifacts(a) != nil {
		return pairdelivery.PublishReceipt{}, ErrPairAdmissionInvalid
	}
	out, e := r.publishBoundPairManifest(ctx, s.private(), n, sig[:], pairPublishArtifacts{commit: a.Commit, welcome: a.Welcome, tree: a.Tree, ownerSignature: a.OwnerSignature[:]})
	if e != nil {
		return pairdelivery.PublishReceipt{}, pairAdmissionError(e)
	}
	receipt := pairdelivery.PublishReceipt{Binding: out.binding, Manifest: out.manifest, PublishedAt: out.publishedAt, ExpiresAt: out.expiresAt}
	if receipt.Binding != s.Intent.Binding || receipt.Manifest != s.Intent.Manifest || receipt.PublishedAt.IsZero() || !receipt.ExpiresAt.After(receipt.PublishedAt) {
		return pairdelivery.PublishReceipt{}, ErrPairAdmissionUnavailable
	}
	return receipt, nil
}
