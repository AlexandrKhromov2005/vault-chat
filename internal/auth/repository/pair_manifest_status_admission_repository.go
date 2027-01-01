package repository

import (
	"context"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

// ObserveOwnerManifest projects only the committed, proof-bound ledger
// observation. No route, admission permission or current peer session claim.
func (r *SessionRepository) ObserveOwnerManifest(ctx context.Context, s PairAdmissionScope, nonce [32]byte, signature [64]byte) (pairdelivery.ManifestObservation, error) {
	i := s.Intent
	if i.Operation != validator.PairProofManifestStatus || i.Role != validator.PairProofOwner ||
		nonce == ([32]byte{}) || signature == ([64]byte{}) {
		return pairdelivery.ManifestObservation{}, ErrPairAdmissionInvalid
	}
	observed, err := r.observePairManifest(ctx, s.private(), nonce, signature[:])
	if err != nil {
		return pairdelivery.ManifestObservation{}, pairAdmissionError(err)
	}
	if observed.binding != i.Binding || observed.manifest != i.Manifest {
		return pairdelivery.ManifestObservation{}, ErrPairAdmissionUnavailable
	}
	intent := pairdelivery.ChallengeIntent{Operation: pairdelivery.ManifestStatus, Role: pairdelivery.Owner,
		Fields: pairdelivery.TakeFields{GroupID: i.Group, OwnerDeviceID: i.OwnerDevice, RecipientDeviceID: i.RecipientDevice,
			OwnerTrust: i.OwnerTrust, RecipientTrust: i.RecipientTrust},
		Binding: i.Binding, Reference: i.Reference, Manifest: i.Manifest}
	out := pairdelivery.ManifestObservation{RoomID: i.Room, OwnerUserID: i.OwnerUser, RecipientUserID: i.RecipientUser,
		Intent: intent, Epoch: observed.epoch, PublishedAt: observed.publishedAt, ObservedAt: observed.observedAt, ExpiresAt: observed.expiresAt}
	switch observed.phase {
	case pairManifestPublished:
		out.Phase = pairdelivery.ManifestPublished
	case pairManifestAcknowledged:
		out.Phase = pairdelivery.ManifestAcknowledged
	default:
		return pairdelivery.ManifestObservation{}, ErrPairAdmissionUnavailable
	}
	if a := observed.ack; a != nil {
		out.Ack = &pairdelivery.AckReceipt{Binding: a.binding, Manifest: a.manifest, AckDigest: a.ackDigest,
			RecipientSignature: a.recipientSignature, AcknowledgedAt: a.acknowledgedAt, ExpiresAt: a.expiresAt}
	}
	if pairdelivery.ValidateManifestObservation(out, intent, i.Room, i.OwnerUser, i.RecipientUser) != nil {
		return pairdelivery.ManifestObservation{}, ErrPairAdmissionUnavailable
	}
	return out, nil
}
