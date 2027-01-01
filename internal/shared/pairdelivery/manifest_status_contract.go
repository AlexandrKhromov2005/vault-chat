package pairdelivery

import (
	"time"

	"github.com/google/uuid"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairtranscript"
)

type ManifestPhase uint8

const (
	ManifestPublished ManifestPhase = iota + 1
	ManifestAcknowledged
)

// OwnerManifestStatusRequest is private and owner-only. No caller-supplied
// account, family, deployment or membership; the trusted Chat boundary
// derives RoomScope and Auth independently validates the original bearer.
type OwnerManifestStatusRequest struct {
	AccessToken string
	Room        RoomScope
	Intent      ChallengeIntent
	Nonce       [32]byte
	Signature   [64]byte
}

// ManifestObservation is a typed ledger snapshot, not an admission,
// authorization lifetime or peer-consent proof. No artifact wires or token.
type ManifestObservation struct {
	RoomID, OwnerUserID, RecipientUserID uuid.UUID
	Intent                               ChallengeIntent
	Epoch                                uint64
	Phase                                ManifestPhase
	PublishedAt, ObservedAt, ExpiresAt   time.Time
	Ack                                  *AckReceipt
}

// ValidateManifestObservation binds even an acknowledged response to the
// exact authenticated owner status intent. The repository separately
// verifies actual registered signatures; the stable digest is not a
// substitute for that cryptographic check.
func ValidateManifestObservation(out ManifestObservation, i ChallengeIntent, room, owner, recipient uuid.UUID) error {
	if i.Operation != ManifestStatus || i.Role != Owner || ValidateChallengeIntent(i) != nil ||
		room == uuid.Nil || owner == uuid.Nil || recipient == uuid.Nil || owner == recipient ||
		out.Intent != i || out.RoomID != room || out.OwnerUserID != owner || out.RecipientUserID != recipient ||
		out.Epoch != 1 || out.PublishedAt.UnixMicro() <= 0 ||
		out.ObservedAt.Before(out.PublishedAt) || !out.ExpiresAt.After(out.ObservedAt) ||
		out.ExpiresAt.After(out.PublishedAt.Add(24*time.Hour)) {
		return ErrWire
	}
	switch out.Phase {
	case ManifestPublished:
		if out.Ack != nil {
			return ErrWire
		}
	case ManifestAcknowledged:
		if out.Ack == nil {
			return ErrWire
		}
		a := out.Ack
		digest, err := pairtranscript.AckDigest(pairtranscript.AckIdentity{Binding: i.Binding, Manifest: i.Manifest, Reference: i.Reference,
			Room: room, Group: i.Fields.GroupID, OwnerUser: owner, OwnerDevice: i.Fields.OwnerDeviceID,
			RecipientUser: recipient, RecipientDevice: i.Fields.RecipientDeviceID,
			OwnerTrust: i.Fields.OwnerTrust, RecipientTrust: i.Fields.RecipientTrust})
		if err != nil || a.Binding != i.Binding || a.Manifest != i.Manifest || a.AckDigest != digest ||
			a.RecipientSignature == ([64]byte{}) || a.AcknowledgedAt.Before(out.PublishedAt) ||
			a.AcknowledgedAt.After(out.ObservedAt) || !a.ExpiresAt.Equal(out.ExpiresAt) {
			return ErrWire
		}
	default:
		return ErrWire
	}
	return nil
}
