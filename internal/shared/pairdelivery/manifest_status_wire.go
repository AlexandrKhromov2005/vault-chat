package pairdelivery

import (
	"time"

	"github.com/google/uuid"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
)

func DecodeOwnerManifestStatusFields(p *pb.OwnerManifestStatusFields) (ChallengeIntent, error) {
	if !CleanMessage(p) || len(p.GetBinding()) != 32 || len(p.GetReference()) != 32 || len(p.GetManifest()) != 32 {
		return ChallengeIntent{}, ErrWire
	}
	f, e := DecodeFields(p.GetFields())
	if e != nil {
		return ChallengeIntent{}, e
	}
	i := ChallengeIntent{Operation: ManifestStatus, Role: Owner, Fields: f, Binding: [32]byte(p.GetBinding()), Reference: [32]byte(p.GetReference()), Manifest: [32]byte(p.GetManifest())}
	return i, ValidateChallengeIntent(i)
}

func EncodeOwnerManifestStatusFields(i ChallengeIntent) *pb.OwnerManifestStatusFields {
	return &pb.OwnerManifestStatusFields{Fields: EncodeFields(i.Fields), Binding: append([]byte(nil), i.Binding[:]...), Reference: append([]byte(nil), i.Reference[:]...), Manifest: append([]byte(nil), i.Manifest[:]...)}
}

func EncodeManifestObservation(o ManifestObservation) *pb.ManifestObservationResult {
	p := &pb.ManifestObservationResult{RoomId: o.RoomID.String(), OwnerUserId: o.OwnerUserID.String(), RecipientUserId: o.RecipientUserID.String(), Fields: EncodeOwnerManifestStatusFields(o.Intent), Epoch: o.Epoch, PublishedAtUnixMicros: o.PublishedAt.UnixMicro(), ObservedAtUnixMicros: o.ObservedAt.UnixMicro(), ExpiresAtUnixMicros: o.ExpiresAt.UnixMicro()}
	switch o.Phase {
	case ManifestPublished:
		p.Phase = pb.ManifestObservationPhase_MANIFEST_OBSERVATION_PHASE_PUBLISHED
	case ManifestAcknowledged:
		p.Phase = pb.ManifestObservationPhase_MANIFEST_OBSERVATION_PHASE_ACKNOWLEDGED
	}
	if o.Ack != nil {
		p.Ack = EncodeAckReceipt(*o.Ack)
	}
	return p
}

func DecodeManifestObservation(p *pb.ManifestObservationResult, i ChallengeIntent, room, owner, recipient uuid.UUID) (ManifestObservation, error) {
	if !CleanMessage(p) || p.GetRoomId() != room.String() || p.GetOwnerUserId() != owner.String() || p.GetRecipientUserId() != recipient.String() || p.GetPublishedAtUnixMicros() <= 0 || p.GetObservedAtUnixMicros() <= 0 || p.GetExpiresAtUnixMicros() <= 0 {
		return ManifestObservation{}, ErrWire
	}
	ri, e := DecodeOwnerManifestStatusFields(p.GetFields())
	if e != nil {
		return ManifestObservation{}, e
	}
	o := ManifestObservation{RoomID: room, OwnerUserID: owner, RecipientUserID: recipient, Intent: ri, Epoch: p.GetEpoch(), PublishedAt: time.UnixMicro(p.GetPublishedAtUnixMicros()), ObservedAt: time.UnixMicro(p.GetObservedAtUnixMicros()), ExpiresAt: time.UnixMicro(p.GetExpiresAtUnixMicros())}
	switch p.GetPhase() {
	case pb.ManifestObservationPhase_MANIFEST_OBSERVATION_PHASE_PUBLISHED:
		o.Phase = ManifestPublished
	case pb.ManifestObservationPhase_MANIFEST_OBSERVATION_PHASE_ACKNOWLEDGED:
		o.Phase = ManifestAcknowledged
	default:
		return ManifestObservation{}, ErrWire
	}
	if a := p.GetAck(); a != nil {
		if !CleanMessage(a) || len(a.GetBinding()) != 32 || len(a.GetManifest()) != 32 || len(a.GetAckDigest()) != 32 || len(a.GetRecipientSignature()) != 64 || a.GetAcknowledgedAtUnixMicros() <= 0 || a.GetExpiresAtUnixMicros() <= 0 {
			return ManifestObservation{}, ErrWire
		}
		o.Ack = &AckReceipt{Binding: [32]byte(a.GetBinding()), Manifest: [32]byte(a.GetManifest()), AckDigest: [32]byte(a.GetAckDigest()), RecipientSignature: [64]byte(a.GetRecipientSignature()), AcknowledgedAt: time.UnixMicro(a.GetAcknowledgedAtUnixMicros()), ExpiresAt: time.UnixMicro(a.GetExpiresAtUnixMicros())}
	}
	if e = ValidateManifestObservation(o, i, room, owner, recipient); e != nil {
		return ManifestObservation{}, e
	}
	return o, nil
}
