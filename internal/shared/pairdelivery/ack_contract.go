package pairdelivery

import (
	"time"

	"github.com/google/uuid"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairtranscript"
)

type AckRequest struct {
	AccessToken                   string
	Room                          RoomScope
	Intent                        ChallengeIntent
	Nonce                         [32]byte
	Signature, RecipientSignature [64]byte
}

// AckReceipt is the durable registered-device signature receipt only.
// It never proves local key state, MLS update or application admission.
type AckReceipt struct {
	Binding, Manifest, AckDigest [32]byte
	RecipientSignature           [64]byte
	AcknowledgedAt, ExpiresAt    time.Time
}

func DecodeAckFields(p *pb.AckFields) (ChallengeIntent, error) {
	if !CleanMessage(p) || len(p.GetBinding()) != 32 || len(p.GetReference()) != 32 || len(p.GetManifest()) != 32 {
		return ChallengeIntent{}, ErrWire
	}
	f, e := DecodeFields(p.GetFields())
	if e != nil {
		return ChallengeIntent{}, e
	}
	i := ChallengeIntent{Operation: Ack, Role: Recipient, Fields: f, Binding: [32]byte(p.GetBinding()), Reference: [32]byte(p.GetReference()), Manifest: [32]byte(p.GetManifest())}
	return i, ValidateChallengeIntent(i)
}
func EncodeAckFields(i ChallengeIntent) *pb.AckFields {
	return &pb.AckFields{Fields: EncodeFields(i.Fields), Binding: append([]byte(nil), i.Binding[:]...), Reference: append([]byte(nil), i.Reference[:]...), Manifest: append([]byte(nil), i.Manifest[:]...)}
}
func DecodeRecipientSignature(s []byte) ([64]byte, error) {
	if len(s) != 64 || [64]byte(s) == ([64]byte{}) {
		return [64]byte{}, ErrWire
	}
	return [64]byte(s), nil
}

// ExpectedAckDigest derives the stable identity from the exact recipient
// intent and independently authenticated room participants, not an Auth
// response or a caller-provided digest.
func ExpectedAckDigest(i ChallengeIntent, room, owner, recipient uuid.UUID) ([32]byte, error) {
	if i.Operation != Ack || i.Role != Recipient || ValidateChallengeIntent(i) != nil {
		return [32]byte{}, ErrWire
	}
	return pairtranscript.AckDigest(pairtranscript.AckIdentity{Binding: i.Binding, Manifest: i.Manifest, Reference: i.Reference, Room: room, Group: i.Fields.GroupID, OwnerUser: owner, OwnerDevice: i.Fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: i.Fields.RecipientDeviceID, OwnerTrust: i.Fields.OwnerTrust, RecipientTrust: i.Fields.RecipientTrust})
}
func ValidateAckReceipt(r AckReceipt, i ChallengeIntent, sig [64]byte, room, owner, recipient uuid.UUID) error {
	expected, e := ExpectedAckDigest(i, room, owner, recipient)
	if e != nil || r.AckDigest != expected {
		return ErrWire
	}
	if i.Operation != Ack || i.Role != Recipient || r.Binding != i.Binding || r.Manifest != i.Manifest || r.AckDigest == ([32]byte{}) || sig == ([64]byte{}) || r.RecipientSignature != sig || r.AcknowledgedAt.IsZero() || !r.ExpiresAt.After(r.AcknowledgedAt) || r.ExpiresAt.After(r.AcknowledgedAt.Add(24*time.Hour)) {
		return ErrWire
	}
	return nil
}
func EncodeAckReceipt(r AckReceipt) *pb.AckReceipt {
	return &pb.AckReceipt{Binding: append([]byte(nil), r.Binding[:]...), Manifest: append([]byte(nil), r.Manifest[:]...), AckDigest: append([]byte(nil), r.AckDigest[:]...), RecipientSignature: append([]byte(nil), r.RecipientSignature[:]...), AcknowledgedAtUnixMicros: r.AcknowledgedAt.UnixMicro(), ExpiresAtUnixMicros: r.ExpiresAt.UnixMicro()}
}
func DecodeAckReceipt(p *pb.AckReceipt, i ChallengeIntent, sig [64]byte, room, owner, recipient uuid.UUID) (AckReceipt, error) {
	if !CleanMessage(p) || len(p.GetBinding()) != 32 || len(p.GetManifest()) != 32 || len(p.GetAckDigest()) != 32 || len(p.GetRecipientSignature()) != 64 || p.GetAcknowledgedAtUnixMicros() <= 0 {
		return AckReceipt{}, ErrWire
	}
	r := AckReceipt{Binding: [32]byte(p.GetBinding()), Manifest: [32]byte(p.GetManifest()), AckDigest: [32]byte(p.GetAckDigest()), RecipientSignature: [64]byte(p.GetRecipientSignature()), AcknowledgedAt: time.UnixMicro(p.GetAcknowledgedAtUnixMicros()), ExpiresAt: time.UnixMicro(p.GetExpiresAtUnixMicros())}
	if e := ValidateAckReceipt(r, i, sig, room, owner, recipient); e != nil {
		return AckReceipt{}, e
	}
	return r, nil
}
