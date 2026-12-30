package pairdelivery

import (
	"time"

	"github.com/google/uuid"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
)

type ReadRequest struct {
	AccessToken string
	Room        RoomScope
	Intent      ChallengeIntent
	Nonce       [32]byte
	Signature   [64]byte
}
type ReadResponse struct {
	RoomID, OwnerUserID, RecipientUserID uuid.UUID
	Intent                               ChallengeIntent
	KPWireDigest                         [32]byte
	Epoch                                uint64
	Artifacts                            PublishArtifacts
	PublishedAt, ExpiresAt               time.Time
}

func DecodeReadFields(p *pb.ReadFields) (ChallengeIntent, error) {
	if !CleanMessage(p) || len(p.GetBinding()) != 32 || len(p.GetReference()) != 32 || len(p.GetManifest()) != 32 {
		return ChallengeIntent{}, ErrWire
	}
	f, e := DecodeFields(p.GetFields())
	if e != nil {
		return ChallengeIntent{}, e
	}
	i := ChallengeIntent{Operation: Read, Role: Recipient, Fields: f, Binding: [32]byte(p.GetBinding()), Reference: [32]byte(p.GetReference()), Manifest: [32]byte(p.GetManifest())}
	return i, ValidateChallengeIntent(i)
}
func EncodeReadFields(i ChallengeIntent) *pb.ReadFields {
	return &pb.ReadFields{Fields: EncodeFields(i.Fields), Binding: append([]byte(nil), i.Binding[:]...), Reference: append([]byte(nil), i.Reference[:]...), Manifest: append([]byte(nil), i.Manifest[:]...)}
}

// ValidateReadResponse checks exact typed scope, not the owner's signature.
// Auth verifies the actual registered key under transaction; a real client
// must independently authenticate the owner and MLS material before install.
func ValidateReadResponse(r ReadResponse, i ChallengeIntent, room, owner, recipient uuid.UUID) error {
	if i.Operation != Read || i.Role != Recipient || r.Intent != i || r.RoomID != room || r.OwnerUserID != owner || r.RecipientUserID != recipient || r.KPWireDigest == ([32]byte{}) || r.Epoch != 1 || r.PublishedAt.IsZero() || !r.ExpiresAt.After(r.PublishedAt) || r.ExpiresAt.After(r.PublishedAt.Add(24*time.Hour)) || ValidatePublishArtifacts(r.Artifacts) != nil {
		return ErrWire
	}
	return nil
}
func EncodeReadResponse(r ReadResponse) *pb.ReadResult {
	return &pb.ReadResult{RoomId: r.RoomID.String(), OwnerUserId: r.OwnerUserID.String(), RecipientUserId: r.RecipientUserID.String(), Fields: EncodeReadFields(r.Intent), KpWireDigest: append([]byte(nil), r.KPWireDigest[:]...), Epoch: r.Epoch, Artifacts: EncodePublishArtifacts(r.Artifacts), PublishedAtUnixMicros: r.PublishedAt.UnixMicro(), ExpiresAtUnixMicros: r.ExpiresAt.UnixMicro()}
}
func DecodeReadResponse(p *pb.ReadResult, i ChallengeIntent, room, owner, recipient uuid.UUID) (ReadResponse, error) {
	if !CleanMessage(p) || p.GetRoomId() != room.String() || p.GetOwnerUserId() != owner.String() || p.GetRecipientUserId() != recipient.String() || len(p.GetKpWireDigest()) != 32 || p.GetPublishedAtUnixMicros() <= 0 {
		return ReadResponse{}, ErrWire
	}
	ri, e := DecodeReadFields(p.GetFields())
	if e != nil {
		return ReadResponse{}, e
	}
	a, e := DecodePublishArtifacts(p.GetArtifacts())
	if e != nil {
		return ReadResponse{}, e
	}
	r := ReadResponse{RoomID: room, OwnerUserID: owner, RecipientUserID: recipient, Intent: ri, KPWireDigest: [32]byte(p.GetKpWireDigest()), Epoch: p.GetEpoch(), Artifacts: a, PublishedAt: time.UnixMicro(p.GetPublishedAtUnixMicros()), ExpiresAt: time.UnixMicro(p.GetExpiresAtUnixMicros())}
	return r, ValidateReadResponse(r, i, room, owner, recipient)
}
