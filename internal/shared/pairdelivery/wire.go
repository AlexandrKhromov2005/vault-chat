package pairdelivery

import (
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
)

var ErrWire = errors.New("invalid pair delivery wire")

func CleanMessage(m proto.Message) bool {
	return m != nil && m.ProtoReflect().IsValid() && len(m.ProtoReflect().GetUnknown()) == 0
}
func CanonicalUUID(s string) (uuid.UUID, error) {
	u, e := uuid.Parse(s)
	if e != nil || u == uuid.Nil || u.String() != s {
		return uuid.Nil, ErrWire
	}
	return u, nil
}
func DecodeFields(p *pb.TakeFields) (TakeFields, error) {
	if !CleanMessage(p) {
		return TakeFields{}, ErrWire
	}
	g, e := CanonicalUUID(p.GetGroupId())
	if e != nil {
		return TakeFields{}, e
	}
	o, e := CanonicalUUID(p.GetOwnerDeviceId())
	if e != nil {
		return TakeFields{}, e
	}
	r, e := CanonicalUUID(p.GetRecipientDeviceId())
	if e != nil {
		return TakeFields{}, e
	}
	f := TakeFields{g, o, r, p.GetOwnerTrust(), p.GetRecipientTrust()}
	return f, ValidateTakeFields(f)
}
func EncodeFields(f TakeFields) *pb.TakeFields {
	return &pb.TakeFields{GroupId: f.GroupID.String(), OwnerDeviceId: f.OwnerDeviceID.String(), RecipientDeviceId: f.RecipientDeviceID.String(), OwnerTrust: f.OwnerTrust, RecipientTrust: f.RecipientTrust}
}
func DecodeScope(room, peer string) (RoomScope, error) {
	r, e := CanonicalUUID(room)
	if e != nil {
		return RoomScope{}, e
	}
	p, e := CanonicalUUID(peer)
	if e != nil {
		return RoomScope{}, e
	}
	return RoomScope{r, p}, nil
}
func DecodeProof(n, s []byte) ([32]byte, [64]byte, error) {
	if len(n) != 32 || len(s) != 64 {
		return [32]byte{}, [64]byte{}, ErrWire
	}
	nn, ss := [32]byte(n), [64]byte(s)
	if nn == ([32]byte{}) || ss == ([64]byte{}) {
		return [32]byte{}, [64]byte{}, ErrWire
	}
	return nn, ss, nil
}
func EncodeChallenge(c ChallengeResponse) *pb.TakeChallenge {
	return &pb.TakeChallenge{Deployment: c.Deployment.String(), Family: c.Family.String(), RoomId: c.RoomID.String(), OwnerUserId: c.OwnerUserID.String(), RecipientUserId: c.RecipientUserID.String(), IntentDigest: append([]byte(nil), c.IntentDigest[:]...), Nonce: append([]byte(nil), c.Nonce[:]...), ExpiresAtUnixMicros: c.ExpiresAt.UnixMicro()}
}
func DecodeChallenge(p *pb.TakeChallenge, room, actor, peer uuid.UUID) (ChallengeResponse, error) {
	if !CleanMessage(p) {
		return ChallengeResponse{}, ErrWire
	}
	d, e := CanonicalUUID(p.GetDeployment())
	if e != nil {
		return ChallengeResponse{}, e
	}
	f, e := CanonicalUUID(p.GetFamily())
	if e != nil {
		return ChallengeResponse{}, e
	}
	if p.GetRoomId() != room.String() || p.GetOwnerUserId() != actor.String() || p.GetRecipientUserId() != peer.String() || len(p.GetIntentDigest()) != 32 || len(p.GetNonce()) != 32 || p.GetExpiresAtUnixMicros() <= 0 {
		return ChallengeResponse{}, ErrWire
	}
	digest, nonce := [32]byte(p.GetIntentDigest()), [32]byte(p.GetNonce())
	if digest == ([32]byte{}) || nonce == ([32]byte{}) {
		return ChallengeResponse{}, ErrWire
	}
	return ChallengeResponse{Deployment: d, Family: f, RoomID: room, OwnerUserID: actor, RecipientUserID: peer, IntentDigest: digest, Nonce: nonce, ExpiresAt: time.UnixMicro(p.GetExpiresAtUnixMicros())}, nil
}
func EncodeTake(r TakeResponse) *pb.TakeResult {
	return &pb.TakeResult{Binding: append([]byte(nil), r.Binding[:]...), Reference: append([]byte(nil), r.Reference[:]...), WireDigest: append([]byte(nil), r.WireDigest[:]...), RoomId: r.RoomID.String(), GroupId: r.GroupID.String(), PeerUserId: r.PeerUserID.String(), PeerDeviceId: r.PeerDeviceID.String(), TrustVersion: r.TrustVersion, Wire: append([]byte(nil), r.Wire...), NotBeforeUnixMicros: r.NotBefore.UnixMicro(), NotAfterUnixMicros: r.NotAfter.UnixMicro(), BoundAtUnixMicros: r.BoundAt.UnixMicro(), ExpiresAtUnixMicros: r.ExpiresAt.UnixMicro()}
}
func DecodeTake(p *pb.TakeResult, scope RoomScope, f TakeFields) (TakeResponse, error) {
	if !CleanMessage(p) || p.GetRoomId() != scope.RoomID.String() || p.GetGroupId() != f.GroupID.String() || p.GetPeerUserId() != scope.PeerUserID.String() || p.GetPeerDeviceId() != f.RecipientDeviceID.String() || p.GetTrustVersion() != f.RecipientTrust || len(p.GetBinding()) != 32 || len(p.GetReference()) != 32 || len(p.GetWireDigest()) != 32 || len(p.GetWire()) == 0 || len(p.GetWire()) > 16384 {
		return TakeResponse{}, ErrWire
	}
	b, r, d := [32]byte(p.GetBinding()), [32]byte(p.GetReference()), [32]byte(p.GetWireDigest())
	if b == ([32]byte{}) || r == ([32]byte{}) || sha256.Sum256(p.GetWire()) != d {
		return TakeResponse{}, ErrWire
	}
	nb, na, at, ex := time.UnixMicro(p.GetNotBeforeUnixMicros()), time.UnixMicro(p.GetNotAfterUnixMicros()), time.UnixMicro(p.GetBoundAtUnixMicros()), time.UnixMicro(p.GetExpiresAtUnixMicros())
	if p.GetBoundAtUnixMicros() <= 0 || nb.After(at) || !ex.After(at) || ex.After(at.Add(24*time.Hour)) || ex.After(na.Add(-24*time.Hour)) {
		return TakeResponse{}, ErrWire
	}
	return TakeResponse{Binding: b, Reference: r, WireDigest: d, RoomID: scope.RoomID, GroupID: f.GroupID, PeerUserID: scope.PeerUserID, PeerDeviceID: f.RecipientDeviceID, TrustVersion: f.RecipientTrust, Wire: append([]byte(nil), p.GetWire()...), NotBefore: nb, NotAfter: na, BoundAt: at, ExpiresAt: ex}, nil
}
