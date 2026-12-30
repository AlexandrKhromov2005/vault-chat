package pairdelivery

import (
	"time"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
)

// Publish receives only the exact known binding and immutable signed manifest.
type PublishRequest struct {
	AccessToken string
	Room        RoomScope
	Intent      ChallengeIntent
	Nonce       [32]byte
	Signature   [64]byte
	Artifacts   PublishArtifacts
}
type PublishArtifacts struct {
	Commit, Welcome, Tree []byte
	OwnerSignature        [64]byte
}
type PublishReceipt struct {
	Binding, Manifest      [32]byte
	PublishedAt, ExpiresAt time.Time
}

const (
	MaxPublishCommitBytes  = 128 * 1024
	MaxPublishWelcomeBytes = 64 * 1024
	MaxPublishTreeBytes    = 128 * 1024
	MaxPublishRPCBytes     = 352 * 1024
)

func ValidatePublishArtifacts(a PublishArtifacts) error {
	if len(a.Commit) == 0 || len(a.Commit) > MaxPublishCommitBytes || len(a.Welcome) == 0 || len(a.Welcome) > MaxPublishWelcomeBytes || len(a.Tree) == 0 || len(a.Tree) > MaxPublishTreeBytes || a.OwnerSignature == ([64]byte{}) {
		return ErrWire
	}
	return nil
}
func DecodePublishFields(p *pb.PublishFields) (ChallengeIntent, error) {
	if !CleanMessage(p) || len(p.GetBinding()) != 32 || len(p.GetReference()) != 32 || len(p.GetManifest()) != 32 {
		return ChallengeIntent{}, ErrWire
	}
	f, e := DecodeFields(p.GetFields())
	if e != nil {
		return ChallengeIntent{}, e
	}
	i := ChallengeIntent{Operation: Publish, Role: Owner, Fields: f, Binding: [32]byte(p.GetBinding()), Reference: [32]byte(p.GetReference()), Manifest: [32]byte(p.GetManifest())}
	return i, ValidateChallengeIntent(i)
}
func EncodePublishFields(i ChallengeIntent) *pb.PublishFields {
	return &pb.PublishFields{Fields: EncodeFields(i.Fields), Binding: append([]byte(nil), i.Binding[:]...), Reference: append([]byte(nil), i.Reference[:]...), Manifest: append([]byte(nil), i.Manifest[:]...)}
}
func DecodePublishArtifacts(p *pb.PublishArtifacts) (PublishArtifacts, error) {
	if !CleanMessage(p) || len(p.GetOwnerSignature()) != 64 {
		return PublishArtifacts{}, ErrWire
	}
	a := PublishArtifacts{Commit: p.GetCommit(), Welcome: p.GetWelcome(), Tree: p.GetTree(), OwnerSignature: [64]byte(p.GetOwnerSignature())}
	return a, ValidatePublishArtifacts(a)
}
func EncodePublishArtifacts(a PublishArtifacts) *pb.PublishArtifacts {
	return &pb.PublishArtifacts{Commit: append([]byte(nil), a.Commit...), Welcome: append([]byte(nil), a.Welcome...), Tree: append([]byte(nil), a.Tree...), OwnerSignature: append([]byte(nil), a.OwnerSignature[:]...)}
}
func ValidatePublishReceipt(r PublishReceipt, i ChallengeIntent) error {
	if r.Binding != i.Binding || r.Manifest != i.Manifest || r.PublishedAt.IsZero() || !r.ExpiresAt.After(r.PublishedAt) || r.ExpiresAt.After(r.PublishedAt.Add(24*time.Hour)) {
		return ErrWire
	}
	return nil
}
func EncodePublishReceipt(r PublishReceipt) *pb.PublishReceipt {
	return &pb.PublishReceipt{Binding: append([]byte(nil), r.Binding[:]...), Manifest: append([]byte(nil), r.Manifest[:]...), PublishedAtUnixMicros: r.PublishedAt.UnixMicro(), ExpiresAtUnixMicros: r.ExpiresAt.UnixMicro()}
}
func DecodePublishReceipt(p *pb.PublishReceipt, i ChallengeIntent) (PublishReceipt, error) {
	if !CleanMessage(p) || len(p.GetBinding()) != 32 || len(p.GetManifest()) != 32 || p.GetPublishedAtUnixMicros() <= 0 {
		return PublishReceipt{}, ErrWire
	}
	r := PublishReceipt{Binding: [32]byte(p.GetBinding()), Manifest: [32]byte(p.GetManifest()), PublishedAt: time.UnixMicro(p.GetPublishedAtUnixMicros()), ExpiresAt: time.UnixMicro(p.GetExpiresAtUnixMicros())}
	return r, ValidatePublishReceipt(r, i)
}
