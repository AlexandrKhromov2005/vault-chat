package repository

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

var (
	ErrPairAdmissionInvalid     = errors.New("repository: pair admission invalid")
	ErrPairAdmissionLimit       = errors.New("repository: pair admission limit reached")
	ErrPairAdmissionUnavailable = errors.New("repository: pair admission unavailable")
)

// PairAdmissionScope is the storage-only projection from Auth's private
// verified Chat/token adapter. No detached proof success or grant is exported.
// The real action still rechecks the original JWT session row, active family,
// both registered devices/trust and exact nonce/intent inside its transaction.
type PairAdmissionScope struct {
	Deployment, Actor, Session uuid.UUID
	Intent                     validator.PairProofIntent
}

func (s PairAdmissionScope) private() pairProofScope {
	return pairProofScope{deployment: s.Deployment, user: s.Actor, session: s.Session, intent: s.Intent}
}

func pairAdmissionError(err error) error {
	switch {
	case errors.Is(err, errPairProofInvalid):
		return ErrPairAdmissionInvalid
	case errors.Is(err, errPairProofLimit), errors.Is(err, errPairDeliveryLimit):
		return ErrPairAdmissionLimit
	case errors.Is(err, ErrKeyPackageNotFound):
		return ErrKeyPackageNotFound
	default:
		return ErrPairAdmissionUnavailable
	}
}

// IssuePairDeliveryChallenge is an internal storage facade, not a public RPC.
// Current canonical scope is independently recomputed by the locked repository.
func (r *SessionRepository) IssuePairDeliveryChallenge(ctx context.Context, s PairAdmissionScope) (pairdelivery.ChallengeResponse, error) {
	out, err := r.issuePairProof(ctx, s.private())
	if err != nil {
		return pairdelivery.ChallengeResponse{}, pairAdmissionError(err)
	}
	// The issue transaction independently derives the active family/deployment;
	// never return a challenge for a scope different from the Auth adapter's.
	if out.intent != s.Intent || out.nonce == ([32]byte{}) || out.expiresAt.IsZero() {
		return pairdelivery.ChallengeResponse{}, ErrPairAdmissionInvalid
	}
	digest, err := validator.PairProofIntentDigest(out.intent)
	if err != nil {
		return pairdelivery.ChallengeResponse{}, ErrPairAdmissionInvalid
	}
	return pairdelivery.ChallengeResponse{Deployment: out.intent.Deployment, Family: out.intent.Family, RoomID: out.intent.Room, OwnerUserID: out.intent.OwnerUser, RecipientUserID: out.intent.RecipientUser, IntentDigest: digest, Nonce: out.nonce, ExpiresAt: out.expiresAt}, nil
}

// TakePairDelivery is an operation-specific facade for the already verified
// concrete private TAKE action. Never returns an arbitrary verification boolean
// or reuses the legacy TakeKeyPackage path. The response is allowlisted only
// after committed exact consumption/binding.
func (r *SessionRepository) TakePairDelivery(ctx context.Context, s PairAdmissionScope, nonce [32]byte, signature [64]byte) (pairdelivery.TakeResponse, error) {
	if s.Intent.Operation != validator.PairProofTake || s.Intent.Role != validator.PairProofOwner {
		return pairdelivery.TakeResponse{}, ErrPairAdmissionInvalid
	}
	out, err := r.takeBoundPairKeyPackage(ctx, s.private(), nonce, signature[:])
	if err != nil {
		return pairdelivery.TakeResponse{}, pairAdmissionError(err)
	}
	kp := out.keyPackage
	i := s.Intent
	if kp == nil || out.binding == ([32]byte{}) || kp.UserID != i.RecipientUser.String() || kp.DeviceID != i.RecipientDevice.String() || kp.TrustVersion != i.RecipientTrust || len(kp.Reference) != 32 || len(kp.WireDigest) != 32 || len(kp.Wire) == 0 || len(kp.Wire) > validator.MaxKeyPackageWireBytes || kp.ConsumedAt == nil || !kp.ConsumedAt.Equal(out.boundAt) || kp.NotBefore.After(out.boundAt) || !out.expiresAt.After(out.boundAt) || out.expiresAt.After(out.boundAt.Add(24*time.Hour)) || out.expiresAt.After(kp.NotAfter.Add(-24*time.Hour)) {
		return pairdelivery.TakeResponse{}, ErrPairAdmissionUnavailable
	}
	var ref [32]byte
	copy(ref[:], kp.Reference)
	digest := sha256.Sum256(kp.Wire)
	if ref == ([32]byte{}) || !bytes.Equal(digest[:], kp.WireDigest) {
		return pairdelivery.TakeResponse{}, ErrPairAdmissionUnavailable
	}
	return pairdelivery.TakeResponse{Binding: out.binding, Reference: ref, WireDigest: digest, RoomID: i.Room, GroupID: i.Group, PeerUserID: i.RecipientUser, PeerDeviceID: i.RecipientDevice, TrustVersion: i.RecipientTrust, Wire: bytes.Clone(kp.Wire), NotBefore: kp.NotBefore, NotAfter: kp.NotAfter, BoundAt: out.boundAt, ExpiresAt: out.expiresAt}, nil
}
