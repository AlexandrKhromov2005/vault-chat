package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

var ErrPairDeliveryAdmissionUnavailable = errors.New("service: pair delivery admission unavailable")
var ErrPairDeliveryAdmissionLimit = errors.New("service: pair delivery admission limit")
var ErrPairDeliveryAdmissionInvalid = errors.New("service: pair delivery admission invalid")

// PairDeliveryAdmissionRepository is the narrowly typed storage contract. Each
// invocation executes the actual proof-bound operation in one Auth transaction;
// it cannot return a generic authorization permit.
type PairDeliveryAdmissionRepository interface {
	IssuePairDeliveryChallenge(context.Context, repository.PairAdmissionScope) (pairdelivery.ChallengeResponse, error)
	TakePairDelivery(context.Context, repository.PairAdmissionScope, [32]byte, [64]byte) (pairdelivery.TakeResponse, error)
}

// PairDeliveryAdmission is a PRIVATE adapter to be wired only after full
// acceptance. No current service constructor or RPC registration enables it.
// Even in Go calls it independently requires verified Chat mTLS, verifies the
// actual access JWT and uses its original session ID (not the login family
// ID returned by deviceAccess). The trusted deployment ID is constructor
// configuration only, not a request value. Auth trusts only the pinned Chat
// service as room authority, not a client assertion or another RPC caller.
type PairDeliveryAdmission struct {
	auth       *Service
	store      PairDeliveryAdmissionRepository
	deployment uuid.UUID
}

func NewPairDeliveryAdmission(auth *Service, store PairDeliveryAdmissionRepository, deployment uuid.UUID) (*PairDeliveryAdmission, error) {
	if auth == nil || store == nil || deployment == uuid.Nil {
		return nil, ErrPairDeliveryAdmissionUnavailable
	}
	return &PairDeliveryAdmission{auth, store, deployment}, nil
}

func proofOperation(p pairdelivery.Operation) (validator.PairProofOperation, bool) {
	switch p {
	case pairdelivery.Take:
		return validator.PairProofTake, true
	case pairdelivery.Publish:
		return validator.PairProofPublish, true
	case pairdelivery.Read:
		return validator.PairProofRead, true
	case pairdelivery.Ack:
		return validator.PairProofAck, true
	case pairdelivery.BoundStatus:
		return validator.PairProofBoundStatus, true
	case pairdelivery.ManifestStatus:
		return validator.PairProofManifestStatus, true
	default:
		return 0, false
	}
}
func proofRole(r pairdelivery.Role) (validator.PairProofRole, bool) {
	switch r {
	case pairdelivery.Owner:
		return validator.PairProofOwner, true
	case pairdelivery.Recipient:
		return validator.PairProofRecipient, true
	default:
		return 0, false
	}
}
func strictPairClaim(id string) (uuid.UUID, error) {
	u, err := uuid.Parse(id)
	if err != nil || u == uuid.Nil || u.String() != id {
		return uuid.Nil, ErrInvalidToken
	}
	return u, nil
}

func (a *PairDeliveryAdmission) scope(ctx context.Context, token string, room pairdelivery.RoomScope, w pairdelivery.ChallengeIntent) (repository.PairAdmissionScope, error) {
	if err := rpctls.RequireVerifiedCaller(ctx, "chat"); err != nil {
		return repository.PairAdmissionScope{}, err
	}
	if a == nil || a.auth == nil || a.store == nil || a.deployment == uuid.Nil {
		return repository.PairAdmissionScope{}, ErrPairDeliveryAdmissionUnavailable
	}
	if len(token) == 0 || len(token) > validator.MaxDeviceAccessTokenLength {
		return repository.PairAdmissionScope{}, ErrInvalidToken
	}
	claims, login, err := a.auth.parse(ctx, token, jwt.AccessToken)
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return repository.PairAdmissionScope{}, ErrInvalidToken
		}
		return repository.PairAdmissionScope{}, ErrPairDeliveryAdmissionUnavailable
	}
	actor, err := strictPairClaim(claims.UserID)
	if err != nil {
		return repository.PairAdmissionScope{}, err
	}
	session, err := strictPairClaim(claims.SessionID)
	if err != nil {
		return repository.PairAdmissionScope{}, err
	}
	family, err := strictPairClaim(login)
	if err != nil {
		return repository.PairAdmissionScope{}, err
	}
	if room.RoomID == uuid.Nil || room.PeerUserID == uuid.Nil || room.PeerUserID == actor {
		return repository.PairAdmissionScope{}, ErrPairDeliveryAdmissionInvalid
	}
	op, ok := proofOperation(w.Operation)
	role, rok := proofRole(w.Role)
	if !ok || !rok {
		return repository.PairAdmissionScope{}, ErrPairDeliveryAdmissionInvalid
	}
	owner, recipient := actor, room.PeerUserID
	if role == validator.PairProofRecipient {
		owner, recipient = recipient, owner
	}
	i := validator.PairProofIntent{Operation: op, Role: role, Deployment: a.deployment, Family: family, Room: room.RoomID, Group: w.Fields.GroupID, OwnerUser: owner, OwnerDevice: w.Fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: w.Fields.RecipientDeviceID, OwnerTrust: w.Fields.OwnerTrust, RecipientTrust: w.Fields.RecipientTrust, Binding: w.Binding, Reference: w.Reference, Manifest: w.Manifest}
	if _, err = validator.PairProofIntentDigest(i); err != nil {
		return repository.PairAdmissionScope{}, ErrPairDeliveryAdmissionInvalid
	}
	return repository.PairAdmissionScope{Deployment: a.deployment, Actor: actor, Session: session, Intent: i}, nil
}

func pairDeliveryAdapterError(err error) error {
	switch {
	case errors.Is(err, repository.ErrPairAdmissionInvalid):
		return ErrPairDeliveryAdmissionInvalid
	case errors.Is(err, repository.ErrPairAdmissionLimit):
		return ErrPairDeliveryAdmissionLimit
	case errors.Is(err, repository.ErrKeyPackageNotFound):
		return ErrKeyPackageNotFound
	default:
		return ErrPairDeliveryAdmissionUnavailable
	}
}

// IssueChallenge returns only the exact committed challenge public scope.
// No execute-TAKE budget reservation belongs to this call; Chat's separate
// execution boundary must charge the reservation before a TAKE submission.
func (a *PairDeliveryAdmission) IssueChallenge(ctx context.Context, req pairdelivery.ChallengeRequest) (pairdelivery.ChallengeResponse, error) {
	s, err := a.scope(ctx, req.AccessToken, req.Room, req.Intent)
	if err != nil {
		return pairdelivery.ChallengeResponse{}, err
	}
	out, err := a.store.IssuePairDeliveryChallenge(ctx, s)
	if err != nil {
		return pairdelivery.ChallengeResponse{}, pairDeliveryAdapterError(err)
	}
	digest, err := validator.PairProofIntentDigest(s.Intent)
	if err != nil || out.Deployment != s.Intent.Deployment || out.Family != s.Intent.Family || out.RoomID != s.Intent.Room || out.OwnerUserID != s.Intent.OwnerUser || out.RecipientUserID != s.Intent.RecipientUser || out.IntentDigest != digest || out.Nonce == ([32]byte{}) || out.ExpiresAt.IsZero() {
		return pairdelivery.ChallengeResponse{}, ErrPairDeliveryAdmissionUnavailable
	}
	return out, nil
}

// Take is deliberately distinct from challenge issuance or any generic action
// dispatch. Chat must have derived exact room membership and committed its
// shared requester reservation; Auth independently rechecks JWT/PoP/current
// trust and the immutable binding in the repository. No retry/fallback even
// when response projection fails after a committed take.
func (a *PairDeliveryAdmission) Take(ctx context.Context, req pairdelivery.TakeRequest) (pairdelivery.TakeResponse, error) {
	w := pairdelivery.ChallengeIntent{Operation: pairdelivery.Take, Role: pairdelivery.Owner, Fields: req.Fields}
	s, err := a.scope(ctx, req.AccessToken, req.Room, w)
	if err != nil {
		return pairdelivery.TakeResponse{}, err
	}
	if req.Nonce == ([32]byte{}) {
		return pairdelivery.TakeResponse{}, ErrPairDeliveryAdmissionInvalid
	}
	out, err := a.store.TakePairDelivery(ctx, s, req.Nonce, req.Signature)
	if err != nil {
		return pairdelivery.TakeResponse{}, pairDeliveryAdapterError(err)
	}
	i := s.Intent
	if out.Binding == ([32]byte{}) || out.Reference == ([32]byte{}) || out.RoomID != i.Room || out.GroupID != i.Group || out.PeerUserID != i.RecipientUser || out.PeerDeviceID != i.RecipientDevice || out.TrustVersion != i.RecipientTrust || len(out.Wire) == 0 || len(out.Wire) > validator.MaxKeyPackageWireBytes || sha256.Sum256(out.Wire) != out.WireDigest || out.BoundAt.IsZero() || out.NotBefore.After(out.BoundAt) || !out.ExpiresAt.After(out.BoundAt) || out.ExpiresAt.After(out.BoundAt.Add(24*time.Hour)) || out.ExpiresAt.After(out.NotAfter.Add(-24*time.Hour)) {
		return pairdelivery.TakeResponse{}, ErrPairDeliveryAdmissionUnavailable
	}
	return out, nil
}
