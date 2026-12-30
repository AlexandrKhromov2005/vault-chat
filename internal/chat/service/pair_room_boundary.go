package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

// PairRoomPurpose is a Chat-internal logical operation, not a raw wire enum.
// The future typed RPC adapter maps explicit operations/roles; never cast an
// arbitrary client integer into Auth's canonical proof operation.
type PairRoomPurpose string
type PairRoomRole string

const (
	PairRoomTake           PairRoomPurpose = "take"
	PairRoomPublish        PairRoomPurpose = "publish"
	PairRoomRead           PairRoomPurpose = "read"
	PairRoomAck            PairRoomPurpose = "ack"
	PairRoomBoundStatus    PairRoomPurpose = "bound-status"
	PairRoomManifestStatus PairRoomPurpose = "manifest-status"
	PairRoomOwner          PairRoomRole    = "owner"
	PairRoomRecipient      PairRoomRole    = "recipient"
)

var ErrPairRoomPurpose = errors.New("chat: invalid pair room purpose or role")

// PairRoomAuthorization is a freshly derived Chat snapshot fact, NOT a durable
// grant, device proof, local MLS state, or distributed transaction with Auth.
// No request field supplies actor/peer or the owner/recipient accounts. The
// future handler must source actor from verified identity and construct the
// exact Auth scope using these IDs; Auth independently checks the device proof,
// immutable binding, trust and session. Reauthorize every operation.
type PairRoomAuthorization struct {
	RoomID, ActorUserID, PeerUserID, OwnerUserID, RecipientUserID string
	Purpose                                                       PairRoomPurpose
	Role                                                          PairRoomRole
}

type pairDirectRoomActorRepository interface {
	GetPairDirectForActor(context.Context, string, string) (*domain.Room, error)
}
type pairTakeRoomActorRepository interface {
	ReservePairTakeForActor(context.Context, string, string) (*domain.Room, error)
}

func validPairRoomPurpose(p PairRoomPurpose, role PairRoomRole) bool {
	switch p {
	case PairRoomTake, PairRoomPublish:
		return role == PairRoomOwner
	case PairRoomRead, PairRoomAck:
		return role == PairRoomRecipient
	case PairRoomBoundStatus, PairRoomManifestStatus:
		return role == PairRoomOwner || role == PairRoomRecipient
	default:
		return false
	}
}
func exactPairRoomIDs(actorID, roomID string) error {
	for _, id := range []string{actorID, roomID} {
		canonical, err := validator.CanonicalID(id)
		if err != nil || canonical != id {
			return validator.ErrInvalidID
		}
	}
	return nil
}
func derivePairRoomAuthorization(room *domain.Room, actor, roomID string, p PairRoomPurpose, role PairRoomRole) (PairRoomAuthorization, error) {
	if room == nil || room.ID != roomID || room.Kind != domain.Direct || room.EncryptionMode != domain.E2EEV1 || !room.Private || len(room.ParticipantIDs) != 2 || room.ParticipantIDs[0] == room.ParticipantIDs[1] {
		return PairRoomAuthorization{}, ErrRoomKeyPackageIneligible
	}
	peer := ""
	for _, id := range room.ParticipantIDs {
		canonical, err := validator.CanonicalID(id)
		if err != nil || canonical != id {
			return PairRoomAuthorization{}, ErrRoomKeyPackageIneligible
		}
		if id != actor {
			peer = id
		}
	}
	if peer == "" || (room.ParticipantIDs[0] != actor && room.ParticipantIDs[1] != actor) {
		return PairRoomAuthorization{}, ErrRoomKeyPackageIneligible
	}
	out := PairRoomAuthorization{RoomID: roomID, ActorUserID: actor, PeerUserID: peer, Purpose: p, Role: role, OwnerUserID: actor, RecipientUserID: peer}
	if role == PairRoomRecipient {
		out.OwnerUserID, out.RecipientUserID = peer, actor
	}
	return out, nil
}

// AuthorizePairRoom derives exact immutable direct participants for challenge
// issuance and non-TAKE operations. For an actual TAKE submission the handler
// MUST call ReservePairRoomTake instead (charge before Auth, never refund).
// READ here requires the future exact binding/ref/manifest proof in Auth; this
// is not an inbox discovery or unknown-binding lookup permission. No route
// calls this service method in this slice.
func (s *Service) AuthorizePairRoom(ctx context.Context, actorID, roomID string, p PairRoomPurpose, role PairRoomRole) (PairRoomAuthorization, error) {
	if !validPairRoomPurpose(p, role) {
		return PairRoomAuthorization{}, ErrPairRoomPurpose
	}
	if err := exactPairRoomIDs(actorID, roomID); err != nil {
		return PairRoomAuthorization{}, err
	}
	repository, ok := s.rooms.(pairDirectRoomActorRepository)
	if !ok {
		return PairRoomAuthorization{}, ErrRoomKeyPackageIneligible
	}
	room, err := repository.GetPairDirectForActor(ctx, roomID, actorID)
	if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrForbidden) {
		return PairRoomAuthorization{}, ErrRoomKeyPackageIneligible
	}
	if err != nil {
		return PairRoomAuthorization{}, fmt.Errorf("authorize pair room: %w", err)
	}
	return derivePairRoomAuthorization(room, actorID, roomID, p, role)
}

// ReservePairRoomTake is the only new execute-TAKE admission helper. It has no
// client peer or role argument. The repository derives and charges the exact
// authenticated actor/peer in one Chat transaction sharing legacy take budget.
// Return only after commit; the future handler makes at most one authenticated
// Auth request, and cannot reuse or refund the reservation on any failure.
func (s *Service) ReservePairRoomTake(ctx context.Context, actorID, roomID string) (PairRoomAuthorization, error) {
	if err := exactPairRoomIDs(actorID, roomID); err != nil {
		return PairRoomAuthorization{}, err
	}
	repository, ok := s.rooms.(pairTakeRoomActorRepository)
	if !ok {
		return PairRoomAuthorization{}, ErrKeyPackageTakeUnavailable
	}
	room, err := repository.ReservePairTakeForActor(ctx, roomID, actorID)
	if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrForbidden) {
		return PairRoomAuthorization{}, ErrRoomKeyPackageIneligible
	}
	if err != nil {
		return PairRoomAuthorization{}, fmt.Errorf("reserve pair room take: %w", err)
	}
	return derivePairRoomAuthorization(room, actorID, roomID, PairRoomTake, PairRoomOwner)
}
