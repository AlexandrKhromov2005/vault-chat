package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

// ErrRoomKeyPackageIneligible masks absent, foreign, non-E2EE and non-direct
// rooms when authorizing a peer KeyPackage take.
var ErrRoomKeyPackageIneligible = errors.New("chat: encrypted direct room not eligible")

// EncryptedDirectRoomRepository is the optional narrow storage contract for
// room KeyPackage authorization. It checks the immutable direct participants
// and both current memberships in one snapshot.
type EncryptedDirectRoomRepository interface {
	GetEncryptedDirectForMembers(ctx context.Context, roomID, actorID, peerID string) (*domain.Room, error)
}

func eligibleDirectPeerRoom(room *domain.Room, roomID, actorID, peerID string) bool {
	if room == nil || room.Kind != domain.Direct || room.EncryptionMode != domain.E2EEV1 ||
		len(room.ParticipantIDs) != 2 {
		return false
	}
	canonicalRoom, err := validator.CanonicalID(room.ID)
	if err != nil || canonicalRoom != roomID {
		return false
	}
	first, firstErr := validator.CanonicalID(room.ParticipantIDs[0])
	second, secondErr := validator.CanonicalID(room.ParticipantIDs[1])
	if firstErr != nil || secondErr != nil || first == second {
		return false
	}
	return (first == actorID && second == peerID) || (first == peerID && second == actorID)
}

// AuthorizeTakeKeyPackageForRoom verifies that roomID is an actual encrypted
// direct room whose immutable participants include the authenticated actor and
// the requested peer, and that both remain current room members. The Chat
// handler/public REST caller is intentionally not wired in this phase; the next
// stage must call this before Auth TakeKeyPackageForRoom and enforce a
// requester consumption budget without retrying after consumption.
func (s *Service) AuthorizeTakeKeyPackageForRoom(
	ctx context.Context,
	actorID, roomID, peerUserID string,
) (*domain.Room, error) {
	actor, err := validator.CanonicalID(actorID)
	if err != nil {
		return nil, fmt.Errorf("key package actor: %w", err)
	}
	id, err := validator.CanonicalID(roomID)
	if err != nil {
		return nil, fmt.Errorf("key package room: %w", err)
	}
	peer, err := validator.CanonicalID(peerUserID)
	if err != nil {
		return nil, fmt.Errorf("key package peer: %w", err)
	}
	if actor == peer {
		return nil, fmt.Errorf("key package room: %w", ErrRoomKeyPackageIneligible)
	}
	repository, ok := s.rooms.(EncryptedDirectRoomRepository)
	if !ok {
		return nil, fmt.Errorf("key package room: %w", ErrRoomKeyPackageIneligible)
	}
	room, err := repository.GetEncryptedDirectForMembers(ctx, id, actor, peer)
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return nil, fmt.Errorf("key package room: %w", ErrRoomKeyPackageIneligible)
	case err != nil:
		return nil, fmt.Errorf("key package room: %w", err)
	}
	if !eligibleDirectPeerRoom(room, id, actor, peer) {
		return nil, fmt.Errorf("key package room: %w", ErrRoomKeyPackageIneligible)
	}
	return room, nil
}
