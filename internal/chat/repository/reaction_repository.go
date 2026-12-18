package repository

import (
	"context"
	"errors"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

var errReactionsNotImplemented = errors.New("chat: reactions are not implemented")

// SetReaction puts or removes the actor's reaction on a message of the room.
func (r *RoomRepository) SetReaction(context.Context, string, string, string, domain.Reaction, bool) (*domain.MessageReactions, error) {
	return nil, errReactionsNotImplemented
}

// MessageReactions reads the reaction aggregates of messages of a room.
func (r *RoomRepository) MessageReactions(context.Context, string, string, []string) (map[string]*domain.MessageReactions, error) {
	return nil, errReactionsNotImplemented
}
