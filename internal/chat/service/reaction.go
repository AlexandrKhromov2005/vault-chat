package service

import (
	"context"
	"errors"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

// ErrReactionsUnavailable reports storage without reaction support.
var ErrReactionsUnavailable = errors.New("chat: reactions unavailable")

// SetReaction puts or removes the actor's reaction on a message.
func (s *MessageService) SetReaction(context.Context, string, string, string, string, bool) (*domain.MessageReactions, error) {
	return nil, ErrReactionsUnavailable
}
