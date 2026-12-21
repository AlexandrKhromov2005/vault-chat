package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

// ErrReactionsUnavailable reports storage without reaction support.
var ErrReactionsUnavailable = errors.New("chat: reactions unavailable")

// reactionRepository is the optional reaction storage of ADR 0015. It must
// authorize changes atomically with membership and the room mode.
type reactionRepository interface {
	SetReaction(ctx context.Context, roomID, actorID, messageID string, reaction domain.Reaction, reacted bool) (*domain.MessageReactions, error)
	MessageReactions(ctx context.Context, roomID, actorID string, messageIDs []string) (map[string]*domain.MessageReactions, error)
}

// SetReaction puts (reacted) or removes the actor's reaction on a message and
// returns the message's aggregate. Inputs are validated before storage.
func (s *MessageService) SetReaction(ctx context.Context, actorID, roomID, messageID, reaction string, reacted bool) (*domain.MessageReactions, error) {
	actor, err := validator.CanonicalID(actorID)
	if err != nil {
		return nil, err
	}
	room, err := validator.CanonicalID(roomID)
	if err != nil {
		return nil, err
	}
	message, err := validator.CanonicalID(messageID)
	if err != nil {
		return nil, err
	}
	key, err := validator.Reaction(reaction)
	if err != nil {
		return nil, err
	}
	repo, ok := s.messages.(reactionRepository)
	if !ok {
		return nil, ErrReactionsUnavailable
	}
	result, err := repo.SetReaction(ctx, room, actor, message, key, reacted)
	if err != nil {
		return nil, fmt.Errorf("set reaction: %w", err)
	}
	return result, nil
}

// withReactions attaches the reaction aggregates of a page the actor was
// authorized to read. Storage without reactions leaves the page as it is.
func (s *MessageService) withReactions(ctx context.Context, roomID, actorID string, page *MessagePage) (*MessagePage, error) {
	repo, ok := s.messages.(reactionRepository)
	if !ok || len(page.Messages) == 0 {
		return page, nil
	}
	ids := make([]string, len(page.Messages))
	for i, message := range page.Messages {
		ids[i] = message.ID
	}
	aggregates, err := repo.MessageReactions(ctx, roomID, actorID, ids)
	if err != nil {
		return nil, fmt.Errorf("read reactions: %w", err)
	}
	for _, message := range page.Messages {
		if aggregate := aggregates[message.ID]; aggregate != nil {
			message.Reactions, message.ReactionsVersion = aggregate.Counts, aggregate.Version
		}
	}
	return page, nil
}
