package service

import (
	"context"
	"errors"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

var (
	// ErrEditsUnavailable reports storage without edit support.
	ErrEditsUnavailable = errors.New("chat: message edits unavailable")
	// ErrInvalidRevision rejects a negative revision.
	ErrInvalidRevision = errors.New("chat: invalid message revision")
)

// EditMessage replaces the text of the actor's own message (ADR 0016).
func (s *MessageService) EditMessage(_ context.Context, _, _, _, _ string, _ int64) (*domain.Message, error) {
	return nil, ErrEditsUnavailable
}

// DeleteMessage leaves a tombstone of a message (ADR 0016).
func (s *MessageService) DeleteMessage(_ context.Context, _, _, _ string) (*domain.Message, error) {
	return nil, ErrEditsUnavailable
}
