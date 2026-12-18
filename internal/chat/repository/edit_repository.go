package repository

import (
	"context"
	"errors"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

var errEditsNotImplemented = errors.New("chat: message edits not implemented")

// EditMessage replaces the text of the actor's own message of the room from
// revision (ADR 0016).
func (r *RoomRepository) EditMessage(_ context.Context, _, _, _, _ string, _ int64) (*domain.Message, error) {
	return nil, errEditsNotImplemented
}

// DeleteMessage leaves a tombstone of a message of the room (ADR 0016).
func (r *RoomRepository) DeleteMessage(_ context.Context, _, _, _ string) (*domain.Message, error) {
	return nil, errEditsNotImplemented
}
