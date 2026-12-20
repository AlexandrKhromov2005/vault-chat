package repository

import (
	"context"
	"errors"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

var errThreadsNotImplemented = errors.New("chat: message threads not implemented")

// SendReply stores a reply in the thread of rootID (ADR 0017).
func (r *RoomRepository) SendReply(_ context.Context, _, _, _, _, _ string, _ []string) (*domain.Message, error) {
	return nil, errThreadsNotImplemented
}

// ListReplies reads a thread's root and replies newest first (ADR 0017).
func (r *RoomRepository) ListReplies(_ context.Context, _, _, _ string, _ int64, _ int) (*domain.Message, []*domain.Message, error) {
	return nil, nil, errThreadsNotImplemented
}

// ListRepliesAfter reads a thread's root and replies after a position (ADR 0017).
func (r *RoomRepository) ListRepliesAfter(_ context.Context, _, _, _ string, _ int64, _ int) (*domain.Message, []*domain.Message, error) {
	return nil, nil, errThreadsNotImplemented
}
