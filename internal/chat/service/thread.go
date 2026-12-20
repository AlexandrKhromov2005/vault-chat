package service

import (
	"context"
	"errors"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

// ErrThreadsUnavailable reports storage without thread support.
var ErrThreadsUnavailable = errors.New("chat: message threads unavailable")

// ThreadPage is the root of a thread and one page of its replies.
type ThreadPage struct {
	Root       *domain.Message
	Messages   []*domain.Message
	NextCursor string
}

// SendReply stores a reply in a thread (ADR 0017).
func (s *MessageService) SendReply(_ context.Context, _, _, _, _, _ string, _ []string) (*domain.Message, error) {
	return nil, ErrThreadsUnavailable
}

// ThreadReplies reads the root and one page of a thread (ADR 0017).
func (s *MessageService) ThreadReplies(_ context.Context, _, _, _, _, _ string, _ int) (*ThreadPage, error) {
	return nil, ErrThreadsUnavailable
}
