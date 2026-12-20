package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

// ErrThreadsUnavailable reports storage without thread support.
var ErrThreadsUnavailable = errors.New("chat: message threads unavailable")

// threadRepository is the optional thread storage of ADR 0017. It must
// authorize each reply and read atomically with membership and the room mode,
// and require the root to be a top-level message of the room; replies need
// an undeleted root.
type threadRepository interface {
	SendReply(ctx context.Context, roomID, actorID, clientID, rootID, text string, attachmentIDs []string) (*domain.Message, error)
	ListReplies(ctx context.Context, roomID, actorID, rootID string, before int64, limit int) (*domain.Message, []*domain.Message, error)
	ListRepliesAfter(ctx context.Context, roomID, actorID, rootID string, after int64, limit int) (*domain.Message, []*domain.Message, error)
}

// ThreadPage is the root of a thread, with its current reply aggregate, and
// one page of its replies with the position of the next page.
type ThreadPage struct {
	Root       *domain.Message
	Messages   []*domain.Message
	NextCursor string
}

// SendReply stores a reply in the thread of rootID under the rules of a send:
// the same retry key, text and attachment limits (ADR 0017). Files are
// verified through Media before storage takes the room lock.
func (s *MessageService) SendReply(ctx context.Context, actorID, roomID, clientID, rootID, text string, attachmentIDs []string) (*domain.Message, error) {
	ids := make([]string, 0, 4)
	for _, input := range []string{actorID, roomID, clientID, rootID} {
		id, err := validator.CanonicalID(input)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	actor, room, client, root := ids[0], ids[1], ids[2], ids[3]
	if text != "" || len(attachmentIDs) == 0 {
		if err := validator.MessageText(text); err != nil {
			return nil, err
		}
	}
	files, err := canonicalAttachments(attachmentIDs)
	if err != nil {
		return nil, err
	}
	repo, ok := s.messages.(threadRepository)
	if !ok {
		return nil, ErrThreadsUnavailable
	}
	if len(files) > 0 {
		if err := s.verifyAttachments(ctx, actor, room, files); err != nil {
			return nil, err
		}
	}
	reply, err := repo.SendReply(ctx, room, actor, client, root, text, files)
	if err != nil {
		return nil, fmt.Errorf("send reply: %w", err)
	}
	return reply, nil
}

// ThreadReplies reads the root of a thread and one page of its replies, like
// History: newest first before cursor, or oldest first after a position.
// Positions are room sequences. The root and the replies carry the actor's
// reactions.
func (s *MessageService) ThreadReplies(ctx context.Context, actorID, roomID, rootID, cursor, after string, limit int) (*ThreadPage, error) {
	if after != "" && cursor != "" {
		return nil, ErrCatchUpWithCursor
	}
	actor, err := validator.CanonicalID(actorID)
	if err != nil {
		return nil, err
	}
	room, err := validator.CanonicalID(roomID)
	if err != nil {
		return nil, err
	}
	root, err := validator.CanonicalID(rootID)
	if err != nil {
		return nil, err
	}
	catchUp := after != ""
	var position int64
	if catchUp {
		position, err = validator.CatchUpCursor(after)
	} else {
		position, err = validator.HistoryCursor(cursor)
	}
	if err != nil {
		return nil, err
	}
	limit, err = pageSize(limit, ErrInvalidLimit)
	if err != nil {
		return nil, err
	}
	repo, ok := s.messages.(threadRepository)
	if !ok {
		return nil, ErrThreadsUnavailable
	}
	var head *domain.Message
	var replies []*domain.Message
	if catchUp {
		head, replies, err = repo.ListRepliesAfter(ctx, room, actor, root, position, limit+1)
	} else {
		head, replies, err = repo.ListReplies(ctx, room, actor, root, position, limit+1)
	}
	if err != nil {
		return nil, fmt.Errorf("read thread: %w", err)
	}
	page := messagePage(replies, limit)
	if _, err := s.withReactions(ctx, room, actor, &MessagePage{Messages: append([]*domain.Message{head}, page.Messages...)}); err != nil {
		return nil, err
	}
	return &ThreadPage{Root: head, Messages: page.Messages, NextCursor: page.NextCursor}, nil
}
