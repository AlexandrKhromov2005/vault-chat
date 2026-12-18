package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

var (
	// ErrEditsUnavailable reports storage without edit support.
	ErrEditsUnavailable = errors.New("chat: message edits unavailable")
	// ErrInvalidRevision rejects a negative revision.
	ErrInvalidRevision = errors.New("chat: invalid message revision")
)

// editRepository is the optional edit storage of ADR 0016. It must authorize
// each change atomically with membership, the sender or channel owner and the
// room mode, and check the edit window by the database clock.
type editRepository interface {
	EditMessage(ctx context.Context, roomID, actorID, messageID, text string, revision int64) (*domain.Message, error)
	DeleteMessage(ctx context.Context, roomID, actorID, messageID string) (*domain.Message, error)
}

// EditMessage replaces the text of the actor's own message from revision and
// returns the message as history shows it. Empty text is left to storage,
// which alone knows whether the message has attachments.
func (s *MessageService) EditMessage(ctx context.Context, actorID, roomID, messageID, text string, revision int64) (*domain.Message, error) {
	repo, actor, room, message, err := s.editTarget(actorID, roomID, messageID)
	if err != nil {
		return nil, err
	}
	if text != "" {
		if err := validator.MessageText(text); err != nil {
			return nil, err
		}
	}
	if revision < 0 {
		return nil, ErrInvalidRevision
	}
	edited, err := repo.EditMessage(ctx, room, actor, message, text, revision)
	if err != nil {
		return nil, fmt.Errorf("edit message: %w", err)
	}
	return s.withOwnReactions(ctx, room, actor, edited)
}

// DeleteMessage leaves a tombstone of a message and returns it.
func (s *MessageService) DeleteMessage(ctx context.Context, actorID, roomID, messageID string) (*domain.Message, error) {
	repo, actor, room, message, err := s.editTarget(actorID, roomID, messageID)
	if err != nil {
		return nil, err
	}
	deleted, err := repo.DeleteMessage(ctx, room, actor, message)
	if err != nil {
		return nil, fmt.Errorf("delete message: %w", err)
	}
	return s.withOwnReactions(ctx, room, actor, deleted)
}

func (s *MessageService) editTarget(actorID, roomID, messageID string) (repo editRepository, actor, room, message string, err error) {
	if actor, err = validator.CanonicalID(actorID); err != nil {
		return nil, "", "", "", err
	}
	if room, err = validator.CanonicalID(roomID); err != nil {
		return nil, "", "", "", err
	}
	if message, err = validator.CanonicalID(messageID); err != nil {
		return nil, "", "", "", err
	}
	repo, ok := s.messages.(editRepository)
	if !ok {
		return nil, "", "", "", ErrEditsUnavailable
	}
	return repo, actor, room, message, nil
}

// withOwnReactions attaches the message's current reactions, read after the
// change, so the answer has the form of a history entry.
func (s *MessageService) withOwnReactions(ctx context.Context, roomID, actorID string, message *domain.Message) (*domain.Message, error) {
	page, err := s.withReactions(ctx, roomID, actorID, &MessagePage{Messages: []*domain.Message{message}})
	if err != nil {
		return nil, err
	}
	return page.Messages[0], nil
}
