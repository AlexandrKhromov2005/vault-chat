package service_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

type editCall struct {
	room, actor, message, text string
	revision                   int64
	deleted                    bool
}

// editRepository adds edit storage to the generated repository mock.
type editRepository struct {
	*mocks.MockMessageRepository
	calls []editCall
	err   error
}

func (r *editRepository) EditMessage(_ context.Context, room, actor, message, text string, revision int64) (*domain.Message, error) {
	r.calls = append(r.calls, editCall{room: room, actor: actor, message: message, text: text, revision: revision})
	if r.err != nil {
		return nil, r.err
	}
	return &domain.Message{ID: message, RoomID: room, Text: text, Revision: revision + 1}, nil
}

func (r *editRepository) DeleteMessage(_ context.Context, room, actor, message string) (*domain.Message, error) {
	r.calls = append(r.calls, editCall{room: room, actor: actor, message: message, deleted: true})
	if r.err != nil {
		return nil, r.err
	}
	return &domain.Message{ID: message, RoomID: room, Revision: 1}, nil
}

func TestEditMessage_CanonicalizesAndValidatesBeforeStorage(t *testing.T) {
	repo := &editRepository{MockMessageRepository: mocks.NewMockMessageRepository(t)}
	svc := service.NewMessageService(repo)
	actor, room, message := uuid.New(), uuid.New(), uuid.New()
	got, err := svc.EditMessage(context.Background(), actor.String(), "{"+room.String()+"}", message.URN(), " fixed\n", 3)
	require.NoError(t, err)
	require.Equal(t, int64(4), got.Revision)
	// Empty text reaches storage, which alone knows whether attachments remain.
	_, err = svc.EditMessage(context.Background(), actor.String(), room.String(), message.String(), "", 0)
	require.NoError(t, err)
	require.Equal(t, []editCall{
		{room: room.String(), actor: actor.String(), message: message.String(), text: " fixed\n", revision: 3},
		{room: room.String(), actor: actor.String(), message: message.String(), text: "", revision: 0},
	}, repo.calls)

	for name, args := range map[string][3]string{
		"actor":   {"bad", room.String(), message.String()},
		"room":    {actor.String(), "bad", message.String()},
		"message": {actor.String(), room.String(), "00000000-0000-0000-0000-000000000000"},
	} {
		_, err := svc.EditMessage(context.Background(), args[0], args[1], args[2], "x", 0)
		require.ErrorIs(t, err, validator.ErrInvalidID, name)
		_, err = svc.DeleteMessage(context.Background(), args[0], args[1], args[2])
		require.ErrorIs(t, err, validator.ErrInvalidID, name)
	}
	for _, text := range []string{" \n\t", "a\x00b", "\xff", strings.Repeat("я", 4097)} {
		_, err := svc.EditMessage(context.Background(), actor.String(), room.String(), message.String(), text, 0)
		require.ErrorIs(t, err, validator.ErrInvalidText, "%q", text)
	}
	_, err = svc.EditMessage(context.Background(), actor.String(), room.String(), message.String(), "x", -1)
	require.ErrorIs(t, err, service.ErrInvalidRevision)
	require.Len(t, repo.calls, 2, "invalid input never reaches storage")

	repo.err = domain.ErrRevisionConflict
	_, err = svc.EditMessage(context.Background(), actor.String(), room.String(), message.String(), "x", 0)
	require.ErrorIs(t, err, domain.ErrRevisionConflict)
}

func TestDeleteMessage_CanonicalizesBeforeStorage(t *testing.T) {
	repo := &editRepository{MockMessageRepository: mocks.NewMockMessageRepository(t)}
	svc := service.NewMessageService(repo)
	actor, room, message := uuid.New(), uuid.New(), uuid.New()
	got, err := svc.DeleteMessage(context.Background(), strings.ToUpper(actor.String()), room.String(), message.URN())
	require.NoError(t, err)
	require.Equal(t, message.String(), got.ID)
	require.Equal(t, []editCall{{room: room.String(), actor: actor.String(), message: message.String(), deleted: true}}, repo.calls)

	repo.err = domain.ErrForbidden
	_, err = svc.DeleteMessage(context.Background(), actor.String(), room.String(), message.String())
	require.ErrorIs(t, err, domain.ErrForbidden)
}

func TestEditMessage_UnavailableWithoutEditStorage(t *testing.T) {
	svc := service.NewMessageService(mocks.NewMockMessageRepository(t))
	actor, room, message := uuid.NewString(), uuid.NewString(), uuid.NewString()
	_, err := svc.EditMessage(context.Background(), actor, room, message, "x", 0)
	require.ErrorIs(t, err, service.ErrEditsUnavailable)
	_, err = svc.DeleteMessage(context.Background(), actor, room, message)
	require.ErrorIs(t, err, service.ErrEditsUnavailable)
}
