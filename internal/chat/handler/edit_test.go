package handler_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

type editCall struct {
	actor, room, message, text string
	revision                   int64
	deleted                    bool
}

// editingMessages adds edits to the generated message service mock.
type editingMessages struct {
	*mocks.MockMessageService
	calls  []editCall
	result *domain.Message
	err    error
}

func (m *editingMessages) EditMessage(_ context.Context, actor, room, message, text string, revision int64) (*domain.Message, error) {
	m.calls = append(m.calls, editCall{actor: actor, room: room, message: message, text: text, revision: revision})
	return m.result, m.err
}

func (m *editingMessages) DeleteMessage(_ context.Context, actor, room, message string) (*domain.Message, error) {
	m.calls = append(m.calls, editCall{actor: actor, room: room, message: message, deleted: true})
	return m.result, m.err
}

func TestEditRPC_VerifiedActorAndMessageAfterTheChange(t *testing.T) {
	auth := mocks.NewMockIdentityClient(t)
	messages := &editingMessages{MockMessageService: mocks.NewMockMessageService(t)}
	h := handler.NewGRPCHandler(nil, messages, auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	actor, room, message := uuid.NewString(), uuid.NewString(), uuid.NewString()
	auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Times(2)
	created := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	messages.result = &domain.Message{ID: message, RoomID: room, SenderID: actor, ClientID: "c", Text: "fixed", Sequence: 4, CreatedAt: created,
		Revision: 2, EditedAt: created.Add(time.Minute)}

	got, err := h.EditMessage(authorizedContext(), &chatv1.EditMessageRequest{RoomId: room, MessageId: message, Text: "fixed", Revision: 1})
	require.NoError(t, err)
	require.True(t, proto.Equal(&chatv1.EditMessageResponse{Message: &chatv1.Message{Id: message, RoomId: room, SenderId: actor, ClientMessageId: "c",
		Text: "fixed", Sequence: 4, CreatedAt: timestamppb.New(created), Revision: 2, EditedAt: timestamppb.New(created.Add(time.Minute))}}, got), "got %v", got)

	messages.result = &domain.Message{ID: message, RoomID: room, SenderID: actor, ClientID: "c", Sequence: 4, CreatedAt: created,
		Revision: 3, DeletedAt: created.Add(time.Hour)}
	deleted, err := h.DeleteMessage(authorizedContext(), &chatv1.DeleteMessageRequest{RoomId: room, MessageId: message})
	require.NoError(t, err)
	require.True(t, proto.Equal(&chatv1.DeleteMessageResponse{Message: &chatv1.Message{Id: message, RoomId: room, SenderId: actor, ClientMessageId: "c",
		Sequence: 4, CreatedAt: timestamppb.New(created), Revision: 3, DeletedAt: timestamppb.New(created.Add(time.Hour))}}, deleted), "got %v", deleted)
	require.Equal(t, []editCall{{actor: actor, room: room, message: message, text: "fixed", revision: 1}, {actor: actor, room: room, message: message, deleted: true}},
		messages.calls)

	_, err = h.EditMessage(context.Background(), &chatv1.EditMessageRequest{RoomId: room, MessageId: message, Text: "x"})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = h.DeleteMessage(context.Background(), &chatv1.DeleteMessageRequest{RoomId: room, MessageId: message})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Len(t, messages.calls, 2)
}

func TestEditRPC_SafeErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code codes.Code
	}{
		{validator.ErrInvalidText, codes.InvalidArgument}, {validator.ErrInvalidID, codes.InvalidArgument},
		{service.ErrInvalidRevision, codes.InvalidArgument}, {domain.ErrNotFound, codes.NotFound},
		{domain.ErrForbidden, codes.PermissionDenied}, {domain.ErrMessageDeleted, codes.FailedPrecondition},
		{domain.ErrEditWindowClosed, codes.FailedPrecondition}, {domain.ErrEncryptedEditsUnsupported, codes.FailedPrecondition},
		{domain.ErrRevisionConflict, codes.Aborted}, {context.DeadlineExceeded, codes.DeadlineExceeded},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			auth := mocks.NewMockIdentityClient(t)
			messages := &editingMessages{MockMessageService: mocks.NewMockMessageService(t), err: tc.err}
			h := handler.NewGRPCHandler(nil, messages, auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
			auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: uuid.NewString()}, nil).Times(2)
			_, err := h.EditMessage(authorizedContext(), &chatv1.EditMessageRequest{RoomId: "room", MessageId: "message", Text: "x"})
			require.Equal(t, tc.code, status.Code(err))
			_, err = h.DeleteMessage(authorizedContext(), &chatv1.DeleteMessageRequest{RoomId: "room", MessageId: "message"})
			require.Equal(t, tc.code, status.Code(err))
		})
	}
}

func TestEditRPC_UnimplementedWithoutEditStorage(t *testing.T) {
	auth := mocks.NewMockIdentityClient(t)
	h := handler.NewGRPCHandler(nil, mocks.NewMockMessageService(t), auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: uuid.NewString()}, nil).Times(2)
	_, err := h.EditMessage(authorizedContext(), &chatv1.EditMessageRequest{RoomId: "room", MessageId: "message", Text: "x"})
	require.Equal(t, codes.Unimplemented, status.Code(err))
	_, err = h.DeleteMessage(authorizedContext(), &chatv1.DeleteMessageRequest{RoomId: "room", MessageId: "message"})
	require.Equal(t, codes.Unimplemented, status.Code(err))
}

func TestMessageRPC_HistoryCarriesRevisionAndTombstones(t *testing.T) {
	messages, auth := mocks.NewMockMessageService(t), mocks.NewMockIdentityClient(t)
	h := handler.NewGRPCHandler(nil, messages, auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	actor, room := uuid.NewString(), uuid.NewString()
	auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Once()
	created := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	edited := &domain.Message{ID: uuid.NewString(), RoomID: room, SenderID: actor, Text: "v2", Sequence: 2, CreatedAt: created, Revision: 1, EditedAt: created.Add(time.Second)}
	gone := &domain.Message{ID: uuid.NewString(), RoomID: room, SenderID: actor, Sequence: 1, CreatedAt: created, Revision: 1, DeletedAt: created.Add(time.Second)}
	messages.EXPECT().History(mock.Anything, actor, room, "", "", 0).Return(&service.MessagePage{Messages: []*domain.Message{edited, gone}}, nil).Once()
	page, err := h.ListMessages(authorizedContext(), &chatv1.ListMessagesRequest{RoomId: room})
	require.NoError(t, err)
	require.Len(t, page.GetMessages(), 2)
	require.Equal(t, int64(1), page.GetMessages()[0].GetRevision())
	require.True(t, page.GetMessages()[0].GetEditedAt().AsTime().Equal(created.Add(time.Second)))
	require.Nil(t, page.GetMessages()[0].GetDeletedAt(), "an edited message is not deleted")
	require.True(t, page.GetMessages()[1].GetDeletedAt().AsTime().Equal(created.Add(time.Second)))
	require.Nil(t, page.GetMessages()[1].GetEditedAt(), "a message never edited has no edit time")
}
