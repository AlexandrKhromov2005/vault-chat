package handler_test

import (
	"io"
	"log/slog"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

func TestEncryptedMessageRPC(t *testing.T) {
	messages, auth := mocks.NewMockMessageService(t), mocks.NewMockIdentityClient(t)
	h := handler.NewGRPCHandler(nil, messages, auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	actor, room, key := uuid.NewString(), uuid.NewString(), uuid.NewString()
	ctx := authorizedContext()
	envelope := []byte{1, 2, 3, 4}
	auth.EXPECT().ValidateToken(ctx, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Once()
	want := &domain.Message{ID: uuid.NewString(), RoomID: room, SenderID: actor, ClientID: key, EncryptedEnvelope: envelope}
	messages.EXPECT().SendEncryptedMessage(ctx, actor, room, key, envelope).Return(want, nil).Once()
	response, err := h.SendEncryptedMessage(ctx, &chatv1.SendEncryptedMessageRequest{RoomId: room, ClientMessageId: key, Envelope: envelope})
	require.NoError(t, err)
	require.Equal(t, envelope, response.GetMessage().GetEncryptedEnvelope())
}

func TestEncryptedMessageRPC_Errors(t *testing.T) {
	for _, test := range []struct {
		err  error
		code codes.Code
	}{
		{service.ErrInvalidEnvelope, codes.InvalidArgument},
		{service.ErrEnvelopeBinding, codes.InvalidArgument},
		{domain.ErrMixedMode, codes.FailedPrecondition},
	} {
		t.Run(test.err.Error(), func(t *testing.T) {
			messages, auth := mocks.NewMockMessageService(t), mocks.NewMockIdentityClient(t)
			h := handler.NewGRPCHandler(nil, messages, auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
			actor := uuid.NewString()
			auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Once()
			messages.EXPECT().SendEncryptedMessage(mock.Anything, actor, "room", "key", []byte{1}).Return(nil, test.err).Once()
			_, err := h.SendEncryptedMessage(authorizedContext(), &chatv1.SendEncryptedMessageRequest{RoomId: "room", ClientMessageId: "key", Envelope: []byte{1}})
			require.Equal(t, test.code, status.Code(err))
		})
	}
}
