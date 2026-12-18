package handler_test

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

type reactionCall struct {
	actor, room, message, reaction string
	reacted                        bool
}

// reactingMessages adds reactions to the generated message service mock.
type reactingMessages struct {
	*mocks.MockMessageService
	calls  []reactionCall
	result *domain.MessageReactions
	err    error
}

func (m *reactingMessages) SetReaction(_ context.Context, actor, room, message, reaction string, reacted bool) (*domain.MessageReactions, error) {
	m.calls = append(m.calls, reactionCall{actor, room, message, reaction, reacted})
	return m.result, m.err
}

func TestReactionRPC_VerifiedActorAndAggregate(t *testing.T) {
	auth := mocks.NewMockIdentityClient(t)
	messages := &reactingMessages{MockMessageService: mocks.NewMockMessageService(t)}
	h := handler.NewGRPCHandler(nil, messages, auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	actor, room, message := uuid.NewString(), uuid.NewString(), uuid.NewString()
	auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Times(2)
	messages.result = &domain.MessageReactions{MessageID: message, Version: 5, Counts: []domain.ReactionCount{
		{Reaction: domain.ThumbsUp, Count: 2, Me: true}, {Reaction: domain.Fire, Count: 1},
	}}

	got, err := h.SetReaction(authorizedContext(), &chatv1.SetReactionRequest{RoomId: room, MessageId: message, Reaction: "thumbs_up", Reacted: true})
	require.NoError(t, err)
	require.True(t, proto.Equal(&chatv1.SetReactionResponse{MessageId: message, ReactionsVersion: 5, Reactions: []*chatv1.ReactionCount{
		{Reaction: "thumbs_up", Count: 2, Me: true}, {Reaction: "fire", Count: 1},
	}}, got), "got %v", got)
	_, err = h.SetReaction(authorizedContext(), &chatv1.SetReactionRequest{RoomId: room, MessageId: message, Reaction: "fire"})
	require.NoError(t, err)
	require.Equal(t, []reactionCall{{actor, room, message, "thumbs_up", true}, {actor, room, message, "fire", false}}, messages.calls)

	_, err = h.SetReaction(context.Background(), &chatv1.SetReactionRequest{RoomId: room, MessageId: message, Reaction: "fire"})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Len(t, messages.calls, 2)
}

func TestReactionRPC_SafeErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code codes.Code
	}{
		{validator.ErrInvalidReaction, codes.InvalidArgument}, {validator.ErrInvalidID, codes.InvalidArgument},
		{domain.ErrNotFound, codes.NotFound}, {domain.ErrEncryptedReactionsUnsupported, codes.FailedPrecondition},
		{context.DeadlineExceeded, codes.DeadlineExceeded},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			auth := mocks.NewMockIdentityClient(t)
			messages := &reactingMessages{MockMessageService: mocks.NewMockMessageService(t), err: tc.err}
			h := handler.NewGRPCHandler(nil, messages, auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
			auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: uuid.NewString()}, nil).Once()
			_, err := h.SetReaction(authorizedContext(), &chatv1.SetReactionRequest{RoomId: "room", MessageId: "message", Reaction: "heart", Reacted: true})
			require.Equal(t, tc.code, status.Code(err))
		})
	}
}

func TestReactionRPC_UnavailableWithoutReactionStorage(t *testing.T) {
	auth := mocks.NewMockIdentityClient(t)
	h := handler.NewGRPCHandler(nil, mocks.NewMockMessageService(t), auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: uuid.NewString()}, nil).Once()
	_, err := h.SetReaction(authorizedContext(), &chatv1.SetReactionRequest{RoomId: "room", MessageId: "message", Reaction: "heart"})
	require.Equal(t, codes.Unimplemented, status.Code(err))
}

func TestMessageRPC_HistoryCarriesReactions(t *testing.T) {
	messages, auth := mocks.NewMockMessageService(t), mocks.NewMockIdentityClient(t)
	h := handler.NewGRPCHandler(nil, messages, auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	actor, room := uuid.NewString(), uuid.NewString()
	auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Once()
	message := &domain.Message{ID: uuid.NewString(), RoomID: room, SenderID: actor, ClientID: uuid.NewString(), Text: "hi", Sequence: 1,
		Reactions: []domain.ReactionCount{{Reaction: domain.Party, Count: 3, Me: true}}, ReactionsVersion: 7}
	messages.EXPECT().History(mock.Anything, actor, room, "", "", 0).Return(&service.MessagePage{Messages: []*domain.Message{message}}, nil).Once()
	page, err := h.ListMessages(authorizedContext(), &chatv1.ListMessagesRequest{RoomId: room})
	require.NoError(t, err)
	require.Len(t, page.GetMessages(), 1)
	require.Equal(t, int64(7), page.GetMessages()[0].GetReactionsVersion())
	require.True(t, proto.Equal(&chatv1.ReactionCount{Reaction: "party", Count: 3, Me: true}, page.GetMessages()[0].GetReactions()[0]))
}
