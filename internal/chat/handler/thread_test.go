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
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

type replyCall struct {
	actor, room, client, root, text string
	ids                             []string
	// credential is the bearer token forwarded to Media, if any.
	credential string
}

type repliesCall struct {
	actor, room, root, cursor, after string
	limit                            int
}

// threadingMessages adds threads (ADR 0017) to the generated message service mock.
type threadingMessages struct {
	*mocks.MockMessageService
	sends   []replyCall
	reads   []repliesCall
	message *domain.Message
	page    *service.ThreadPage
	err     error
}

func (m *threadingMessages) SendReply(ctx context.Context, actor, room, client, root, text string, ids []string) (*domain.Message, error) {
	call := replyCall{actor: actor, room: room, client: client, root: root, text: text, ids: ids}
	if md, ok := metadata.FromOutgoingContext(ctx); ok && len(md.Get("authorization")) == 1 {
		call.credential = md.Get("authorization")[0]
	}
	m.sends = append(m.sends, call)
	return m.message, m.err
}

func (m *threadingMessages) ThreadReplies(_ context.Context, actor, room, root, cursor, after string, limit int) (*service.ThreadPage, error) {
	m.reads = append(m.reads, repliesCall{actor: actor, room: room, root: root, cursor: cursor, after: after, limit: limit})
	return m.page, m.err
}

func newThreadHandler(t *testing.T, messages handler.MessageService, actor string, calls int) *handler.GRPCHandler {
	t.Helper()
	auth := mocks.NewMockIdentityClient(t)
	if calls > 0 {
		auth.EXPECT().ValidateToken(mock.Anything, mock.Anything).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Times(calls)
	}
	return handler.NewGRPCHandler(nil, messages, auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
}

func TestThreadRPC_SendRoutesRepliesUnderTheVerifiedActor(t *testing.T) {
	messages := &threadingMessages{MockMessageService: mocks.NewMockMessageService(t)}
	actor, room, client, root, file := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	h := newThreadHandler(t, messages, actor, 3)
	created := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	messages.message = &domain.Message{ID: "reply", RoomID: room, SenderID: actor, ClientID: client, Text: "agreed", Sequence: 9, CreatedAt: created, ThreadRootID: root}

	got, err := h.SendMessage(authorizedContext(), &chatv1.SendMessageRequest{RoomId: room, ClientMessageId: client, Text: "agreed", ThreadRootId: root})
	require.NoError(t, err)
	require.True(t, proto.Equal(&chatv1.SendMessageResponse{Message: &chatv1.Message{Id: "reply", RoomId: room, SenderId: actor, ClientMessageId: client,
		Text: "agreed", Sequence: 9, CreatedAt: timestamppb.New(created), ThreadRootId: root}}, got), "got %v", got)
	// Files are verified by Media with the caller's own credential.
	_, err = h.SendMessage(authorizedContext(), &chatv1.SendMessageRequest{RoomId: room, ClientMessageId: client, ThreadRootId: root, AttachmentIds: []string{file}})
	require.NoError(t, err)
	require.Equal(t, []replyCall{
		{actor: actor, room: room, client: client, root: root, text: "agreed"},
		{actor: actor, room: room, client: client, root: root, ids: []string{file}, credential: "Bearer access"},
	}, messages.sends)

	// Without a root the message goes to the main flow as before.
	messages.EXPECT().SendMessage(mock.Anything, actor, room, client, "top").Return(&domain.Message{ID: "top", RoomID: room, CreatedAt: created}, nil).Once()
	_, err = h.SendMessage(authorizedContext(), &chatv1.SendMessageRequest{RoomId: room, ClientMessageId: client, Text: "top"})
	require.NoError(t, err)
	require.Len(t, messages.sends, 2)
}

func TestThreadRPC_ListAnswersTheRootAndAPage(t *testing.T) {
	messages := &threadingMessages{MockMessageService: mocks.NewMockMessageService(t)}
	actor, room, root := uuid.NewString(), uuid.NewString(), uuid.NewString()
	h := newThreadHandler(t, messages, actor, 1)
	created := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	messages.page = &service.ThreadPage{
		Root: &domain.Message{ID: root, RoomID: room, SenderID: actor, ClientID: "c", Sequence: 2, CreatedAt: created, Revision: 1, DeletedAt: created.Add(time.Hour),
			ReplyCount: 3, LastReplySequence: 9, LastReplyAt: created.Add(time.Minute)},
		Messages:   []*domain.Message{{ID: "reply", RoomID: room, SenderID: actor, ClientID: "d", Text: "re", Sequence: 9, CreatedAt: created.Add(time.Minute), ThreadRootID: root}},
		NextCursor: "9",
	}
	got, err := h.ListThreadReplies(authorizedContext(), &chatv1.ListThreadRepliesRequest{RoomId: room, ThreadRootId: root, Cursor: "12", Limit: 1})
	require.NoError(t, err)
	require.True(t, proto.Equal(&chatv1.ListThreadRepliesResponse{
		Root: &chatv1.Message{Id: root, RoomId: room, SenderId: actor, ClientMessageId: "c", Sequence: 2, CreatedAt: timestamppb.New(created), Revision: 1,
			DeletedAt: timestamppb.New(created.Add(time.Hour)), ReplyCount: 3, LastReplySequence: 9, LastReplyAt: timestamppb.New(created.Add(time.Minute))},
		Messages: []*chatv1.Message{{Id: "reply", RoomId: room, SenderId: actor, ClientMessageId: "d", Text: "re", Sequence: 9,
			CreatedAt: timestamppb.New(created.Add(time.Minute)), ThreadRootId: root}},
		NextCursor: "9",
	}, got), "got %v", got)
	require.Equal(t, []repliesCall{{actor: actor, room: room, root: root, cursor: "12", limit: 1}}, messages.reads)
}

func TestThreadRPC_SafeErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code codes.Code
	}{
		{domain.ErrThreadRootIsReply, codes.FailedPrecondition}, {domain.ErrThreadRootDeleted, codes.FailedPrecondition},
		{domain.ErrEncryptedThreadsUnsupported, codes.FailedPrecondition}, {domain.ErrNotFound, codes.NotFound},
		{domain.ErrMessageConflict, codes.AlreadyExists}, {service.ErrThreadsUnavailable, codes.Unimplemented},
		{service.ErrCatchUpWithCursor, codes.InvalidArgument}, {context.DeadlineExceeded, codes.DeadlineExceeded},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			messages := &threadingMessages{MockMessageService: mocks.NewMockMessageService(t), err: tc.err}
			h := newThreadHandler(t, messages, uuid.NewString(), 2)
			_, err := h.SendMessage(authorizedContext(), &chatv1.SendMessageRequest{RoomId: "room", ClientMessageId: "c", Text: "x", ThreadRootId: "root"})
			require.Equal(t, tc.code, status.Code(err))
			_, err = h.ListThreadReplies(authorizedContext(), &chatv1.ListThreadRepliesRequest{RoomId: "room", ThreadRootId: "root"})
			require.Equal(t, tc.code, status.Code(err))
		})
	}
}

func TestThreadRPC_RequiresIdentityAndThreadSupport(t *testing.T) {
	messages := &threadingMessages{MockMessageService: mocks.NewMockMessageService(t)}
	h := newThreadHandler(t, messages, uuid.NewString(), 0)
	_, err := h.SendMessage(context.Background(), &chatv1.SendMessageRequest{RoomId: "room", ClientMessageId: "c", Text: "x", ThreadRootId: "root"})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = h.ListThreadReplies(context.Background(), &chatv1.ListThreadRepliesRequest{RoomId: "room", ThreadRootId: "root"})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Empty(t, messages.sends)
	require.Empty(t, messages.reads)

	// A service without threads never posts a reply to the main flow.
	plain := newThreadHandler(t, mocks.NewMockMessageService(t), uuid.NewString(), 2)
	_, err = plain.SendMessage(authorizedContext(), &chatv1.SendMessageRequest{RoomId: "room", ClientMessageId: "c", Text: "x", ThreadRootId: "root"})
	require.Equal(t, codes.Unimplemented, status.Code(err))
	_, err = plain.ListThreadReplies(authorizedContext(), &chatv1.ListThreadRepliesRequest{RoomId: "room", ThreadRootId: "root"})
	require.Equal(t, codes.Unimplemented, status.Code(err))
}
