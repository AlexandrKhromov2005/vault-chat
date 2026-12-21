package handler_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
)

func repliesRequest(query string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/?"+query, nil)
	req.SetPathValue("room_id", "room")
	req.SetPathValue("message_id", "root")
	return req.WithContext(middleware.WithIdentity(req.Context(), middleware.Identity{UserID: "actor", Token: "access"}))
}

func TestThreadREST_SendForwardsTheRoot(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	created := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	client.EXPECT().SendMessage(mock.Anything, &chatv1.SendMessageRequest{RoomId: "room", ClientMessageId: "key", Text: "agreed", ThreadRootId: "root"}).
		Return(&chatv1.SendMessageResponse{Message: &chatv1.Message{Id: "reply", RoomId: "room", SenderId: "s", ClientMessageId: "key", Text: "agreed",
			Sequence: 9, CreatedAt: timestamppb.New(created), ThreadRootId: "root"}}, nil).Once()
	req := chatRequest(http.MethodPost, `{"client_message_id":"key","text":"agreed","thread_root_id":"root"}`)
	req.SetPathValue("room_id", "room")
	rec := httptest.NewRecorder()
	h.SendMessage(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"message_id":"reply","room_id":"room","sender_id":"s","client_message_id":"key","text":"agreed","sequence":9,
		"created_at":"2026-12-20T12:00:00Z","thread_root_id":"root"}`, rec.Body.String())

	// A thread refusal reaches the client as a conflict.
	for code, want := range map[codes.Code]struct {
		status int
		code   string
	}{
		codes.FailedPrecondition: {http.StatusConflict, "failed_precondition"}, codes.AlreadyExists: {http.StatusConflict, "already_exists"},
		codes.NotFound: {http.StatusNotFound, "not_found"},
	} {
		client.EXPECT().SendMessage(mock.Anything, mock.Anything).Return(nil, status.Error(code, "backend")).Once()
		req := chatRequest(http.MethodPost, `{"client_message_id":"key","text":"x","thread_root_id":"root"}`)
		rec := httptest.NewRecorder()
		h.SendMessage(rec, req)
		require.Equal(t, want.status, rec.Code, code.String())
		require.Contains(t, rec.Body.String(), `"code":"`+want.code+`"`, code.String())
	}
}

func TestThreadREST_RepliesAnswerTheRootAndAPage(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	credential := mock.MatchedBy(func(ctx context.Context) bool {
		md, _ := metadata.FromOutgoingContext(ctx)
		return len(md.Get("authorization")) == 1 && md.Get("authorization")[0] == "Bearer access"
	})
	created := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	client.EXPECT().ListThreadReplies(credential, &chatv1.ListThreadRepliesRequest{RoomId: "room", ThreadRootId: "root", Cursor: "12", Limit: 2}).
		Return(&chatv1.ListThreadRepliesResponse{
			Root: &chatv1.Message{Id: "root", RoomId: "room", SenderId: "s", ClientMessageId: "c", Text: "plan?", Sequence: 2, CreatedAt: timestamppb.New(created),
				ReplyCount: 3, LastReplySequence: 9, LastReplyAt: timestamppb.New(created.Add(time.Minute))},
			Messages: []*chatv1.Message{{Id: "reply", RoomId: "room", SenderId: "s", ClientMessageId: "d", Text: "yes", Sequence: 9,
				CreatedAt: timestamppb.New(created.Add(time.Minute)), ThreadRootId: "root"}},
			NextCursor: "9",
		}, nil).Once()
	rec := httptest.NewRecorder()
	h.ThreadReplies(rec, repliesRequest("cursor=12&limit=2"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"root":{"message_id":"root","room_id":"room","sender_id":"s","client_message_id":"c","text":"plan?","sequence":2,
		"created_at":"2026-12-20T12:00:00Z","reply_count":3,"last_reply_sequence":9,"last_reply_at":"2026-12-20T12:01:00Z"},
		"messages":[{"message_id":"reply","room_id":"room","sender_id":"s","client_message_id":"d","text":"yes","sequence":9,
		"created_at":"2026-12-20T12:01:00Z","thread_root_id":"root"}],"next_cursor":"9"}`, rec.Body.String())

	// Catch-up within the thread; an empty page is an empty array.
	client.EXPECT().ListThreadReplies(mock.Anything, &chatv1.ListThreadRepliesRequest{RoomId: "room", ThreadRootId: "root", After: "0"}).
		Return(&chatv1.ListThreadRepliesResponse{Root: &chatv1.Message{Id: "root", RoomId: "room", CreatedAt: timestamppb.New(created)}}, nil).Once()
	rec = httptest.NewRecorder()
	h.ThreadReplies(rec, repliesRequest("after=0"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"root":{"message_id":"root","room_id":"room","sender_id":"","client_message_id":"","text":"","sequence":0,
		"created_at":"2026-12-20T12:00:00Z"},"messages":[],"next_cursor":""}`, rec.Body.String())
}

func TestThreadREST_RejectsMalformedQueriesBeforeChat(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	for _, query := range []string{"cursor=01", "cursor=0", "after=-1", "after=", "after=01", "cursor=5&after=0", "cursor=&after=0",
		"limit=0", "limit=101", "limit=1&limit=2", "limit=+1", "root=x", "cursor=1&cursor=2", "%zz"} {
		rec := httptest.NewRecorder()
		h.ThreadReplies(rec, repliesRequest(query))
		require.Equal(t, http.StatusBadRequest, rec.Code, query)
	}
	require.Empty(t, client.Calls)
}

func TestThreadREST_RequiresIdentityAndMapsBackendErrors(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	rec := httptest.NewRecorder()
	h.ThreadReplies(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Empty(t, client.Calls)

	for code, want := range map[codes.Code]struct {
		status int
		code   string
	}{
		codes.InvalidArgument: {http.StatusBadRequest, "invalid_argument"}, codes.NotFound: {http.StatusNotFound, "not_found"},
		codes.FailedPrecondition: {http.StatusConflict, "failed_precondition"}, codes.Unavailable: {http.StatusServiceUnavailable, "unavailable"},
		codes.DeadlineExceeded: {http.StatusGatewayTimeout, "timeout"},
	} {
		client.EXPECT().ListThreadReplies(mock.Anything, mock.Anything).Return(nil, status.Error(code, "backend")).Once()
		rec := httptest.NewRecorder()
		h.ThreadReplies(rec, repliesRequest(""))
		require.Equal(t, want.status, rec.Code, code.String())
		require.Contains(t, rec.Body.String(), `"code":"`+want.code+`"`, code.String())
	}
}
