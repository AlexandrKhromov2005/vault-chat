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
)

func editRequest(method, body string) *http.Request {
	req := chatRequest(method, body)
	req.SetPathValue("room_id", "room")
	req.SetPathValue("message_id", "message")
	return req
}

func TestEditREST_EditForwardsTextRevisionAndCredential(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	credential := mock.MatchedBy(func(ctx context.Context) bool {
		md, _ := metadata.FromOutgoingContext(ctx)
		return len(md.Get("authorization")) == 1 && md.Get("authorization")[0] == "Bearer access"
	})
	created := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	client.EXPECT().EditMessage(credential, &chatv1.EditMessageRequest{RoomId: "room", MessageId: "message", Text: "fixed\n", Revision: 2}).
		Return(&chatv1.EditMessageResponse{Message: &chatv1.Message{Id: "message", RoomId: "room", SenderId: "s", ClientMessageId: "c",
			Text: "fixed\n", Sequence: 4, CreatedAt: timestamppb.New(created), Revision: 3, EditedAt: timestamppb.New(created.Add(time.Minute)),
			ReactionsVersion: 1, Reactions: []*chatv1.ReactionCount{{Reaction: "heart", Count: 1, Me: true}}}}, nil).Once()
	rec := httptest.NewRecorder()
	h.EditMessage(rec, editRequest(http.MethodPatch, `{"text":"fixed\n","revision":2}`))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"message_id":"message","room_id":"room","sender_id":"s","client_message_id":"c","text":"fixed\n","sequence":4,
		"created_at":"2026-12-18T12:00:00Z","revision":3,"edited_at":"2026-12-18T12:01:00Z",
		"reactions":[{"reaction":"heart","count":1,"me":true}],"reactions_version":1}`, rec.Body.String())
}

func TestEditREST_EditRejectsMalformedBodiesBeforeChat(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	for _, body := range []string{``, `{}`, `{"text":"x"}`, `{"revision":0}`, `{"text":"x","revision":-1}`, `{"text":"x","revision":"1"}`,
		`{"text":"x","revision":1.5}`, `{"text":"x","revision":0,"attachment_ids":[]}`, `{"text":"x","revision":0}{}`, `[]`} {
		rec := httptest.NewRecorder()
		h.EditMessage(rec, editRequest(http.MethodPatch, body))
		require.Equal(t, http.StatusBadRequest, rec.Code, body)
	}
	require.Empty(t, client.Calls)
}

func TestEditREST_DeleteAnswersTheTombstone(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	created := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	client.EXPECT().DeleteMessage(mock.Anything, &chatv1.DeleteMessageRequest{RoomId: "room", MessageId: "message"}).
		Return(&chatv1.DeleteMessageResponse{Message: &chatv1.Message{Id: "message", RoomId: "room", SenderId: "s", ClientMessageId: "c",
			Sequence: 4, CreatedAt: timestamppb.New(created), Revision: 1, DeletedAt: timestamppb.New(created.Add(time.Hour))}}, nil).Once()
	rec := httptest.NewRecorder()
	h.DeleteMessage(rec, editRequest(http.MethodDelete, ""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"message_id":"message","room_id":"room","sender_id":"s","client_message_id":"c","text":"","sequence":4,
		"created_at":"2026-12-18T12:00:00Z","revision":1,"deleted_at":"2026-12-18T13:00:00Z"}`, rec.Body.String())
}

func TestEditREST_RequiresIdentityAndMapsBackendErrors(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	for _, method := range []http.HandlerFunc{h.EditMessage, h.DeleteMessage} {
		rec := httptest.NewRecorder()
		method(rec, httptest.NewRequest(http.MethodPatch, "/", nil))
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	}
	require.Empty(t, client.Calls)

	for code, want := range map[codes.Code]struct {
		status int
		code   string
	}{
		codes.InvalidArgument: {http.StatusBadRequest, "invalid_argument"}, codes.NotFound: {http.StatusNotFound, "not_found"},
		codes.PermissionDenied: {http.StatusForbidden, "permission_denied"}, codes.FailedPrecondition: {http.StatusConflict, "failed_precondition"},
		codes.Aborted: {http.StatusConflict, "conflict"}, codes.Unavailable: {http.StatusServiceUnavailable, "unavailable"},
	} {
		client.EXPECT().EditMessage(mock.Anything, mock.Anything).Return(nil, status.Error(code, "backend")).Once()
		rec := httptest.NewRecorder()
		h.EditMessage(rec, editRequest(http.MethodPatch, `{"text":"x","revision":0}`))
		require.Equal(t, want.status, rec.Code, code.String())
		require.Contains(t, rec.Body.String(), `"code":"`+want.code+`"`, code.String())

		client.EXPECT().DeleteMessage(mock.Anything, mock.Anything).Return(nil, status.Error(code, "backend")).Once()
		rec = httptest.NewRecorder()
		h.DeleteMessage(rec, editRequest(http.MethodDelete, ""))
		require.Equal(t, want.status, rec.Code, code.String())
	}
}
