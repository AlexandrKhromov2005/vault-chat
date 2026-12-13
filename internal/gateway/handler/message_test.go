package handler_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
)

func TestMessageREST_CredentialsAndResponses(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	credential := mock.MatchedBy(func(ctx context.Context) bool {
		md, _ := metadata.FromOutgoingContext(ctx)
		return len(md.Get("authorization")) == 1 && md.Get("authorization")[0] == "Bearer access"
	})
	message := &chatv1.Message{Id: "message", RoomId: "room", SenderId: "actor", ClientMessageId: "key", Text: "hello"}
	client.EXPECT().SendMessage(credential, &chatv1.SendMessageRequest{RoomId: "room", ClientMessageId: "key", Text: "hello"}).Return(&chatv1.SendMessageResponse{Message: message}, nil).Once()
	req := chatRequest(http.MethodPost, `{"client_message_id":"key","text":"hello"}`)
	req.SetPathValue("room_id", "room")
	rec := httptest.NewRecorder()
	h.SendMessage(rec, req)
	require.Equal(t, 200, rec.Code)
	require.Contains(t, rec.Body.String(), `"message_id":"message"`)
	req = chatRequest(http.MethodGet, "")
	req.SetPathValue("room_id", "room")
	req.URL.RawQuery = "cursor=5&limit=2"
	client.EXPECT().ListMessages(credential, &chatv1.ListMessagesRequest{RoomId: "room", Cursor: "5", Limit: 2}).Return(&chatv1.ListMessagesResponse{Messages: []*chatv1.Message{message}, NextCursor: "3"}, nil).Once()
	rec = httptest.NewRecorder()
	h.Messages(rec, req)
	require.Equal(t, 200, rec.Code)
	require.Contains(t, rec.Body.String(), `"next_cursor":"3"`)
	client.EXPECT().ListMessages(mock.Anything, &chatv1.ListMessagesRequest{RoomId: "room"}).Return(&chatv1.ListMessagesResponse{}, nil).Once()
	req.URL.RawQuery = ""
	rec = httptest.NewRecorder()
	h.Messages(rec, req)
	require.Contains(t, rec.Body.String(), `"messages":[]`)
}

func TestMessageREST_RejectsAmbiguousInputs(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	for _, method := range []http.HandlerFunc{h.SendMessage, h.Messages} {
		rec := httptest.NewRecorder()
		method(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		require.Equal(t, 401, rec.Code)
	}
	for _, body := range []string{`{"client_message_id":"key","text":"hi","sender_id":"other"}`, `{} {}`, `{`} {
		rec := httptest.NewRecorder()
		h.SendMessage(rec, chatRequest(http.MethodPost, body))
		require.Equal(t, 400, rec.Code)
	}
	for _, query := range []string{
		"limit=101", "limit=-1", "limit=0", "limit=01", "limit=", "limit=1&limit=2", "cursor=1&cursor=2", "cursor=%zz", "actor=x", "cursor=01",
		"after=", "after=01", "after=-1", "after=x", "after=0&after=1", "cursor=2&after=1", "after=1&cursor=",
	} {
		req := chatRequest(http.MethodGet, "")
		req.URL.RawQuery = query
		rec := httptest.NewRecorder()
		h.Messages(rec, req)
		require.Equal(t, 400, rec.Code, query)
	}
	require.Empty(t, client.Calls)
}

func TestMessageREST_CatchUpAfterPosition(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	message := &chatv1.Message{Id: "message", RoomId: "room", SenderId: "actor", ClientMessageId: "key", Text: "missed", Sequence: 8}
	client.EXPECT().ListMessages(mock.Anything, &chatv1.ListMessagesRequest{RoomId: "room", After: "7", Limit: 100}).Return(&chatv1.ListMessagesResponse{Messages: []*chatv1.Message{message}, NextCursor: "8"}, nil).Once()
	req := chatRequest(http.MethodGet, "")
	req.SetPathValue("room_id", "room")
	req.URL.RawQuery = "after=7&limit=100"
	rec := httptest.NewRecorder()
	h.Messages(rec, req)
	require.Equal(t, 200, rec.Code)
	require.JSONEq(t, `{"messages":[{"message_id":"message","room_id":"room","sender_id":"actor","client_message_id":"key","text":"missed","sequence":8,"created_at":"1970-01-01T00:00:00Z"}],"next_cursor":"8"}`, rec.Body.String())
	client.EXPECT().ListMessages(mock.Anything, &chatv1.ListMessagesRequest{RoomId: "room", After: "0"}).Return(&chatv1.ListMessagesResponse{}, nil).Once()
	req.URL.RawQuery = "after=0"
	rec = httptest.NewRecorder()
	h.Messages(rec, req)
	require.Equal(t, 200, rec.Code)
}

func TestEncryptedMessageREST(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	credential := mock.MatchedBy(func(ctx context.Context) bool {
		md, _ := metadata.FromOutgoingContext(ctx)
		return len(md.Get("authorization")) == 1 && md.Get("authorization")[0] == "Bearer access"
	})
	envelope := []byte{1, 2, 3, 4}
	message := &chatv1.Message{Id: "message", RoomId: "room", ClientMessageId: "key", EncryptedEnvelope: envelope}
	client.EXPECT().SendEncryptedMessage(credential, &chatv1.SendEncryptedMessageRequest{RoomId: "room", ClientMessageId: "key", Envelope: envelope}).Return(&chatv1.SendEncryptedMessageResponse{Message: message}, nil).Once()
	req := chatRequest(http.MethodPost, `{"client_message_id":"key","envelope":"AQIDBA=="}`)
	req.SetPathValue("room_id", "room")
	rec := httptest.NewRecorder()
	h.SendEncryptedMessage(rec, req)
	require.Equal(t, 200, rec.Code)
	require.Contains(t, rec.Body.String(), `"encrypted_envelope":"AQIDBA=="`)
}

func TestEncryptedMessageREST_RejectsInvalidInput(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	for _, test := range []struct {
		body string
		code int
	}{
		{`{"client_message_id":"key","envelope":"%%%"}`, 400},
		{`{"client_message_id":"key","envelope":""}`, 400},
		{`{"client_message_id":"key","envelope":"AQIDBA==","text":"plaintext"}`, 400},
		{`{"client_message_id":"key","envelope":"` + strings.Repeat("A", 129*1024) + `"}`, 413},
	} {
		req := chatRequest(http.MethodPost, test.body)
		rec := httptest.NewRecorder()
		h.SendEncryptedMessage(rec, req)
		require.Equal(t, test.code, rec.Code)
	}
	require.Empty(t, client.Calls)
}
