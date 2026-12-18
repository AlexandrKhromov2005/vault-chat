package handler_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
)

func TestSearchMessagesREST_ForwardsBoundedBodyAndReturnsPage(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	message := &chatv1.Message{Id: "message", RoomId: "room", SenderId: "actor", Text: "category"}
	client.EXPECT().SearchMessages(mock.Anything, &chatv1.SearchMessagesRequest{
		RoomId: "room",
		Query:  "cat",
		Mode:   chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX,
		Cursor: "9",
		Limit:  2,
	}).Return(&chatv1.SearchMessagesResponse{Messages: []*chatv1.Message{message}, NextCursor: "3"}, nil).Once()
	req := chatRequest(http.MethodPost, `{"query":"cat","mode":"prefix","cursor":"9","limit":2}`)
	req.SetPathValue("room_id", "room")
	rec := httptest.NewRecorder()
	h.SearchMessages(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.Contains(t, rec.Body.String(), `"message_id":"message"`)
	require.Contains(t, rec.Body.String(), `"next_cursor":"3"`)
}

func TestSearchMessagesREST_RejectsMalformedInput(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	rec := httptest.NewRecorder()
	h.SearchMessages(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{"query":"cat","mode":"prefix","extra":true}`, http.StatusBadRequest},
		{`{"query":"cat","mode":"unknown"}`, http.StatusBadRequest},
		{`{"query":"cat"}`, http.StatusBadRequest},
		{`{"query":"!!!","mode":"prefix"}`, http.StatusBadRequest},
		{`{"query":"cat","mode":"prefix","cursor":"01"}`, http.StatusBadRequest},
		{`{"query":"cat","mode":"prefix","limit":-1}`, http.StatusBadRequest},
		{`{"query":"cat","mode":"phrase","limit":51}`, http.StatusBadRequest},
		{`{"query":"` + strings.Repeat("x", 9*1024) + `","mode":"prefix"}`, http.StatusRequestEntityTooLarge},
	} {
		rec = httptest.NewRecorder()
		h.SearchMessages(rec, chatRequest(http.MethodPost, tc.body))
		require.Equal(t, tc.code, rec.Code, tc.body)
	}
	require.Empty(t, client.Calls)
}

func TestSearchMessagesREST_MapsBackendErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{status.Error(codes.NotFound, "room not found"), http.StatusNotFound},
		{status.Error(codes.FailedPrecondition, "encrypted"), http.StatusConflict},
		{status.Error(codes.Unavailable, "private address"), http.StatusServiceUnavailable},
	} {
		t.Run(status.Code(tc.err).String(), func(t *testing.T) {
			client := mocks.NewMockChatClient(t)
			h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
			client.EXPECT().SearchMessages(mock.Anything, mock.Anything).Return(nil, tc.err).Once()
			rec := httptest.NewRecorder()
			h.SearchMessages(rec, chatRequest(http.MethodPost, `{"query":"cat","mode":"phrase"}`))
			require.Equal(t, tc.code, rec.Code)
			require.NotContains(t, rec.Body.String(), "private")
			require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		})
	}
}
