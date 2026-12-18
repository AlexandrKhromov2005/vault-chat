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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
)

func reactionRequest(method string) *http.Request {
	req := chatRequest(method, "")
	req.SetPathValue("room_id", "room")
	req.SetPathValue("message_id", "message")
	req.SetPathValue("reaction", "heart")
	return req
}

func TestReactionREST_PutAndDeleteForwardTheVerifiedCredential(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	credential := mock.MatchedBy(func(ctx context.Context) bool {
		md, _ := metadata.FromOutgoingContext(ctx)
		return len(md.Get("authorization")) == 1 && md.Get("authorization")[0] == "Bearer access"
	})
	client.EXPECT().SetReaction(credential, &chatv1.SetReactionRequest{RoomId: "room", MessageId: "message", Reaction: "heart", Reacted: true}).
		Return(&chatv1.SetReactionResponse{MessageId: "message", ReactionsVersion: 3, Reactions: []*chatv1.ReactionCount{
			{Reaction: "thumbs_up", Count: 1}, {Reaction: "heart", Count: 2, Me: true},
		}}, nil).Once()
	rec := httptest.NewRecorder()
	h.PutReaction(rec, reactionRequest(http.MethodPut))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"message_id":"message","reactions_version":3,"reactions":[
		{"reaction":"thumbs_up","count":1,"me":false},{"reaction":"heart","count":2,"me":true}]}`, rec.Body.String())

	client.EXPECT().SetReaction(credential, &chatv1.SetReactionRequest{RoomId: "room", MessageId: "message", Reaction: "heart"}).
		Return(&chatv1.SetReactionResponse{MessageId: "message"}, nil).Once()
	rec = httptest.NewRecorder()
	h.DeleteReaction(rec, reactionRequest(http.MethodDelete))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"message_id":"message","reactions_version":0,"reactions":[]}`, rec.Body.String())
}

func TestReactionREST_RequiresIdentityAndMapsBackendErrors(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	for _, method := range []http.HandlerFunc{h.PutReaction, h.DeleteReaction} {
		rec := httptest.NewRecorder()
		method(rec, httptest.NewRequest(http.MethodPut, "/", nil))
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	}
	require.Empty(t, client.Calls)

	for code, want := range map[codes.Code]int{
		codes.InvalidArgument: http.StatusBadRequest, codes.NotFound: http.StatusNotFound,
		codes.FailedPrecondition: http.StatusConflict, codes.Unavailable: http.StatusServiceUnavailable,
	} {
		client.EXPECT().SetReaction(mock.Anything, mock.Anything).Return(nil, status.Error(code, "backend")).Once()
		rec := httptest.NewRecorder()
		h.PutReaction(rec, reactionRequest(http.MethodPut))
		require.Equal(t, want, rec.Code, code.String())
	}
}

func TestMessageREST_HistoryCarriesReactionsOnlyWhenPresent(t *testing.T) {
	client := mocks.NewMockChatClient(t)
	h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	reacted := &chatv1.Message{Id: "m1", RoomId: "room", Sequence: 2, ReactionsVersion: 7, Reactions: []*chatv1.ReactionCount{{Reaction: "party", Count: 3, Me: true}}}
	plain := &chatv1.Message{Id: "m2", RoomId: "room", Sequence: 1}
	client.EXPECT().ListMessages(mock.Anything, &chatv1.ListMessagesRequest{RoomId: "room"}).
		Return(&chatv1.ListMessagesResponse{Messages: []*chatv1.Message{reacted, plain}}, nil).Once()
	req := chatRequest(http.MethodGet, "")
	req.SetPathValue("room_id", "room")
	rec := httptest.NewRecorder()
	h.Messages(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	require.Contains(t, body, `"reactions":[{"reaction":"party","count":3,"me":true}],"reactions_version":7`)
	require.Equal(t, 1, strings.Count(body, `"reactions"`), "a message without reactions omits them")
}
