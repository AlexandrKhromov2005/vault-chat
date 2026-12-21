package router_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
)

func TestRouter_ChatRoutesRequireIdentity(t *testing.T) {
	for _, tc := range []struct{ method, path string }{{"POST", "/api/v1/rooms/direct"}, {"POST", "/api/v1/rooms/encrypted/direct"}, {"POST", "/api/v1/rooms/channels"}, {"POST", "/api/v1/rooms/encrypted/channels"}, {"GET", "/api/v1/rooms/id"}, {"PUT", "/api/v1/rooms/id/members/peer"}, {"GET", "/api/v1/users/peer"}, {"GET", "/api/v1/rooms"}, {"GET", "/api/v1/rooms/id/members"}, {"POST", "/api/v1/rooms/id/messages/search"}, {"DELETE", "/api/v1/rooms/id/members/peer"}, {"DELETE", "/api/v1/rooms/id/members/me"},
		{"PUT", "/api/v1/rooms/id/messages/m/reactions/heart"}, {"DELETE", "/api/v1/rooms/id/messages/m/reactions/heart"},
		{"PATCH", "/api/v1/rooms/id/messages/m"}, {"DELETE", "/api/v1/rooms/id/messages/m"}, {"GET", "/api/v1/rooms/id/messages/m/replies"}} {
		f := newFixture(t)
		f.allow("ip:203.0.113.7")
		rec := f.serve(httptest.NewRequest(tc.method, tc.path, nil))
		require.Equal(t, http.StatusUnauthorized, rec.Code, tc.path)
	}
}

func TestRouter_RoomPathAndPerUserRateLimit(t *testing.T) {
	f := newFixture(t)
	f.allow("ip:203.0.113.7")
	f.allow("user:u-1")
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Once()
	f.chat.EXPECT().GetRoom(mock.Anything, &chatv1.GetRoomRequest{RoomId: "room"}).Return(&chatv1.GetRoomResponse{Room: &chatv1.Room{Id: "room"}}, nil).Once()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/rooms/room", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := f.serve(req)
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestRouter_MessageSearchRoute(t *testing.T) {
	f := newFixture(t)
	f.allow("ip:203.0.113.7")
	f.allow("user:u-1")
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Once()
	f.chat.EXPECT().SearchMessages(mock.Anything, &chatv1.SearchMessagesRequest{
		RoomId: "room",
		Query:  "cat",
		Mode:   chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX,
		Limit:  2,
	}).Return(&chatv1.SearchMessagesResponse{}, nil).Once()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rooms/room/messages/search", strings.NewReader(`{"query":"cat","mode":"prefix","limit":2}`))
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	rec := f.serve(req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
}

func TestRouter_ThreadRepliesRoute(t *testing.T) {
	f := newFixture(t)
	f.allow("ip:203.0.113.7")
	f.allow("user:u-1")
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Once()
	f.chat.EXPECT().ListThreadReplies(mock.Anything, &chatv1.ListThreadRepliesRequest{RoomId: "room", ThreadRootId: "msg", After: "4", Limit: 2}).
		Return(&chatv1.ListThreadRepliesResponse{Root: &chatv1.Message{Id: "msg"}}, nil).Once()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/rooms/room/messages/msg/replies?after=4&limit=2", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := f.serve(req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"root":{"message_id":"msg"`)
}

func TestRouter_ReactionRoutes(t *testing.T) {
	f := newFixture(t)
	for range 2 {
		f.allow("ip:203.0.113.7")
		f.allow("user:u-1")
	}
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Times(2)
	for method, reacted := range map[string]bool{http.MethodPut: true, http.MethodDelete: false} {
		f.chat.EXPECT().SetReaction(mock.Anything, &chatv1.SetReactionRequest{RoomId: "room", MessageId: "msg", Reaction: "fire", Reacted: reacted}).
			Return(&chatv1.SetReactionResponse{MessageId: "msg"}, nil).Once()
		req := httptest.NewRequest(method, "/api/v1/rooms/room/messages/msg/reactions/fire", nil)
		req.Header.Set("Authorization", "Bearer tok")
		rec := f.serve(req)
		require.Equal(t, http.StatusOK, rec.Code, method)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	}
}

func TestRouter_EditRoutes(t *testing.T) {
	f := newFixture(t)
	for range 2 {
		f.allow("ip:203.0.113.7")
		f.allow("user:u-1")
	}
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Times(2)
	f.chat.EXPECT().EditMessage(mock.Anything, &chatv1.EditMessageRequest{RoomId: "room", MessageId: "msg", Text: "fixed", Revision: 4}).
		Return(&chatv1.EditMessageResponse{Message: &chatv1.Message{Id: "msg"}}, nil).Once()
	f.chat.EXPECT().DeleteMessage(mock.Anything, &chatv1.DeleteMessageRequest{RoomId: "room", MessageId: "msg"}).
		Return(&chatv1.DeleteMessageResponse{Message: &chatv1.Message{Id: "msg"}}, nil).Once()
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodPatch, "/api/v1/rooms/room/messages/msg", strings.NewReader(`{"text":"fixed","revision":4}`)),
		httptest.NewRequest(http.MethodDelete, "/api/v1/rooms/room/messages/msg", nil),
	} {
		req.Header.Set("Authorization", "Bearer tok")
		req.Header.Set("Content-Type", "application/json")
		rec := f.serve(req)
		require.Equal(t, http.StatusOK, rec.Code, req.Method)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	}
}

func TestRouter_RoomListRoute(t *testing.T) {
	f := newFixture(t)
	f.allow("ip:203.0.113.7")
	f.allow("user:u-1")
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Once()
	f.chat.EXPECT().ListRooms(mock.Anything, &chatv1.ListRoomsRequest{Limit: 5}).Return(&chatv1.ListRoomsResponse{}, nil).Once()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/rooms?limit=5", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := f.serve(req)
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestRouter_MemberRoutesSeparateLeavingFromRemoval(t *testing.T) {
	f := newFixture(t)
	for range 2 {
		f.allow("ip:203.0.113.7")
		f.allow("user:u-1")
	}
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Times(2)
	f.chat.EXPECT().LeaveRoom(mock.Anything, &chatv1.LeaveRoomRequest{RoomId: "room"}).Return(&chatv1.LeaveRoomResponse{}, nil).Once()
	f.chat.EXPECT().RemoveMember(mock.Anything, &chatv1.RemoveMemberRequest{RoomId: "room", UserId: "peer"}).Return(&chatv1.RemoveMemberResponse{}, nil).Once()
	for _, path := range []string{"/api/v1/rooms/room/members/me", "/api/v1/rooms/room/members/peer"} {
		req := httptest.NewRequest(http.MethodDelete, path, nil)
		req.Header.Set("Authorization", "Bearer tok")
		rec := f.serve(req)
		require.Equal(t, http.StatusNoContent, rec.Code, path)
	}
}
