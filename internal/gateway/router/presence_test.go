package router_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/presence"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/ratelimit"
)

// everyoneOffline answers every lookup with unknown presence.
type everyoneOffline struct{}

func (everyoneOffline) Lookup(_ context.Context, userIDs []string) ([]presence.Status, error) {
	return make([]presence.Status, len(userIDs)), nil
}

// The presence route is protected, rate limited per user like the other
// room routes and, after that, by a quota of its own.
func TestRouter_PresenceRoute(t *testing.T) {
	const room = "5e0a6c1d-2b3f-4c5d-8e9f-0a1b2c3d4e5f"
	f := newFixture(t)
	f.allow("ip:203.0.113.7")
	rec := f.serve(httptest.NewRequest(http.MethodGet, "/api/v1/rooms/"+room+"/presence", nil))
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).
		Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Times(2)
	f.allow("ip:203.0.113.7")
	f.allow("user:u-1")
	f.presence.EXPECT().Allow(mock.Anything, "presence:user:u-1").
		Return(ratelimit.Result{Allowed: true, Limit: 12, Remaining: 11}, nil).Once()
	f.chat.EXPECT().ListMembers(mock.Anything, &chatv1.ListMembersRequest{RoomId: room, Limit: 2}).
		Return(&chatv1.ListMembersResponse{Members: []*chatv1.Member{{UserId: "u-1"}}}, nil).Once()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/rooms/"+room+"/presence?limit=2", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec = f.serve(req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"presence":[{"user_id":"u-1","status":"offline"}],"next_cursor":""}`, rec.Body.String())
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	f.allow("ip:203.0.113.7")
	f.allow("user:u-1")
	f.presence.EXPECT().Allow(mock.Anything, "presence:user:u-1").
		Return(ratelimit.Result{Allowed: false, Limit: 12, RetryAfter: 5 * time.Second}, nil).Once()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/rooms/"+room+"/presence", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec = f.serve(req)
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "Chat is not asked over the presence quota")
	require.Equal(t, "5", rec.Header().Get("Retry-After"))
}
