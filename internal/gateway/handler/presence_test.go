package handler_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/presence"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
)

const (
	presenceRoom = "5e0a6c1d-2b3f-4c5d-8e9f-0a1b2c3d4e5f"
	memberAlice  = "0b5f1f7a-6a7e-4d8e-9a43-3f2f4c1d2e10"
	memberBob    = "1c6f2f8b-7b8f-4e9f-8b54-4a3f5d2e3f21"
	memberDave   = "3e8b4bad-9dab-4ab1-8d76-6c5b7f4a5b43"
	outsider     = "2d7a3a9c-8c9a-4fa0-9c65-5b4a6e3f4a32"
)

// countingPresence records the users each lookup asked for.
type countingPresence struct {
	*presence.Store
	lookups atomic.Int32
	asked   atomic.Int32
}

func (r *countingPresence) Lookup(ctx context.Context, userIDs []string) ([]presence.Status, error) {
	r.lookups.Add(1)
	r.asked.Add(int32(len(userIDs)))
	return r.Store.Lookup(ctx, userIDs)
}

// presenceStore is a store on miniredis with the given clock; nil is time.Now.
func presenceStore(t *testing.T, now func() time.Time) (*presence.Store, *miniredis.Miniredis) {
	t.Helper()
	server := miniredis.RunT(t)
	client := ratelimit.NewRedisClient(server.Addr(), "")
	t.Cleanup(func() { _ = client.Close() })
	return presence.NewStore(client, now), server
}

func newPresenceHandler(t *testing.T, store *presence.Store) (*handler.PresenceHandler, *mocks.MockChatClient, *countingPresence) {
	t.Helper()
	client := mocks.NewMockChatClient(t)
	reader := &countingPresence{Store: store}
	return handler.NewPresenceHandler(client, reader, slog.New(slog.NewJSONHandler(io.Discard, nil))), client, reader
}

func presenceRequest(room, query string) *http.Request {
	req := chatRequest(http.MethodGet, "")
	req.SetPathValue("room_id", room)
	req.URL.RawQuery = query
	return req
}

func members(ids ...string) *chatv1.ListMembersResponse {
	resp := &chatv1.ListMembersResponse{}
	for _, id := range ids {
		resp.Members = append(resp.Members, &chatv1.Member{UserId: id})
	}
	return resp
}

// A member gets exactly the page of members that Chat authorized, with the
// caller's token forwarded, and nothing about users outside the room.
func TestPresenceREST_MemberSeesOnlyTheRoomPage(t *testing.T) {
	at := time.Date(2026, 12, 20, 10, 15, 42, 0, time.UTC)
	store, _ := presenceStore(t, func() time.Time { return at })
	ctx := context.Background()
	require.NoError(t, store.Apply(ctx, "gateway-1", []string{memberAlice, memberBob, outsider}, nil))
	require.NoError(t, store.Apply(ctx, "gateway-1", nil, []string{memberBob}))
	h, client, reader := newPresenceHandler(t, store)

	page := members(memberAlice, memberBob, memberDave)
	page.NextCursor = memberDave
	client.EXPECT().ListMembers(mock.MatchedBy(func(ctx context.Context) bool {
		md, _ := metadata.FromOutgoingContext(ctx)
		return len(md.Get("authorization")) == 1 && md.Get("authorization")[0] == "Bearer access"
	}), &chatv1.ListMembersRequest{RoomId: presenceRoom, Cursor: memberAlice, Limit: 3}).Return(page, nil).Once()
	rec := httptest.NewRecorder()
	h.Room(rec, presenceRequest(presenceRoom, "cursor="+memberAlice+"&limit=3"))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"presence":[
		{"user_id":"`+memberAlice+`","status":"online"},
		{"user_id":"`+memberBob+`","status":"offline","last_seen":"2026-12-20T10:15:00Z"},
		{"user_id":"`+memberDave+`","status":"offline"}],
		"next_cursor":"`+memberDave+`"}`, rec.Body.String())
	require.Equal(t, int32(3), reader.asked.Load())

	client.EXPECT().ListMembers(mock.Anything, &chatv1.ListMembersRequest{RoomId: presenceRoom}).Return(members(), nil).Once()
	rec = httptest.NewRecorder()
	h.Room(rec, presenceRequest(presenceRoom, ""))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"presence":[],"next_cursor":""}`, rec.Body.String())
}

// Strangers, former members and absent rooms are indistinguishable, and
// Redis is never read for them.
func TestPresenceREST_OutsidersGetNotFound(t *testing.T) {
	store, _ := presenceStore(t, nil)
	require.NoError(t, store.Apply(context.Background(), "gateway-1", []string{memberAlice}, nil))
	h, client, reader := newPresenceHandler(t, store)
	for _, caller := range []string{"stranger", "former member", "absent room"} {
		client.EXPECT().ListMembers(mock.Anything, &chatv1.ListMembersRequest{RoomId: presenceRoom}).
			Return(nil, status.Error(codes.NotFound, "room not found")).Once()
		rec := httptest.NewRecorder()
		h.Room(rec, presenceRequest(presenceRoom, ""))
		require.Equal(t, http.StatusNotFound, rec.Code, caller)
		require.NotContains(t, rec.Body.String(), memberAlice, caller)
		require.Contains(t, rec.Body.String(), `"not_found"`, caller)
	}
	require.Zero(t, reader.lookups.Load())
}

// Malformed room IDs and queries are refused before Chat or Redis.
func TestPresenceREST_RejectsMalformedRequests(t *testing.T) {
	store, _ := presenceStore(t, nil)
	h, client, reader := newPresenceHandler(t, store)
	rec := httptest.NewRecorder()
	h.Room(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusUnauthorized, rec.Code, "no identity")

	for _, room := range []string{"", "room", "00000000-0000-0000-0000-000000000000", "urn:uuid:" + presenceRoom, presenceRoom + "0", "../" + presenceRoom} {
		rec := httptest.NewRecorder()
		h.Room(rec, presenceRequest(room, ""))
		require.Equal(t, http.StatusBadRequest, rec.Code, room)
		require.Contains(t, rec.Body.String(), `"invalid_argument"`, room)
	}
	id := uuid.NewString()
	for _, query := range []string{"limit=0", "limit=101", "limit=-1", "limit=1e2", "cursor=1", "cursor=" + id + "&cursor=" + id,
		"cursor=urn:uuid:" + id, "user_id=" + id, "%zz"} {
		rec := httptest.NewRecorder()
		h.Room(rec, presenceRequest(presenceRoom, query))
		require.Equal(t, http.StatusBadRequest, rec.Code, query)
		require.Contains(t, rec.Body.String(), `"invalid_argument"`, query)
	}
	require.Empty(t, client.Calls)
	require.Zero(t, reader.lookups.Load())
}

// The largest page, 100 members, is read with one lookup.
func TestPresenceREST_LargestPageIsOneLookup(t *testing.T) {
	store, _ := presenceStore(t, nil)
	ids := make([]string, presence.MaxLookup)
	for i := range ids {
		ids[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
	}
	require.NoError(t, store.Apply(context.Background(), "gateway-1", ids[:50], nil))
	h, client, reader := newPresenceHandler(t, store)
	client.EXPECT().ListMembers(mock.Anything, &chatv1.ListMembersRequest{RoomId: presenceRoom, Limit: 100}).Return(members(ids...), nil).Once()
	rec := httptest.NewRecorder()
	h.Room(rec, presenceRequest(presenceRoom, "limit=100"))
	require.Equal(t, http.StatusOK, rec.Code)
	var page struct {
		Presence []struct {
			UserID string `json:"user_id"`
			Status string `json:"status"`
		} `json:"presence"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
	require.Len(t, page.Presence, 100)
	for i, entry := range page.Presence {
		require.Equal(t, ids[i], entry.UserID)
		require.Equal(t, map[bool]string{true: "online", false: "offline"}[i < 50], entry.Status, i)
	}
	require.Equal(t, int32(1), reader.lookups.Load())
}

// Without Redis presence is unknown, not offline: 503 after the membership
// check. Without Chat nothing is read.
func TestPresenceREST_OutagesAreUnavailable(t *testing.T) {
	store, server := presenceStore(t, nil)
	h, client, reader := newPresenceHandler(t, store)
	server.Close()
	client.EXPECT().ListMembers(mock.Anything, &chatv1.ListMembersRequest{RoomId: presenceRoom}).Return(members(memberAlice), nil).Once()
	rec := httptest.NewRecorder()
	h.Room(rec, presenceRequest(presenceRoom, ""))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Contains(t, rec.Body.String(), `"unavailable"`)
	require.NotContains(t, rec.Body.String(), memberAlice)
	require.Equal(t, int32(1), reader.lookups.Load())

	client.EXPECT().ListMembers(mock.Anything, &chatv1.ListMembersRequest{RoomId: presenceRoom}).
		Return(nil, status.Error(codes.Unavailable, "storage unavailable")).Once()
	rec = httptest.NewRecorder()
	h.Room(rec, presenceRequest(presenceRoom, ""))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, int32(1), reader.lookups.Load())
}
