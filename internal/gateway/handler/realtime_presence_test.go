package handler_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/presence"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/realtime"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/eventbus"
)

// sessions are access tokens of alice that can be revoked one by one, as
// logout revokes one session and DELETE /auth/sessions all of them.
type sessions struct {
	mu      sync.Mutex
	revoked map[string]bool
}

func (s *sessions) revoke(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[token] = true
}

func (s *sessions) ValidateToken(_ context.Context, in *authv1.ValidateTokenRequest, _ ...grpc.CallOption) (*authv1.ValidateTokenResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &authv1.ValidateTokenResponse{Valid: !s.revoked[in.GetToken()], UserId: "alice", ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}, nil
}

// trackedPresence runs a tracker on miniredis for the test.
func trackedPresence(t *testing.T, down bool) (*presence.Tracker, *presence.Store) {
	t.Helper()
	store, server := presenceStore(t, nil)
	if down {
		server.Close()
	}
	tracker := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-1", Interval: 20 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tracker.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return tracker, store
}

func aliceOnline(t *testing.T, store *presence.Store, want bool) {
	t.Helper()
	require.Eventually(t, func() bool {
		statuses, err := store.Lookup(context.Background(), []string{"alice"})
		return err == nil && statuses[0].Online == want
	}, 3*time.Second, 5*time.Millisecond, "alice online=%v", want)
}

// A WebSocket makes its user online; the user goes offline only when the
// last of their connections closes.
func TestRealtimePresence_FollowsTheConnectionsOfAUser(t *testing.T) {
	tracker, store := trackedPresence(t, false)
	options := testOptions()
	options.Presence = tracker
	expires := time.Now().Add(time.Hour)
	url := startRealtime(t, realtime.NewHub(nopStream{}, 5, 8), tokens{"phone": {"alice", expires}, "laptop": {"alice", expires}}, options)

	phone := dial(t, url)
	authenticate(t, phone, "phone")
	aliceOnline(t, store, true)
	laptop := dial(t, url)
	authenticate(t, laptop, "laptop")

	require.NoError(t, phone.Close(websocket.StatusNormalClosure, ""))
	require.Never(t, func() bool {
		statuses, err := store.Lookup(context.Background(), []string{"alice"})
		return err != nil || !statuses[0].Online
	}, 300*time.Millisecond, 10*time.Millisecond, "the laptop is still connected")

	require.NoError(t, laptop.Close(websocket.StatusNormalClosure, ""))
	aliceOnline(t, store, false)
	require.Equal(t, 0, tracker.Users())
}

// Logout and session revocation close the session's sockets, which takes
// the user offline unless another session is still connected.
func TestRealtimePresence_RevocationTakesUsersOffline(t *testing.T) {
	tracker, store := trackedPresence(t, false)
	auth := &sessions{revoked: map[string]bool{}}
	options := testOptions()
	options.Presence = tracker
	options.SessionCheckInterval = 10 * time.Millisecond
	hub := realtime.NewHub(nopStream{}, 5, 8)
	_, url := startRealtimeHandler(t, hub, auth, options)
	phone, laptop := dial(t, url), dial(t, url)
	authenticate(t, phone, "phone")
	authenticate(t, laptop, "laptop")
	aliceOnline(t, store, true)

	auth.revoke("laptop") // logout on the laptop, announced by a hint
	hub.Deliver("alice", []byte(eventbus.SessionRevoked))
	require.Equal(t, websocket.StatusCode(4001), closedWith(t, laptop))
	aliceOnline(t, store, true)

	auth.revoke("phone") // every session revoked, hint lost
	require.Equal(t, websocket.StatusCode(4001), closedWith(t, phone))
	aliceOnline(t, store, false)
}

// Presence writes failing on a down Redis never block or close WebSockets.
func TestRealtimePresence_RedisOutageKeepsWebSockets(t *testing.T) {
	tracker, _ := trackedPresence(t, true)
	options := testOptions()
	options.Presence = tracker
	hub := realtime.NewHub(nopStream{}, 5, 8)
	url := startRealtime(t, hub, tokens{"alice-token": {"alice", time.Now().Add(time.Hour)}}, options)
	conn := dial(t, url)
	authenticate(t, conn, "alice-token")
	require.Eventually(t, func() bool {
		_, failures, _ := tracker.Counts()
		return failures > 0
	}, 3*time.Second, 5*time.Millisecond, "presence writes were attempted")
	for range 3 {
		time.Sleep(30 * time.Millisecond)
		hub.Deliver("alice", eventPayload(t, &chatv1.Event{Kind: &chatv1.Event_MemberAdded{MemberAdded: &chatv1.MemberChange{RoomId: "r", UserId: "alice"}}}))
		require.Equal(t, "member.added", receive(t, conn)["type"])
	}
	again := dial(t, url)
	authenticate(t, again, "alice-token")
}
