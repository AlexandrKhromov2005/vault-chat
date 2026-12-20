package presence_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/presence"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
)

const carol = "2d7a3a9c-8c9a-4fa0-9c65-5b4a6e3f4a32"

// liveStore is a store on the real clock, as the tracker uses it.
func liveStore(t *testing.T) (*presence.Store, *miniredis.Miniredis) {
	t.Helper()
	server := miniredis.RunT(t)
	client := ratelimit.NewRedisClient(server.Addr(), "")
	t.Cleanup(func() { _ = client.Close() })
	return presence.NewStore(client, nil), server
}

// run runs the tracker until the returned stop is called, which waits for
// Run to return; the test stops it at the latest.
func run(t *testing.T, tracker *presence.Tracker) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tracker.Run(ctx)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	t.Cleanup(stop)
	return stop
}

func isOnline(store *presence.Store, user string) bool {
	statuses, err := store.Lookup(context.Background(), []string{user})
	return err == nil && statuses[0].Online
}

func requireOnline(t *testing.T, store *presence.Store, user string, want bool) {
	t.Helper()
	require.Eventually(t, func() bool { return isOnline(store, user) == want }, 3*time.Second, 5*time.Millisecond,
		"%s online=%v", user, want)
}

// barrier returns once every change made before it has been written: the
// tracker writes in order, so carol appearing proves the rest is done.
func barrier(t *testing.T, tracker *presence.Tracker, store *presence.Store) {
	t.Helper()
	tracker.Connect(carol)
	requireOnline(t, store, carol, true)
	tracker.Disconnect(carol)
	requireOnline(t, store, carol, false)
}

// A connection makes its user online at once, without waiting for a
// refresh, and the last one closing takes the user offline at once.
func TestTracker_OnlineFromTheFirstToTheLastConnection(t *testing.T) {
	store, _ := liveStore(t)
	tracker := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-1", Interval: time.Hour})
	run(t, tracker)

	tracker.Connect(alice)
	requireOnline(t, store, alice, true)
	tracker.Connect(alice) // a second device
	tracker.Disconnect(alice)
	barrier(t, tracker, store)
	require.True(t, isOnline(store, alice), "the second device is still connected")
	require.Equal(t, 1, tracker.Users())

	tracker.Disconnect(alice)
	requireOnline(t, store, alice, false)
	statuses, err := store.Lookup(context.Background(), []string{alice})
	require.NoError(t, err)
	require.False(t, statuses[0].LastSeen.IsZero())
	require.Zero(t, statuses[0].LastSeen.Second(), "rounded to the minute")
	require.Equal(t, 0, tracker.Users())

	tracker.Disconnect(bob) // never connected: ignored
	require.Equal(t, 0, tracker.Users())
	writes, failures, dropped := tracker.Counts()
	require.NotZero(t, writes)
	require.Zero(t, failures)
	require.Zero(t, dropped)
}

// Each instance holds its own record: one instance losing its last
// connection leaves the user online through the other.
func TestTracker_InstancesKeepSeparateRecords(t *testing.T) {
	store, _ := liveStore(t)
	first := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-1", Interval: time.Hour})
	second := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-2", Interval: time.Hour})
	run(t, first)
	run(t, second)

	first.Connect(alice)
	second.Connect(alice)
	requireOnline(t, store, alice, true)
	first.Disconnect(alice)
	barrier(t, first, store)
	require.True(t, isOnline(store, alice))
	second.Disconnect(alice)
	requireOnline(t, store, alice, false)
}

// Refreshes rewrite every connected user, so data that Redis lost or
// evicted comes back within one interval.
func TestTracker_RefreshRestoresLostRecords(t *testing.T) {
	store, server := liveStore(t)
	tracker := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-1", Interval: 20 * time.Millisecond})
	run(t, tracker)
	tracker.Connect(alice)
	requireOnline(t, store, alice, true)

	server.FlushAll()
	requireOnline(t, store, alice, true)
	ttl := server.TTL("presence:" + alice)
	require.Positive(t, ttl)
	require.LessOrEqual(t, ttl, presence.TTL)
}

// A stopping instance removes its records instead of leaving them to the TTL.
func TestTracker_ShutdownRemovesTheInstanceRecords(t *testing.T) {
	store, _ := liveStore(t)
	stopping := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-1", Interval: time.Hour})
	staying := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-2", Interval: time.Hour})
	stop := run(t, stopping)
	run(t, staying)
	stopping.Connect(alice)
	stopping.Connect(bob)
	staying.Connect(bob)
	requireOnline(t, store, alice, true)
	requireOnline(t, store, bob, true)

	stop()
	require.False(t, isOnline(store, alice), "removed before Run returned")
	require.True(t, isOnline(store, bob), "still connected to the other instance")
}

// While Redis is down, connections keep working, pending changes stay
// within their bound, failed writes are not retried in a loop, and the
// first refresh after recovery restores the truth.
func TestTracker_RedisOutageIsBoundedAndRecovers(t *testing.T) {
	store, server := liveStore(t)
	tracker := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-1", Interval: 50 * time.Millisecond, MaxPending: 4})
	server.Close()

	users := make([]string, 10)
	for i := range users {
		users[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
		tracker.Connect(users[i])
	}
	_, _, dropped := tracker.Counts()
	require.Equal(t, uint64(6), dropped, "only MaxPending changes wait for a write")
	require.Equal(t, 10, tracker.Users(), "dropped changes still count locally")

	run(t, tracker)
	require.Eventually(t, func() bool {
		_, failures, _ := tracker.Counts()
		return failures >= 2
	}, 3*time.Second, 5*time.Millisecond)
	// A refresh tries once per interval and gives up on the first failed
	// batch, so failures grow with time, not with users or retries.
	time.Sleep(200 * time.Millisecond)
	_, failures, _ := tracker.Counts()
	require.LessOrEqual(t, failures, uint64(8))

	require.NoError(t, server.Restart())
	for _, user := range users {
		requireOnline(t, store, user, true)
	}
	// One at a time, so that no change overflows MaxPending: an overflowing
	// disconnection would rightly stay online until its deadline.
	for _, user := range users {
		tracker.Disconnect(user)
		requireOnline(t, store, user, false)
	}
}

// Concurrent connections and disconnections leave Redis matching the
// final local counts.
func TestTracker_ConcurrentConnectionsMatchRedis(t *testing.T) {
	store, _ := liveStore(t)
	tracker := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-1", Interval: 10 * time.Millisecond})
	run(t, tracker)
	users := make([]string, 16)
	for i := range users {
		users[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
	}
	var wg sync.WaitGroup
	for g := range 32 {
		wg.Go(func() {
			for i := range 200 {
				user := users[(g+i)%len(users)]
				tracker.Connect(user)
				tracker.Disconnect(user)
			}
			if g < 8 {
				tracker.Connect(users[g])
			}
		})
	}
	wg.Wait()
	require.Equal(t, 8, tracker.Users())
	for i, user := range users {
		requireOnline(t, store, user, i < 8)
	}
}
