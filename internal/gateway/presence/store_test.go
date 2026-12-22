package presence_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/presence"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
)

const (
	alice = "0b5f1f7a-6a7e-4d8e-9a43-3f2f4c1d2e10"
	bob   = "1c6f2f8b-7b8f-4e9f-8b54-4a3f5d2e3f21"
)

// t0 is deliberately not on a minute boundary.
var t0 = time.Date(2026, 12, 20, 10, 15, 42, 0, time.UTC)

// clock is a test clock that moves Redis key expiry along with it.
type clock struct {
	mu     sync.Mutex
	now    time.Time
	server *miniredis.Miniredis
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	c.server.FastForward(d)
}

func newStore(t *testing.T) (*presence.Store, *miniredis.Miniredis, *clock) {
	t.Helper()
	server := miniredis.RunT(t)
	client := ratelimit.NewRedisClient(server.Addr(), "")
	t.Cleanup(func() { _ = client.Close() })
	c := &clock{now: t0, server: server}
	return presence.NewStore(client, c.Now), server, c
}

func lookup(t *testing.T, store *presence.Store, users ...string) []presence.Status {
	t.Helper()
	statuses, err := store.Lookup(context.Background(), users)
	require.NoError(t, err)
	require.Len(t, statuses, len(users))
	return statuses
}

var (
	online  = presence.Status{Online: true}
	unknown = presence.Status{}
)

func offlineSince(at time.Time) presence.Status {
	return presence.Status{LastSeen: at.Truncate(presence.LastSeenPrecision)}
}

// A user is online while any instance holds a connection; leaving one
// instance does not hide the connection on another.
func TestStore_OnlineUntilTheLastInstanceLeaves(t *testing.T) {
	store, server, c := newStore(t)
	ctx := context.Background()
	require.NoError(t, store.Apply(ctx, "instance-a", []string{alice}, nil))
	require.NoError(t, store.Apply(ctx, "instance-b", []string{alice}, nil))
	require.Equal(t, []presence.Status{online, unknown}, lookup(t, store, alice, bob))

	score, err := server.ZScore("presence:"+alice, "instance-a")
	require.NoError(t, err)
	require.Equal(t, float64(t0.Add(presence.TTL).UnixMilli()), score, "the score is the deadline of the record")
	require.Equal(t, presence.TTL, server.TTL("presence:"+alice))

	c.advance(10 * time.Second)
	require.NoError(t, store.Apply(ctx, "instance-a", nil, []string{alice}))
	require.Equal(t, []presence.Status{online}, lookup(t, store, alice), "instance-b still holds a connection")

	c.advance(65 * time.Second)
	require.NoError(t, store.Apply(ctx, "instance-b", nil, []string{alice}))
	require.Equal(t, []presence.Status{offlineSince(t0.Add(75 * time.Second))}, lookup(t, store, alice))
	require.False(t, server.Exists("presence:"+alice), "an empty set leaves no key")
}

// The lease outlives two missed refreshes and still covers the configured
// write timeout of the third plus a scheduling margin.
func TestStore_LeaseCoversTwoMissedRefreshesAndThirdWrite(t *testing.T) {
	const refreshWriteTimeout = 2 * time.Second // writeTimeout in tracker.go
	store, server, c := newStore(t)
	ctx := context.Background()
	require.NoError(t, store.Apply(ctx, "instance", []string{alice}, nil))
	require.Equal(t, presence.TTL, server.TTL("presence:"+alice))

	c.advance(2 * presence.RefreshInterval)
	require.Equal(t, []presence.Status{online}, lookup(t, store, alice), "two missed refreshes must not take a user offline")

	c.advance(presence.RefreshInterval + refreshWriteTimeout)
	require.Equal(t, []presence.Status{online}, lookup(t, store, alice), "the third refresh has its write budget")
	require.Greater(t, presence.TTL, 3*presence.RefreshInterval+refreshWriteTimeout, "TTL must include a scheduling margin")

	c.advance(presence.TTL - (3*presence.RefreshInterval + refreshWriteTimeout) - time.Millisecond)
	require.Equal(t, []presence.Status{online}, lookup(t, store, alice), "the lease lasts until its full deadline")
	c.advance(time.Millisecond)
	require.Equal(t, []presence.Status{offlineSince(t0)}, lookup(t, store, alice), "the lease expires at its deadline")
}

// A killed instance never removes its records: readers ignore them after
// their deadline, live instances prune them, and the key expires.
func TestStore_RecordsOfAKilledInstanceExpire(t *testing.T) {
	store, server, c := newStore(t)
	ctx := context.Background()
	require.NoError(t, store.Apply(ctx, "killed", []string{alice, bob}, nil))
	c.advance(60 * time.Second)
	require.NoError(t, store.Apply(ctx, "alive", []string{bob}, nil))

	c.advance(presence.TTL - 60*time.Second - time.Millisecond)
	require.Equal(t, []presence.Status{online, online}, lookup(t, store, alice, bob))

	c.advance(2 * time.Millisecond)
	require.Equal(t, []presence.Status{offlineSince(t0), online}, lookup(t, store, alice, bob))
	require.False(t, server.Exists("presence:"+alice), "nothing extended the key of alice")

	// The live instance extended bob's key, so the dead record is still
	// stored, but it no longer counts.
	require.NoError(t, store.Apply(ctx, "alive", nil, []string{bob}))
	members, err := server.ZMembers("presence:" + bob)
	require.NoError(t, err)
	require.Equal(t, []string{"killed"}, members)
	require.Equal(t, []presence.Status{offlineSince(c.Now())}, lookup(t, store, bob))

	// The next write of a live instance prunes it.
	require.NoError(t, store.Apply(ctx, "alive", []string{bob}, nil))
	members, err = server.ZMembers("presence:" + bob)
	require.NoError(t, err)
	require.Equal(t, []string{"alive"}, members)
}

// Last seen is rounded to the minute, shown only while offline, expires
// with its retention and never fails a lookup when malformed.
func TestStore_LastSeenIsCoarseAndBounded(t *testing.T) {
	store, server, c := newStore(t)
	ctx := context.Background()
	require.NoError(t, store.Apply(ctx, "instance", []string{alice}, nil))
	value, err := server.Get("last_seen:" + alice)
	require.NoError(t, err)
	require.Equal(t, strconv.FormatInt(t0.Truncate(time.Minute).Unix(), 10), value)
	require.Equal(t, presence.LastSeenRetention, server.TTL("last_seen:"+alice))
	require.Equal(t, []presence.Status{online}, lookup(t, store, alice), "no last seen while online")

	c.advance(3 * time.Minute)
	require.NoError(t, store.Apply(ctx, "instance", nil, []string{alice}))
	require.Equal(t, []presence.Status{{LastSeen: time.Date(2026, 12, 20, 10, 18, 0, 0, time.UTC)}}, lookup(t, store, alice))

	for _, malformed := range []string{"", "soon", "-5", "1e9", "99999999999999999999"} {
		require.NoError(t, server.Set("last_seen:"+bob, malformed))
		require.Equal(t, []presence.Status{unknown}, lookup(t, store, bob), malformed)
	}

	c.advance(presence.LastSeenRetention)
	require.Equal(t, []presence.Status{unknown}, lookup(t, store, alice))
}

// One lookup reads at most one page of members.
func TestStore_LookupBudget(t *testing.T) {
	store, server, _ := newStore(t)
	ctx := context.Background()
	users := make([]string, presence.MaxLookup+1)
	for i := range users {
		users[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
	}
	var connected []string
	for i := 0; i < presence.MaxLookup; i += 2 {
		connected = append(connected, users[i])
	}
	require.NoError(t, store.Apply(ctx, "instance", connected, nil))

	statuses := lookup(t, store, users[:presence.MaxLookup]...)
	for i, status := range statuses {
		require.Equal(t, i%2 == 0, status.Online, i)
	}

	before := server.CommandCount()
	_, err := store.Lookup(ctx, users)
	require.ErrorIs(t, err, presence.ErrTooManyUsers)
	require.Equal(t, before, server.CommandCount(), "an oversized lookup never reaches Redis")

	statuses, err = store.Lookup(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, statuses)
}

// An unreachable Redis fails lookups and writes instead of reporting
// everyone offline.
func TestStore_RedisOutageFails(t *testing.T) {
	store, server, _ := newStore(t)
	ctx := context.Background()
	server.Close()
	_, err := store.Lookup(ctx, []string{alice})
	require.Error(t, err)
	require.Error(t, store.Apply(ctx, "instance", []string{alice}, nil))
	ok, failed := store.Counts()
	require.Equal(t, [2]uint64{0, 1}, [2]uint64{ok, failed})

	require.NoError(t, server.Restart())
	lookup(t, store, alice)
	ok, failed = store.Counts()
	require.Equal(t, [2]uint64{1, 1}, [2]uint64{ok, failed})
}

// cutProxy relays Redis connections to target and cuts the first one that
// sends marker right before the command carrying it, in both directions,
// as a connection lost in the middle of a pipeline.
func cutProxy(t *testing.T, target string, marker []byte) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	var once sync.Once
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			go func() {
				_, _ = io.Copy(client, server)
				_ = client.Close()
			}()
			go func() {
				defer func() { _ = server.Close() }()
				defer func() { _ = client.Close() }()
				buffer := make([]byte, 64<<10)
				for {
					n, err := client.Read(buffer)
					if err != nil {
						return
					}
					chunk := buffer[:n]
					if i := bytes.Index(chunk, marker); i >= 0 {
						cut := false
						once.Do(func() { cut = true })
						if cut {
							// The command starts at its RESP array header.
							_, _ = server.Write(chunk[:bytes.LastIndexByte(chunk[:i], '*')])
							return
						}
					}
					if _, err := server.Write(chunk); err != nil {
						return
					}
				}
			}()
		}
	}()
	return listener.Addr().String()
}

// A write lost in the middle applies nothing: a record without the TTL of
// its key would outlive its writer once a clock runs ahead.
func TestStore_WriteIsAllOrNothing(t *testing.T) {
	server := miniredis.RunT(t)
	client := ratelimit.NewRedisClient(cutProxy(t, server.Addr(), []byte("$7\r\npexpire\r\n")), "")
	t.Cleanup(func() { _ = client.Close() })
	store := presence.NewStore(client, nil)

	require.Error(t, store.Apply(context.Background(), "instance", []string{alice}, nil))
	require.Never(t, func() bool {
		return server.Exists("presence:"+alice) && server.TTL("presence:"+alice) == 0
	}, 200*time.Millisecond, 5*time.Millisecond, "a record was written without the TTL of its key")
	require.False(t, server.Exists("presence:"+alice))
	require.False(t, server.Exists("last_seen:"+alice))
}
