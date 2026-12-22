package presence_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/presence"
)

// The Gateway stops the tracker right after its WebSockets closed, that is
// right after the last disconnections. Those must not stay online until
// their deadline, whether their write is still queued or under way.
func TestTracker_ShutdownRightAfterTheLastDisconnection(t *testing.T) {
	const rounds = 100
	stuck := 0
	for range rounds {
		store, _ := liveStore(t)
		tracker := presence.NewTracker(store, presence.TrackerOptions{Instance: "gateway-1", Interval: time.Hour})
		stop := run(t, tracker)
		tracker.Connect(alice)
		requireOnline(t, store, alice, true)
		tracker.Disconnect(alice) // the WebSocket shutdown closed the socket
		stop()                    // as cmd/gateway: cancel Run and wait for it
		if isOnline(store, alice) {
			stuck++
		}
	}
	require.Zero(t, stuck, "online after a graceful stop in %d of %d rounds", stuck, rounds)
}

// delayedWriter takes a round trip before each write, then writes with the
// context it was given, as go-redis does.
type delayedWriter struct {
	inner   presence.Writer
	delay   time.Duration
	removal chan struct{}
}

func (w *delayedWriter) Apply(ctx context.Context, instance string, online, offline []string) error {
	if len(offline) > 0 {
		select {
		case w.removal <- struct{}{}:
		default:
		}
	}
	time.Sleep(w.delay)
	return w.inner.Apply(ctx, instance, online, offline)
}

// Stopping cancels the write of a disconnection under way; the removal at
// stop still covers that user.
func TestTracker_ShutdownCoversAnInterruptedDisconnection(t *testing.T) {
	store, _ := liveStore(t)
	writer := &delayedWriter{inner: store, delay: 20 * time.Millisecond, removal: make(chan struct{}, 1)}
	tracker := presence.NewTracker(writer, presence.TrackerOptions{Instance: "gateway-1", Interval: time.Hour})
	stop := run(t, tracker)
	tracker.Connect(alice)
	requireOnline(t, store, alice, true)

	tracker.Disconnect(alice)
	<-writer.removal
	stop()
	require.False(t, isOnline(store, alice))
	_, failures, _ := tracker.Counts()
	require.Zero(t, failures, "a write canceled by the stop is not a Redis failure")
}

// gatedWriter holds the write that carries gate until release is closed,
// and fails writes of more than maxOnline online users, as a large pipeline
// runs into the read timeout of a loaded Redis while small ones pass.
type gatedWriter struct {
	inner     presence.Writer
	gate      string
	entered   chan struct{}
	release   chan struct{}
	maxOnline int
}

func (w *gatedWriter) Apply(ctx context.Context, instance string, online, offline []string) error {
	if slices.Contains(online, w.gate) {
		w.entered <- struct{}{}
		<-w.release
	}
	if len(online) > w.maxOnline {
		return errors.New("i/o timeout")
	}
	return w.inner.Apply(ctx, instance, online, offline)
}

// A disconnection written together with many connections goes first and
// on its own: a failing batch of connections heals at the next refresh, a
// lost disconnection only at its deadline.
func TestTracker_DisconnectionsAreWrittenBeforeConnections(t *testing.T) {
	store, _ := liveStore(t)
	writer := &gatedWriter{inner: store, gate: bob, entered: make(chan struct{}), release: make(chan struct{}), maxOnline: 100}
	tracker := presence.NewTracker(writer, presence.TrackerOptions{Instance: "gateway-1", Interval: time.Hour})
	run(t, tracker)
	tracker.Connect(alice)
	requireOnline(t, store, alice, true)

	tracker.Connect(bob)
	<-writer.entered // Run is busy, so the next changes wait together
	for i := range 300 {
		tracker.Connect(fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1))
	}
	tracker.Disconnect(alice)
	close(writer.release)
	requireOnline(t, store, alice, false)
}
