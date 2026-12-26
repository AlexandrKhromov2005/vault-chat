package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/push"
)

type brokerTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func newBrokerTestClock(now time.Time) *brokerTestClock {
	return &brokerTestClock{now: now}
}

func (c *brokerTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *brokerTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestStreamStateBrokerHealthInitialPositiveStaleAndStop(t *testing.T) {
	start := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clock := newBrokerTestClock(start)
	state := newStreamState(clock.Now)
	require.EqualValues(t, -1, state.pending.Load())
	require.EqualValues(t, -1, state.ackPending.Load())

	h := state.HealthAt(start)
	require.False(t, h.ConsumerInfoReady)
	require.False(t, h.ConsumerInfoFresh)
	require.True(t, h.ConsumerInfoUnknown)
	require.True(t, h.ConsumerInfoLastSuccess.IsZero())
	require.False(t, h.ConnectionReady)
	require.False(t, h.ConnectionFresh)
	require.True(t, h.ConnectionUnknown)
	require.True(t, h.ConnectionLastSuccess.IsZero())

	state.observeInfo(&jetstream.ConsumerInfo{NumPending: 7, NumAckPending: 3}, nil)
	require.EqualValues(t, 7, state.pending.Load())
	require.EqualValues(t, 3, state.ackPending.Load())
	h = state.HealthAt(start)
	require.True(t, h.ConsumerInfoReady)
	require.True(t, h.ConsumerInfoFresh)
	require.False(t, h.ConsumerInfoUnknown)
	require.True(t, h.ConsumerInfoLastSuccess.Equal(start))
	require.True(t, h.ConnectionUnknown, "connection state stays unknown independently")

	state.observeConnection(true)
	h = state.HealthAt(start)
	require.True(t, h.ConsumerInfoReady)
	require.True(t, h.ConnectionReady)
	require.True(t, h.ConnectionFresh)
	require.False(t, h.ConnectionUnknown)
	require.True(t, h.ConnectionLastSuccess.Equal(start))

	clock.Advance(push.HealthFreshness - time.Second)
	require.True(t, state.Health().ConsumerInfoReady)
	require.True(t, state.Health().ConnectionReady)
	clock.Advance(2 * time.Second)
	h = state.Health()
	require.False(t, h.ConsumerInfoReady, "stale ConsumerInfo must not stay healthy")
	require.False(t, h.ConsumerInfoFresh)
	require.True(t, h.ConsumerInfoUnknown)
	require.True(t, h.ConsumerInfoLastSuccess.Equal(start))
	require.False(t, h.ConnectionReady, "stale connection evidence must not stay healthy")
	require.False(t, h.ConnectionFresh)
	require.True(t, h.ConnectionUnknown)
	require.True(t, h.ConnectionLastSuccess.Equal(start))

	state.observeInfo(&jetstream.ConsumerInfo{NumPending: 2, NumAckPending: 1}, nil)
	state.observeConnection(true)
	state.stop()
	h = state.HealthAt(clock.Now())
	require.False(t, h.ConsumerInfoReady)
	require.False(t, h.ConsumerInfoFresh)
	require.True(t, h.ConsumerInfoUnknown)
	require.True(t, h.ConsumerInfoLastSuccess.IsZero())
	require.False(t, h.ConnectionReady)
	require.False(t, h.ConnectionFresh)
	require.True(t, h.ConnectionUnknown)
	require.True(t, h.ConnectionLastSuccess.IsZero())
	require.EqualValues(t, -1, state.pending.Load())
	require.EqualValues(t, -1, state.ackPending.Load())
}

func TestStreamStateBrokerInfoAndConnectionAreIndependent(t *testing.T) {
	start := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clock := newBrokerTestClock(start)
	state := newStreamState(clock.Now)
	state.observeInfo(&jetstream.ConsumerInfo{NumPending: 4, NumAckPending: 2}, nil)
	state.observeConnection(true)

	clock.Advance(10 * time.Second)
	state.observeInfo(nil, errors.New("consumer info failed"))
	h := state.HealthAt(clock.Now())
	require.False(t, h.ConsumerInfoReady)
	require.True(t, h.ConsumerInfoFresh)
	require.False(t, h.ConsumerInfoUnknown)
	require.True(t, h.ConsumerInfoLastSuccess.IsZero())
	require.EqualValues(t, -1, state.pending.Load())
	require.EqualValues(t, -1, state.ackPending.Load())
	require.True(t, h.ConnectionReady, "a ConsumerInfo failure does not overwrite connection state")
	require.True(t, h.ConnectionFresh)
	require.False(t, h.ConnectionUnknown)
	require.True(t, h.ConnectionLastSuccess.Equal(start))

	clock.Advance(10 * time.Second)
	state.observeConnection(false)
	h = state.HealthAt(clock.Now())
	require.False(t, h.ConnectionReady)
	require.True(t, h.ConnectionFresh)
	require.False(t, h.ConnectionUnknown)
	require.True(t, h.ConnectionLastSuccess.IsZero())
	require.False(t, h.ConsumerInfoReady, "a connection failure does not make ConsumerInfo healthy")
	require.True(t, h.ConsumerInfoFresh)
	require.False(t, h.ConsumerInfoUnknown)

	state.observeInfo(&jetstream.ConsumerInfo{NumPending: 1, NumAckPending: 1}, nil)
	h = state.HealthAt(clock.Now())
	require.True(t, h.ConsumerInfoReady)
	require.False(t, h.ConnectionReady, "fresh ConsumerInfo does not make a disconnected broker connection healthy")
	require.True(t, h.ConnectionFresh)
}

func TestWatchStreamLoopRecordsInfoAndConnectionThenStopsUnknown(t *testing.T) {
	start := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clock := newBrokerTestClock(start)
	state := newStreamState(clock.Now)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	go func() {
		defer close(done)
		watchStreamLoop(ctx, state, time.Hour, func(context.Context) (*jetstream.ConsumerInfo, error) {
			return &jetstream.ConsumerInfo{NumPending: 5, NumAckPending: 1}, nil
		}, func() bool { return true }, logger)
	}()
	require.Eventually(t, func() bool {
		h := state.HealthAt(clock.Now())
		return h.ConsumerInfoReady && h.ConnectionReady
	}, time.Second, time.Millisecond)
	require.EqualValues(t, 5, state.pending.Load())
	require.EqualValues(t, 1, state.ackPending.Load())

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watch loop did not stop")
	}
	h := state.HealthAt(clock.Now())
	require.False(t, h.ConsumerInfoReady)
	require.True(t, h.ConsumerInfoUnknown)
	require.False(t, h.ConnectionReady)
	require.True(t, h.ConnectionUnknown)
	require.EqualValues(t, -1, state.pending.Load())
	require.EqualValues(t, -1, state.ackPending.Load())
}
