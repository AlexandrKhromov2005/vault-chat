package ratelimit

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMemoryLimiterRefillAndCapacity(t *testing.T) {
	l := NewMemoryLimiter(time.Minute, 2, 2)
	now := time.Now()
	l.now = func() time.Time { return now }
	ctx := context.Background()
	check := func(key string, allowed bool) Result {
		t.Helper()
		got, err := l.Allow(ctx, key)
		require.NoError(t, err)
		require.Equal(t, allowed, got.Allowed)
		return got
	}
	check("victim", true)
	check("victim", true)
	check("other", true)
	// Filling the table must never evict a depleted bucket.
	check("flood", false)
	check("victim", false)
	now = now.Add(30 * time.Second)
	require.Equal(t, 30*time.Second, check("victim", false).RetryAfter)
	now = now.Add(30 * time.Second)
	check("victim", true)
	check("victim", false)
	now = now.Add(2 * time.Minute)
	check("flood", true)
	check("victim", true)
	check("victim", true)
	check("victim", false)
	// Rewinding the clock cannot refill a bucket twice.
	now = now.Add(-time.Minute)
	check("victim", false)
}

func TestMemoryLimiterConcurrentAttempts(t *testing.T) {
	l := NewMemoryLimiter(time.Minute, 5, 10)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			got, err := l.Allow(context.Background(), "account")
			if err != nil {
				t.Error(err)
			}
			if got.Allowed {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	require.Equal(t, int32(5), allowed.Load())
}

func TestMemoryLimiterRejectsCanceledRequestsAndBoundsKeys(t *testing.T) {
	l := NewMemoryLimiter(time.Minute, 5, 10)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := l.Allow(ctx, "account")
	require.ErrorIs(t, err, context.Canceled)
	for i := range 100 {
		_, err := l.Allow(context.Background(), fmt.Sprint(i))
		require.NoError(t, err)
	}
	require.Len(t, l.buckets, 10)
}

func TestMemoryLimiterRefund(t *testing.T) {
	l := NewMemoryLimiter(time.Minute, 2, 2)
	now := time.Now()
	l.now = func() time.Time { return now }
	ctx := context.Background()
	allowed := func(key string) bool {
		t.Helper()
		got, err := l.Allow(ctx, key)
		require.NoError(t, err)
		return got.Allowed
	}
	require.True(t, allowed("a"))
	require.True(t, allowed("a"))
	require.False(t, allowed("a"))
	require.NoError(t, l.Refund(ctx, "a"))
	require.True(t, allowed("a"))
	require.False(t, allowed("a"))

	// Refunds never raise a bucket above its burst.
	for range 5 {
		require.NoError(t, l.Refund(ctx, "a"))
	}
	require.True(t, allowed("a"))
	require.True(t, allowed("a"))
	require.False(t, allowed("a"))

	// A refund for a key without a bucket takes no table slot.
	require.NoError(t, l.Refund(ctx, "missing"))
	require.True(t, allowed("b"))
	require.False(t, allowed("c"), "the table holds two buckets")
}

func TestMemoryLimiterCharge(t *testing.T) {
	l := NewMemoryLimiter(time.Second, 10, 2)
	now := time.Now()
	l.now = func() time.Time { return now }
	ctx := context.Background()
	allow := func(key string) Result {
		t.Helper()
		got, err := l.Allow(ctx, key)
		require.NoError(t, err)
		return got
	}

	require.True(t, allow("source").Allowed)
	// The attempt cost 4 tokens, not 1.
	l.Charge(ctx, "source", 3)
	require.Equal(t, 5, allow("source").Remaining)
	// One far more expensive attempt leaves a debt of at most the burst.
	l.Charge(ctx, "source", 1000)
	got := allow("source")
	require.False(t, got.Allowed)
	require.Equal(t, 11*time.Second, got.RetryAfter)
	now = now.Add(11 * time.Second)
	require.True(t, allow("source").Allowed)

	// A cheap attempt gives back what Allow took, up to the burst.
	l.Charge(ctx, "source", -1)
	l.Charge(ctx, "source", -100)
	require.Equal(t, 9, allow("source").Remaining)

	// Charging a key without a bucket creates none.
	l.Charge(ctx, "unknown", 5)
	require.True(t, allow("other").Allowed)
	require.False(t, allow("third").Allowed, "the table holds two keys")
}

func TestMemoryLimiterReservationsBoundConcurrentAdmission(t *testing.T) {
	l := NewMemoryLimiter(time.Second, 2, 4)
	now := time.Now()
	l.now = func() time.Time { return now }
	ctx := context.Background()

	r1, got, err := l.Reserve(ctx, "source")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	require.Equal(t, 1, got.Remaining)
	// Reserving does not spend tokens until the actual cost is committed.
	require.Equal(t, 2.0, l.buckets["source"].tokens)
	require.Equal(t, 1, l.buckets["source"].reservations)

	r2, got, err := l.Reserve(ctx, "source")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	require.Equal(t, 0, got.Remaining)
	require.True(t, r1.Ready().Allowed)
	require.True(t, r2.Ready().Allowed)

	_, denied, err := l.Reserve(ctx, "source")
	require.NoError(t, err)
	require.False(t, denied.Allowed)
	require.Equal(t, time.Second, denied.RetryAfter)

	r1.Commit(1)
	require.Equal(t, 1.0, l.buckets["source"].tokens)
	require.Equal(t, 1, l.buckets["source"].reservations)
	require.True(t, r2.Ready().Allowed)
	_, denied, err = l.Reserve(ctx, "source")
	require.NoError(t, err)
	require.False(t, denied.Allowed)
	require.Equal(t, time.Second, denied.RetryAfter)
	r2.Commit(1)
	require.Equal(t, 0.0, l.buckets["source"].tokens)
	require.Zero(t, l.buckets["source"].reservations)
}

func TestMemoryLimiterReservationRefillIsMonotonic(t *testing.T) {
	l := NewMemoryLimiter(time.Second, 2, 4)
	now := time.Now()
	l.now = func() time.Time { return now }
	ctx := context.Background()

	r1, got, err := l.Reserve(ctx, "source")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	r2, got, err := l.Reserve(ctx, "source")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	r1.Commit(1)

	now = now.Add(500 * time.Millisecond)
	require.True(t, r2.Ready().Allowed)
	require.InDelta(t, 1.5, l.buckets["source"].tokens, 1e-9)

	// A rewound clock cannot refill the bucket twice.
	now = now.Add(-500 * time.Millisecond)
	require.True(t, r2.Ready().Allowed)
	require.InDelta(t, 1.5, l.buckets["source"].tokens, 1e-9)

	now = now.Add(500 * time.Millisecond)
	r2.Commit(1)
	require.InDelta(t, 0.5, l.buckets["source"].tokens, 1e-9)
	require.Zero(t, l.buckets["source"].reservations)

	now = now.Add(125 * time.Millisecond)
	_, denied, err := l.Reserve(ctx, "source")
	require.NoError(t, err)
	require.False(t, denied.Allowed)
	require.Equal(t, 375*time.Millisecond, denied.RetryAfter)

	now = now.Add(125 * time.Millisecond)
	_, denied, err = l.Reserve(ctx, "source")
	require.NoError(t, err)
	require.False(t, denied.Allowed)
	require.Equal(t, 250*time.Millisecond, denied.RetryAfter)

	now = now.Add(-125 * time.Millisecond)
	_, denied, err = l.Reserve(ctx, "source")
	require.NoError(t, err)
	require.False(t, denied.Allowed)
	require.Equal(t, 250*time.Millisecond, denied.RetryAfter)
}

func TestMemoryLimiterCleanupKeepsReservedBuckets(t *testing.T) {
	l := NewMemoryLimiter(time.Second, 1, 2)
	now := time.Now()
	l.now = func() time.Time { return now }
	ctx := context.Background()

	reserved, got, err := l.Reserve(ctx, "reserved")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	got, err = l.Allow(ctx, "idle")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	require.Len(t, l.buckets, 2)

	now = now.Add(2 * time.Second)
	next, got, err := l.Reserve(ctx, "next")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	_, kept := l.buckets["reserved"]
	require.True(t, kept, "cleanup removed a bucket with reservations")
	_, gone := l.buckets["idle"]
	require.False(t, gone, "cleanup kept a full bucket without reservations")
	require.Len(t, l.buckets, 2)
	next.Release()
	reserved.Release()
}

func TestMemoryLimiterReservationMissingKeys(t *testing.T) {
	l := NewMemoryLimiter(time.Second, 2, 2)
	ctx := context.Background()

	missing := &Reservation{limiter: l, key: "missing"}
	ready := missing.Ready()
	require.False(t, ready.Allowed)
	require.Equal(t, time.Second, ready.RetryAfter)
	missing.Commit(5)
	require.Empty(t, l.buckets)

	missingRelease := &Reservation{limiter: l, key: "missing"}
	missingRelease.Release()
	require.Empty(t, l.buckets)

	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	r, got, err := l.Reserve(cancelledCtx, "new")
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, r)
	require.False(t, got.Allowed)
	require.Empty(t, l.buckets)
}

func TestMemoryLimiterReservationSettlesOnceAndKeepsDebt(t *testing.T) {
	l := NewMemoryLimiter(time.Second, 2, 4)
	now := time.Now()
	l.now = func() time.Time { return now }
	ctx := context.Background()

	r1, got, err := l.Reserve(ctx, "debt")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	r2, got, err := l.Reserve(ctx, "debt")
	require.NoError(t, err)
	require.True(t, got.Allowed)

	// Commit charges at least one token and saturates at the debt floor.
	r1.Commit(0)
	require.Equal(t, 1.0, l.buckets["debt"].tokens)
	r1.Commit(100)
	r1.Release()
	require.Equal(t, 1.0, l.buckets["debt"].tokens)
	require.Equal(t, 1, l.buckets["debt"].reservations)

	r1b, got, err := l.Reserve(ctx, "debt")
	require.NoError(t, err)
	require.False(t, got.Allowed)
	require.Nil(t, r1b)
	require.Equal(t, time.Second, got.RetryAfter)

	r2.Commit(5)
	require.Equal(t, -2.0, l.buckets["debt"].tokens)
	require.Zero(t, l.buckets["debt"].reservations)
	r2.Commit(5)
	r2.Release()
	require.Equal(t, -2.0, l.buckets["debt"].tokens)

	r3, got, err := l.Reserve(ctx, "debt")
	require.NoError(t, err)
	require.False(t, got.Allowed)
	require.Nil(t, r3)
	require.Equal(t, 3*time.Second, got.RetryAfter)

	r4, got, err := l.Reserve(ctx, "other")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	r4.Release()
	r4.Release()
	r4.Commit(100)
	require.Equal(t, 2.0, l.buckets["other"].tokens)
	require.Zero(t, l.buckets["other"].reservations)
}

func TestMemoryLimiterReadyAccountsOutstandingReservations(t *testing.T) {
	l := NewMemoryLimiter(time.Second, 5, 1)
	now := time.Now()
	l.now = func() time.Time { return now }
	ctx := context.Background()
	reservations := make([]*Reservation, 0, 5)
	for range 5 {
		r, got, err := l.Reserve(ctx, "source")
		require.NoError(t, err)
		require.True(t, got.Allowed)
		reservations = append(reservations, r)
	}

	reservations[0].Commit(2)
	require.Equal(t, 3.0, l.buckets["source"].tokens)
	require.Equal(t, 4, l.buckets["source"].reservations)
	ready := reservations[1].Ready()
	require.False(t, ready.Allowed, "three tokens cannot cover four outstanding reservations")
	require.Equal(t, time.Second, ready.RetryAfter)

	reservations[1].Release()
	require.Equal(t, 3.0, l.buckets["source"].tokens, "release changed committed accounting")
	require.True(t, reservations[2].Ready().Allowed)
	for _, r := range reservations[2:] {
		r.Commit(1)
	}
	require.Zero(t, l.buckets["source"].reservations)
}

func TestMemoryLimiterZeroReservationIsSafe(t *testing.T) {
	var r Reservation
	require.False(t, r.Ready().Allowed)
	r.Commit(1)
	r.Release()
}
