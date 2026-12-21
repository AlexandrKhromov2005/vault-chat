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

func TestMemoryLimiterOwed(t *testing.T) {
	l := NewMemoryLimiter(time.Second, 10, 2)
	now := time.Now()
	l.now = func() time.Time { return now }
	ctx := context.Background()

	require.Zero(t, l.Owed(ctx, "unknown"), "a key without a bucket owes nothing")
	_, err := l.Allow(ctx, "source")
	require.NoError(t, err)
	require.Zero(t, l.Owed(ctx, "source"))
	l.Charge(ctx, "source", 9)
	require.Zero(t, l.Owed(ctx, "source"), "an empty bucket owes nothing")
	l.Charge(ctx, "source", 2.5)
	require.Equal(t, 2500*time.Millisecond, l.Owed(ctx, "source"))
	require.Equal(t, 2500*time.Millisecond, l.Owed(ctx, "source"), "Owed takes nothing")
	now = now.Add(2 * time.Second)
	require.Equal(t, 500*time.Millisecond, l.Owed(ctx, "source"))
	now = now.Add(time.Second)
	require.Zero(t, l.Owed(ctx, "source"))
}
