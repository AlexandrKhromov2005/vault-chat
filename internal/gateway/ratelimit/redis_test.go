package ratelimit

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// newUnavailableRedisLimiter returns a limiter whose Redis dials always fail
// deterministically. A closed miniredis listener can be reclaimed before a
// later dial, making a client aimed at the freed port reach another server.
// A controlled loopback experiment confirmed that possibility; the precise
// cause of the original CI failure was not established.
func newUnavailableRedisLimiter(t *testing.T) (*RedisLimiter, error) {
	t.Helper()

	unavailable := errors.New("redis unavailable")
	client := redis.NewClient(&redis.Options{
		Addr:       "unavailable.redis:6379",
		MaxRetries: -1, // Disable go-redis retries so the failure path is bounded.
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			return nil, unavailable
		},
	})
	t.Cleanup(func() { _ = client.Close() })

	limiter, err := NewRedisLimiter(client, 60, 1)
	require.NoError(t, err)
	return limiter, unavailable
}

// newTestLimiter returns a limiter on top of an in-memory Redis whose clock
// is controlled by the returned advance function. The rate is 60 per minute,
// one token per second, which keeps expected durations easy to read.
func newTestLimiter(t *testing.T, burst uint32) (*RedisLimiter, *miniredis.Miniredis, func(time.Duration)) {
	t.Helper()

	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	limiter, err := NewRedisLimiter(client, 60, burst)
	require.NoError(t, err)

	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	return limiter, server, func(d time.Duration) { now = now.Add(d) }
}

func TestNewRedisLimiter_RejectsZeroParameters(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: "localhost:0"})
	t.Cleanup(func() { _ = client.Close() })

	_, err := NewRedisLimiter(client, 0, 10)
	require.Error(t, err)
	_, err = NewRedisLimiter(client, 60, 0)
	require.Error(t, err)
}

func TestRedisLimiter_Allow(t *testing.T) {
	ctx := context.Background()

	t.Run("allows a burst then rejects", func(t *testing.T) {
		limiter, _, _ := newTestLimiter(t, 3)

		for remaining := 2; remaining >= 0; remaining-- {
			res, err := limiter.Allow(ctx, "ip:10.0.0.1")
			require.NoError(t, err)
			require.True(t, res.Allowed)
			require.Equal(t, 3, res.Limit)
			require.Equal(t, remaining, res.Remaining)
		}

		res, err := limiter.Allow(ctx, "ip:10.0.0.1")
		require.NoError(t, err)
		require.False(t, res.Allowed)
		require.Equal(t, 0, res.Remaining)
		// 60 per minute refills one token per second.
		require.Equal(t, time.Second, res.RetryAfter)
	})

	t.Run("refills over time", func(t *testing.T) {
		limiter, _, advance := newTestLimiter(t, 1)

		res, err := limiter.Allow(ctx, "ip:10.0.0.1")
		require.NoError(t, err)
		require.True(t, res.Allowed)

		advance(500 * time.Millisecond)
		res, err = limiter.Allow(ctx, "ip:10.0.0.1")
		require.NoError(t, err)
		require.False(t, res.Allowed)
		require.Equal(t, 500*time.Millisecond, res.RetryAfter)

		advance(500 * time.Millisecond)
		res, err = limiter.Allow(ctx, "ip:10.0.0.1")
		require.NoError(t, err)
		require.True(t, res.Allowed)
	})

	t.Run("refill never exceeds the burst", func(t *testing.T) {
		limiter, _, advance := newTestLimiter(t, 2)

		_, err := limiter.Allow(ctx, "ip:10.0.0.1")
		require.NoError(t, err)
		advance(time.Hour)

		res, err := limiter.Allow(ctx, "ip:10.0.0.1")
		require.NoError(t, err)
		require.Equal(t, 1, res.Remaining)
	})

	t.Run("keys are independent", func(t *testing.T) {
		limiter, _, _ := newTestLimiter(t, 1)

		res, err := limiter.Allow(ctx, "ip:10.0.0.1")
		require.NoError(t, err)
		require.True(t, res.Allowed)

		res, err = limiter.Allow(ctx, "ip:10.0.0.2")
		require.NoError(t, err)
		require.True(t, res.Allowed)
	})

	t.Run("buckets are namespaced and expire", func(t *testing.T) {
		limiter, server, _ := newTestLimiter(t, 30)

		_, err := limiter.Allow(ctx, "user:u-1")
		require.NoError(t, err)

		require.True(t, server.Exists("rate:user:u-1"))
		ttl := server.TTL("rate:user:u-1")
		require.Greater(t, ttl, time.Duration(0))
		// A full refill of 30 tokens at 1/s takes 30s; the bucket must not
		// outlive that by much.
		require.LessOrEqual(t, ttl, 31*time.Second)
	})

	t.Run("redis failure is reported", func(t *testing.T) {
		limiter, unavailable := newUnavailableRedisLimiter(t)

		res, err := limiter.Allow(ctx, "ip:10.0.0.1")
		require.ErrorIs(t, err, unavailable)
		require.Equal(t, Result{}, res)
	})
}

func TestRedisLimiter_Refund(t *testing.T) {
	ctx := context.Background()

	t.Run("returns a taken token up to the burst", func(t *testing.T) {
		limiter, _, _ := newTestLimiter(t, 2)
		for range 2 {
			res, err := limiter.Allow(ctx, "auth-ip:10.0.0.1")
			require.NoError(t, err)
			require.True(t, res.Allowed)
		}
		require.NoError(t, limiter.Refund(ctx, "auth-ip:10.0.0.1"))
		res, err := limiter.Allow(ctx, "auth-ip:10.0.0.1")
		require.NoError(t, err)
		require.True(t, res.Allowed)
		require.Equal(t, 0, res.Remaining)

		for range 5 {
			require.NoError(t, limiter.Refund(ctx, "auth-ip:10.0.0.1"))
		}
		res, err = limiter.Allow(ctx, "auth-ip:10.0.0.1")
		require.NoError(t, err)
		require.Equal(t, 1, res.Remaining, "refunds stop at the burst")
	})

	t.Run("does not create a missing bucket", func(t *testing.T) {
		limiter, server, _ := newTestLimiter(t, 2)
		require.NoError(t, limiter.Refund(ctx, "auth-ip:10.0.0.1"))
		require.False(t, server.Exists("rate:auth-ip:10.0.0.1"))
	})

	t.Run("redis failure is reported", func(t *testing.T) {
		limiter, unavailable := newUnavailableRedisLimiter(t)
		require.ErrorIs(t, limiter.Refund(ctx, "auth-ip:10.0.0.1"), unavailable)
	})
}
