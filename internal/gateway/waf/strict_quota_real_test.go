package waf

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
)

// Runs only against the dedicated local, disposable fixture created by the
// acceptance runner. It checks validation, the 10/min quota, and briefly sets
// maxmemory 0 on that owned fixture before restoring it. Never writes to the
// configured Gateway rate-limit Redis.
func TestStrictQuotaRealRedis(t *testing.T) {
	addr := os.Getenv("VAULT_STRICT_QUOTA_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("dedicated disposable Redis fixture not configured")
	}
	host, _, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", host)
	password := os.Getenv("VAULT_STRICT_QUOTA_TEST_REDIS_PASSWORD")
	require.NotEmpty(t, password)
	client := func() *redis.Client {
		c := ratelimit.NewRedisClient(addr, password)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	c1, c2 := client(), client()
	ctx := context.Background()
	validate := func(client *redis.Client) error {
		validateCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return ValidateStrictQuotaRedis(validateCtx, client)
	}
	require.NoError(t, validate(c1))
	require.NoError(t, validate(c2))
	q1, err := NewStrictQuota(c1, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	q2, err := NewStrictQuota(c2, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	var hits atomic.Int64
	handlers := []http.Handler{strictQuotaTestHandler(q1, &hits), strictQuotaTestHandler(q2, &hits)}
	const remote = "198.51.100.230:12345"
	var wg sync.WaitGroup
	statuses := make(chan int, 40)
	start := time.Now()
	for i := range 40 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := strictQuotaTestRequest(ctx, http.MethodGet, "/app/app.mjs", remote, nil)
			req.Header.Set("X-Forwarded-For", "192.0.2.1")
			statuses <- serveStrictQuota(handlers[i%2], req).Code
		}(i)
	}
	wg.Wait()
	close(statuses)
	admitted := 0
	for status := range statuses {
		if status == http.StatusNoContent {
			admitted++
		} else {
			require.Equal(t, http.StatusTooManyRequests, status)
		}
	}
	require.Equal(t, 10, admitted)
	require.Equal(t, int64(10), hits.Load())
	req := strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil)
	req.Header.Set("Forwarded", "for=192.0.2.2")
	require.Equal(t, http.StatusTooManyRequests, serveStrictQuota(handlers[0], req).Code)
	require.Equal(t, http.StatusNoContent, serveStrictQuota(handlers[1], strictQuotaTestRequest(ctx, http.MethodGet, "/", "198.51.100.231:12345", nil)).Code)
	// Wait for the REAL Redis clock, not a mocked clock or changed window.
	time.Sleep(time.Until(start.Add(61 * time.Second)))
	require.Eventually(t, func() bool {
		return serveStrictQuota(handlers[1], strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil)).Code == http.StatusNoContent
	}, 5*time.Second, 100*time.Millisecond)

	// Negative configuration on the owned disposable Redis: an unbounded
	// maxmemory (0) must fail closed, and the original fixture value must be
	// restored even if the assertion fails.
	config, err := c1.ConfigGet(ctx, "maxmemory").Result()
	require.NoError(t, err)
	originalMaxMemory, ok := config["maxmemory"]
	require.True(t, ok)
	require.NotEmpty(t, originalMaxMemory)
	require.NotEqual(t, "0", originalMaxMemory)
	restoreMaxMemory := func() {
		restoreCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		require.NoError(t, c1.ConfigSet(restoreCtx, "maxmemory", originalMaxMemory).Err())
	}
	t.Cleanup(restoreMaxMemory)
	require.NoError(t, c1.ConfigSet(ctx, "maxmemory", "0").Err())
	err = validate(c1)
	require.ErrorIs(t, err, ErrStrictQuotaRedisPolicy)
	require.NotContains(t, err.Error(), addr)
	restoreMaxMemory()
	restored, err := c1.ConfigGet(ctx, "maxmemory").Result()
	require.NoError(t, err)
	require.Equal(t, originalMaxMemory, restored["maxmemory"])
	require.NoError(t, validate(c1))
}
