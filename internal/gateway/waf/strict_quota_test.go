package waf

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

func newStrictQuotaClient(t *testing.T, server *miniredis.Miniredis) *redis.Client {
	t.Helper()
	client := redis.NewClient(&redis.Options{Addr: server.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Eval(context.Background(), "return redis.call('TIME')", nil).Err(); err != nil {
		t.Skipf("miniredis does not support Redis TIME in Lua: %v", err)
	}
	return client
}

func newStrictQuotaFixture(t *testing.T, logger *slog.Logger) (*StrictQuota, *miniredis.Miniredis, *redis.Client) {
	t.Helper()
	server := miniredis.RunT(t)
	server.SetTime(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	client := newStrictQuotaClient(t, server)
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	quota, err := NewStrictQuota(client, logger)
	require.NoError(t, err)
	return quota, server, client
}

func strictQuotaTestHandler(q *StrictQuota, hits *atomic.Int64) http.Handler {
	return q.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
}

func strictQuotaTestRequest(ctx context.Context, method, target, remote string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = remote
	if ctx != nil {
		req = req.WithContext(ctx)
	}
	return req
}

func serveStrictQuota(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func advanceStrictQuotaClock(t *testing.T, server *miniredis.Miniredis, client *redis.Client, delta time.Duration) {
	t.Helper()
	now := time.UnixMicro(strictQuotaRedisTime(t, client))
	server.FastForward(delta)
	server.SetTime(now.Add(delta))
}

func strictQuotaRedisTime(t *testing.T, client *redis.Client) int64 {
	t.Helper()
	value, err := client.Do(context.Background(), "TIME").Result()
	require.NoError(t, err)

	var parts []any
	switch reply := value.(type) {
	case []any:
		parts = reply
	case []string:
		parts = make([]any, len(reply))
		for i := range reply {
			parts[i] = reply[i]
		}
	default:
		t.Fatalf("unexpected Redis TIME reply type %T", value)
	}
	require.Len(t, parts, 2)

	component := func(v any) int64 {
		var text string
		switch x := v.(type) {
		case string:
			text = x
		case []byte:
			text = string(x)
		default:
			text = fmt.Sprint(x)
		}
		n, err := strconv.ParseInt(text, 10, 64)
		require.NoError(t, err)
		return n
	}
	return component(parts[0])*1_000_000 + component(parts[1])
}

func lastStrictQuotaLog(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.NotEmpty(t, lines)
	var record map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[len(lines)-1]), &record))
	return record
}

func TestStrictQuotaAllowsTenThenDeniesEleventh(t *testing.T) {
	q, server, client := newStrictQuotaFixture(t, nil)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := context.Background()
	const remote = "203.0.113.7:5555"

	for i := range strictQuotaLimit {
		rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/api/v1/rooms", remote, nil))
		require.Equal(t, http.StatusNoContent, rec.Code, "request %d", i)
	}
	require.Equal(t, int64(strictQuotaLimit), hits.Load())

	key := strictQuotaKeyPrefix + "203.0.113.7"
	entries, err := client.LRange(ctx, key, 0, -1).Result()
	require.NoError(t, err)
	require.Len(t, entries, strictQuotaLimit)
	for _, entry := range entries[1:] {
		require.Equal(t, entries[0], entry, "duplicates in the same microsecond count as separate entries")
	}
	require.Equal(t, strictQuotaWindow+strictQuotaGrace, server.TTL(key))

	rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/api/v1/rooms", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "60", rec.Header().Get("Retry-After"))
	require.JSONEq(t, `{"error":{"code":"rate_limited","message":"too many requests"}}`, rec.Body.String())
	require.Equal(t, int64(strictQuotaLimit), hits.Load(), "denied request is not forwarded")

	after, err := client.LRange(ctx, key, 0, -1).Result()
	require.NoError(t, err)
	require.Equal(t, entries, after, "denied request does not append or refund a slot")
	require.Equal(t, []string{key}, server.Keys())
}

func TestStrictQuotaExactBoundary(t *testing.T) {
	q, server, client := newStrictQuotaFixture(t, nil)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := context.Background()
	const remote = "203.0.113.10:5555"

	for range strictQuotaLimit {
		rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
		require.Equal(t, http.StatusNoContent, rec.Code)
	}

	advanceStrictQuotaClock(t, server, client, strictQuotaWindow-time.Microsecond)
	rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	require.Equal(t, int64(strictQuotaLimit), hits.Load())

	advanceStrictQuotaClock(t, server, client, time.Microsecond)
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusNoContent, rec.Code, "an entry exactly 60s old is outside the window")
	require.Equal(t, int64(strictQuotaLimit+1), hits.Load())

	key := strictQuotaKeyPrefix + "203.0.113.10"
	entries, err := client.LRange(ctx, key, 0, -1).Result()
	require.NoError(t, err)
	require.Len(t, entries, 1, "all ten boundary entries are pruned before the new one is appended")
	require.Equal(t, strictQuotaWindow+strictQuotaGrace, server.TTL(key))
}

func TestStrictQuotaStaggeredAdmissions(t *testing.T) {
	q, server, client := newStrictQuotaFixture(t, nil)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := context.Background()
	const remote = "203.0.113.11:5555"
	key := strictQuotaKeyPrefix + "203.0.113.11"

	for range 5 {
		require.Equal(t, http.StatusNoContent,
			serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil)).Code)
	}
	advanceStrictQuotaClock(t, server, client, 10*time.Second)
	for range 5 {
		require.Equal(t, http.StatusNoContent,
			serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil)).Code)
	}
	rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "50", rec.Header().Get("Retry-After"))

	advanceStrictQuotaClock(t, server, client, strictQuotaWindow-10*time.Second-time.Microsecond)
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))

	advanceStrictQuotaClock(t, server, client, time.Microsecond)
	require.Equal(t, http.StatusNoContent,
		serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil)).Code)
	entries, err := client.LRange(ctx, key, 0, -1).Result()
	require.NoError(t, err)
	require.Len(t, entries, 6, "the first five expire at 60s; the second five remain")

	for range 4 {
		require.Equal(t, http.StatusNoContent,
			serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil)).Code)
	}
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "10", rec.Header().Get("Retry-After"))

	advanceStrictQuotaClock(t, server, client, 10*time.Second)
	require.Equal(t, http.StatusNoContent,
		serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil)).Code)
	entries, err = client.LRange(ctx, key, 0, -1).Result()
	require.NoError(t, err)
	require.Len(t, entries, 6, "the second batch expires at its own 60s boundary")
}

func TestStrictQuotaRetryAfterRoundsUp(t *testing.T) {
	q, server, client := newStrictQuotaFixture(t, nil)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := context.Background()
	const remote = "203.0.113.12:5555"

	for range strictQuotaLimit {
		require.Equal(t, http.StatusNoContent,
			serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil)).Code)
	}

	advanceStrictQuotaClock(t, server, client, 30*time.Second+500*time.Millisecond)
	rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "30", rec.Header().Get("Retry-After"), "29.5s rounds up to 30s")

	advanceStrictQuotaClock(t, server, client, 29*time.Second)
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"), "0.5s rounds up to 1s")

	result, err := q.Allow(ctx, netip.MustParseAddr("203.0.113.12"))
	require.NoError(t, err)
	require.False(t, result.Allowed)
	require.Equal(t, time.Second, result.RetryAfter)
}

func TestStrictQuotaSourceIsolation(t *testing.T) {
	q, server, _ := newStrictQuotaFixture(t, nil)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := context.Background()

	consume := func(remote string) {
		t.Helper()
		for i := range strictQuotaLimit {
			rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
			require.Equal(t, http.StatusNoContent, rec.Code, "%s request %d", remote, i)
		}
		rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
		require.Equal(t, http.StatusTooManyRequests, rec.Code, "%s eleventh request", remote)
	}

	consume("203.0.113.13:1000")
	consume("203.0.113.14:1000")
	consume("[::ffff:203.0.113.15]:5555")
	rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", "203.0.113.15:9999", nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "IPv4-mapped IPv6 shares the IPv4 quota")

	for range 5 {
		require.Equal(t, http.StatusNoContent, serveStrictQuota(h,
			strictQuotaTestRequest(ctx, http.MethodGet, "/", "[2001:db8:1234:5678::1]:1111", nil)).Code)
	}
	for range 5 {
		require.Equal(t, http.StatusNoContent, serveStrictQuota(h,
			strictQuotaTestRequest(ctx, http.MethodGet, "/", "[2001:0db8:1234:5678:ffff::2]:2222", nil)).Code)
	}
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", "[2001:db8:1234:5678::3]:3333", nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "all addresses in one IPv6 /64 share a quota")
	consume("[2001:db8:1234:5679::1]:1111")

	require.ElementsMatch(t, []string{
		strictQuotaKeyPrefix + "203.0.113.13",
		strictQuotaKeyPrefix + "203.0.113.14",
		strictQuotaKeyPrefix + "203.0.113.15",
		strictQuotaKeyPrefix + "2001:db8:1234:5678::/64",
		strictQuotaKeyPrefix + "2001:db8:1234:5679::/64",
	}, server.Keys())
	require.Equal(t, int64(5*strictQuotaLimit), hits.Load())
}

func TestStrictQuotaCanonicalKey(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{"203.0.113.7", strictQuotaKeyPrefix + "203.0.113.7"},
		{"::ffff:203.0.113.7", strictQuotaKeyPrefix + "203.0.113.7"},
		{"2001:0db8:1234:5678:ffff::2", strictQuotaKeyPrefix + "2001:db8:1234:5678::/64"},
		{"fe80::1%eth0", strictQuotaKeyPrefix + "fe80::/64"},
		{"::1", strictQuotaKeyPrefix + "::/64"},
	}
	for _, tc := range cases {
		key, ok := strictQuotaKey(netip.MustParseAddr(tc.addr))
		require.True(t, ok, tc.addr)
		require.Equal(t, tc.want, key, tc.addr)
	}
	_, ok := strictQuotaKey(netip.Addr{})
	require.False(t, ok)
}

func TestStrictQuotaConcurrentReplicas(t *testing.T) {
	server := miniredis.RunT(t)
	client1 := newStrictQuotaClient(t, server)
	client2 := newStrictQuotaClient(t, server)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	q1, err := NewStrictQuota(client1, logger)
	require.NoError(t, err)
	q2, err := NewStrictQuota(client2, logger)
	require.NoError(t, err)

	var hits atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	h1 := q1.Middleware(handler)
	h2 := q2.Middleware(handler)

	const total = 32
	start := make(chan struct{})
	codes := make(chan int, total)
	var wg sync.WaitGroup
	for i := range total {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			h := h1
			if i%2 == 1 {
				h = h2
			}
			rec := serveStrictQuota(h, strictQuotaTestRequest(context.Background(), http.MethodGet, "/api/v1/ws",
				"198.51.100.20:4000", nil))
			codes <- rec.Code
		}(i)
	}
	close(start)
	wg.Wait()
	close(codes)

	allowed := 0
	for code := range codes {
		switch code {
		case http.StatusNoContent:
			allowed++
		case http.StatusTooManyRequests:
		default:
			t.Errorf("unexpected status %d", code)
		}
	}
	require.Equal(t, strictQuotaLimit, allowed, "two replicas must not admit more than ten together")
	require.Equal(t, int64(strictQuotaLimit), hits.Load())

	entries, err := client1.LRange(context.Background(), strictQuotaKeyPrefix+"198.51.100.20", 0, -1).Result()
	require.NoError(t, err)
	require.Len(t, entries, strictQuotaLimit)
}

func TestStrictQuotaCountsEveryGuardedRequestAndNeverRefunds(t *testing.T) {
	q, server, client := newStrictQuotaFixture(t, nil)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := context.Background()
	const remote = "203.0.113.30:5555"
	key := strictQuotaKeyPrefix + "203.0.113.30"

	targets := []struct {
		method string
		target string
	}{
		{http.MethodGet, "/app/app.mjs"},
		{http.MethodGet, "/"},
		{http.MethodGet, "/api/v1/ws"},
		{http.MethodGet, "/health"},
		{http.MethodGet, "/ready"},
		{http.MethodPost, "/api/v1/rooms"},
		{http.MethodGet, "/nope"},
		{http.MethodDelete, "/api/v1/rooms/r"},
		{http.MethodPut, "/api/v1/rooms/r/messages/m"},
		{http.MethodOptions, "/api/v1/rooms"},
	}
	for i, target := range targets {
		req := strictQuotaTestRequest(ctx, target.method, target.target, remote, nil)
		if target.target == "/api/v1/ws" {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
		}
		rec := serveStrictQuota(h, req)
		require.Equal(t, http.StatusNoContent, rec.Code, "target %d", i)
	}
	require.Equal(t, int64(strictQuotaLimit), hits.Load())

	before, err := client.LRange(ctx, key, 0, -1).Result()
	require.NoError(t, err)

	wsReq := strictQuotaTestRequest(ctx, http.MethodGet, "/api/v1/ws", remote, nil)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	rec := serveStrictQuota(h, wsReq)
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "a denied WebSocket upgrade is not forwarded")
	require.Equal(t, "60", rec.Header().Get("Retry-After"))
	require.JSONEq(t, `{"error":{"code":"rate_limited","message":"too many requests"}}`, rec.Body.String())
	require.Equal(t, int64(strictQuotaLimit), hits.Load())

	after, err := client.LRange(ctx, key, 0, -1).Result()
	require.NoError(t, err)
	require.Equal(t, before, after)

	advanceStrictQuotaClock(t, server, client, 30*time.Second)
	for range 3 {
		rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/app/app.mjs", remote, nil))
		require.Equal(t, http.StatusTooManyRequests, rec.Code)
	}
	require.Equal(t, int64(strictQuotaLimit), hits.Load())
	require.Equal(t, strictQuotaWindow+strictQuotaGrace-30*time.Second, server.TTL(key), "denials never extend the quota lifetime")

	advanceStrictQuotaClock(t, server, client, 29*time.Second)
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "denied requests never refund a slot")

	advanceStrictQuotaClock(t, server, client, time.Second)
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusNoContent, rec.Code, "the original slots expire only at the exact 60s boundary")
	require.Equal(t, int64(strictQuotaLimit+1), hits.Load())
}

func TestStrictQuotaIgnoresForgedHeaders(t *testing.T) {
	q, server, _ := newStrictQuotaFixture(t, nil)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := context.Background()

	request := func(remote, forged string) *http.Request {
		req := strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil)
		req.Header.Set("X-Forwarded-For", forged)
		req.Header.Set("Forwarded", "for="+forged)
		req.Header.Set("X-Real-IP", forged)
		req.Header.Set("True-Client-IP", forged)
		return req
	}

	for range strictQuotaLimit {
		require.Equal(t, http.StatusNoContent,
			serveStrictQuota(h, request("203.0.113.40:5555", "198.51.100.1")).Code)
	}
	require.Equal(t, http.StatusTooManyRequests,
		serveStrictQuota(h, request("203.0.113.40:5555", "198.51.100.2")).Code)

	for range strictQuotaLimit {
		require.Equal(t, http.StatusNoContent,
			serveStrictQuota(h, request("203.0.113.41:5555", "203.0.113.40")).Code)
	}
	require.Equal(t, http.StatusTooManyRequests,
		serveStrictQuota(h, request("203.0.113.41:5555", "198.51.100.3")).Code)

	require.ElementsMatch(t, []string{
		strictQuotaKeyPrefix + "203.0.113.40",
		strictQuotaKeyPrefix + "203.0.113.41",
	}, server.Keys())
}

func TestStrictQuotaRedisFailureFailsClosed(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	q, server, _ := newStrictQuotaFixture(t, logger)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := requestid.NewContext(context.Background(), "req-redis-down")

	server.Close()
	rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", "203.0.113.50:5555", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	require.JSONEq(t, `{"error":{"code":"unavailable","message":"server busy, retry later"}}`, rec.Body.String())
	require.Zero(t, hits.Load(), "Redis failure must never pass the request")

	logs := buf.String()
	require.Contains(t, logs, `"msg":"waf strict quota unavailable"`)
	require.Contains(t, logs, `"request_id":"req-redis-down"`)
	require.NotContains(t, logs, "203.0.113.50")

	_, err := q.Allow(context.Background(), netip.MustParseAddr("203.0.113.50"))
	require.ErrorIs(t, err, ErrStrictQuotaRedisUnavailable)
}

func TestStrictQuotaMalformedRemoteAddressFailsClosed(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	q, server, _ := newStrictQuotaFixture(t, logger)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)

	for i, remote := range []string{
		"",
		"203.0.113.7",
		"[2001:db8::1]",
		":80",
		"203.0.113.7:notaport",
		"203.0.113.7:70000",
		"[::1]:bad",
		"pipe",
	} {
		ctx := requestid.NewContext(context.Background(), "req-bad-"+strconv.Itoa(i))
		rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, remote)
		require.Equal(t, "1", rec.Header().Get("Retry-After"), remote)
		require.JSONEq(t, `{"error":{"code":"unavailable","message":"server busy, retry later"}}`,
			rec.Body.String(), remote)
		require.Zero(t, hits.Load(), remote)
		require.Empty(t, server.Keys(), remote)
	}
	logs := buf.String()
	require.Contains(t, logs, `"msg":"waf strict quota unavailable"`)
	require.Contains(t, logs, `"request_id":"req-bad-0"`)
	require.NotContains(t, logs, "203.0.113.7")

	_, err := q.Allow(context.Background(), netip.Addr{})
	require.Error(t, err)
	require.Empty(t, server.Keys())
}

func TestStrictQuotaCorruptStateFailsClosed(t *testing.T) {
	type corruptCase struct {
		name   string
		seed   func(t *testing.T, client *redis.Client, key string)
		verify func(t *testing.T, client *redis.Client, key string)
	}
	ttl := strictQuotaWindow + strictQuotaGrace
	tests := []corruptCase{
		{
			name: "wrong key type",
			seed: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				require.NoError(t, client.Set(context.Background(), key, "not-a-list", ttl).Err())
			},
			verify: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				value, err := client.Get(context.Background(), key).Result()
				require.NoError(t, err)
				require.Equal(t, "not-a-list", value)
			},
		},
		{
			name: "malformed timestamp",
			seed: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				require.NoError(t, client.RPush(context.Background(), key, "not-a-timestamp").Err())
				require.NoError(t, client.PExpire(context.Background(), key, ttl).Err())
			},
			verify: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				entries, err := client.LRange(context.Background(), key, 0, -1).Result()
				require.NoError(t, err)
				require.Equal(t, []string{"not-a-timestamp"}, entries)
			},
		},
		{
			name: "leading zero timestamp",
			seed: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				require.NoError(t, client.RPush(context.Background(), key, "000123").Err())
				require.NoError(t, client.PExpire(context.Background(), key, ttl).Err())
			},
			verify: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				entries, err := client.LRange(context.Background(), key, 0, -1).Result()
				require.NoError(t, err)
				require.Equal(t, []string{"000123"}, entries)
			},
		},
		{
			name: "too many entries",
			seed: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				now := strconv.FormatInt(strictQuotaRedisTime(t, client), 10)
				for range strictQuotaLimit + 1 {
					require.NoError(t, client.RPush(context.Background(), key, now).Err())
				}
				require.NoError(t, client.PExpire(context.Background(), key, ttl).Err())
			},
			verify: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				entries, err := client.LRange(context.Background(), key, 0, -1).Result()
				require.NoError(t, err)
				require.Len(t, entries, strictQuotaLimit+1)
			},
		},
		{
			name: "missing expiry",
			seed: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				now := strconv.FormatInt(strictQuotaRedisTime(t, client), 10)
				require.NoError(t, client.RPush(context.Background(), key, now).Err())
			},
			verify: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				entries, err := client.LRange(context.Background(), key, 0, -1).Result()
				require.NoError(t, err)
				require.Len(t, entries, 1)
			},
		},
		{
			name: "out of range timestamp",
			seed: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				require.NoError(t, client.RPush(context.Background(), key, "9000000000000001").Err())
				require.NoError(t, client.PExpire(context.Background(), key, ttl).Err())
			},
			verify: func(t *testing.T, client *redis.Client, key string) {
				t.Helper()
				entries, err := client.LRange(context.Background(), key, 0, -1).Result()
				require.NoError(t, err)
				require.Equal(t, []string{"9000000000000001"}, entries)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, nil))
			q, _, client := newStrictQuotaFixture(t, logger)
			key := strictQuotaKeyPrefix + "203.0.113.60"
			tc.seed(t, client, key)

			result, err := q.Allow(context.Background(), netip.MustParseAddr("203.0.113.60"))
			require.Error(t, err)
			require.False(t, result.Allowed)

			var hits atomic.Int64
			h := strictQuotaTestHandler(q, &hits)
			ctx := requestid.NewContext(context.Background(), "req-corrupt")
			rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", "203.0.113.60:5555", nil))
			require.Equal(t, http.StatusServiceUnavailable, rec.Code)
			require.Equal(t, "1", rec.Header().Get("Retry-After"))
			require.JSONEq(t, `{"error":{"code":"unavailable","message":"server busy, retry later"}}`,
				rec.Body.String())
			require.Zero(t, hits.Load())
			require.Contains(t, buf.String(), `"msg":"waf strict quota unavailable"`)
			require.Contains(t, buf.String(), `"request_id":"req-corrupt"`)

			tc.verify(t, client, key)
		})
	}
}

func TestStrictQuotaBackwardsClockStaysConservative(t *testing.T) {
	q, server, client := newStrictQuotaFixture(t, nil)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := context.Background()
	const remote = "203.0.113.70:5555"
	key := strictQuotaKeyPrefix + "203.0.113.70"

	now := strictQuotaRedisTime(t, client)
	future := now + int64((2*time.Minute)/time.Microsecond)
	entry := strconv.FormatInt(future, 10)
	for range strictQuotaLimit {
		require.NoError(t, client.RPush(ctx, key, entry).Err())
	}
	require.NoError(t, client.PExpire(ctx, key, strictQuotaWindow+strictQuotaGrace).Err())

	rec := serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "180", rec.Header().Get("Retry-After"))
	require.Zero(t, hits.Load())
	require.Equal(t, 181*time.Second, server.TTL(key),
		"future timestamps must extend TTL instead of expiring the quota early")

	advanceStrictQuotaClock(t, server, client, 30*time.Second)
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "150", rec.Header().Get("Retry-After"))
	require.Equal(t, 151*time.Second, server.TTL(key))

	advanceStrictQuotaClock(t, server, client, 150*time.Second-time.Microsecond)
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	require.Zero(t, hits.Load())

	advanceStrictQuotaClock(t, server, client, time.Microsecond)
	rec = serveStrictQuota(h, strictQuotaTestRequest(ctx, http.MethodGet, "/", remote, nil))
	require.Equal(t, http.StatusNoContent, rec.Code, "future entries expire only after 60s from their own timestamp")
	require.Equal(t, int64(1), hits.Load())
	entries, err := client.LRange(ctx, key, 0, -1).Result()
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestStrictQuotaStructuredWarningsRedactSensitiveData(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	q, _, _ := newStrictQuotaFixture(t, logger)
	var hits atomic.Int64
	h := strictQuotaTestHandler(q, &hits)
	ctx := requestid.NewContext(context.Background(), "req-log-denied")
	const remote = "203.0.113.77:45678"

	for range strictQuotaLimit {
		rec := serveStrictQuota(h, strictQuotaTestRequest(context.Background(), http.MethodGet, "/", remote, nil))
		require.Equal(t, http.StatusNoContent, rec.Code)
	}
	req := strictQuotaTestRequest(ctx, http.MethodPost, "/api/v1/rooms?token=query-secret", remote,
		strings.NewReader("body-secret"))
	req.Header.Set("Authorization", "Bearer token-secret")
	req.Header.Set("Cookie", "session=cookie-secret")
	req.Header.Set("X-Forwarded-For", "198.51.100.66")
	req.Header.Set("Forwarded", "for=198.51.100.67")
	rec := serveStrictQuota(h, req)
	require.Equal(t, http.StatusTooManyRequests, rec.Code)

	record := lastStrictQuotaLog(t, &buf)
	require.Equal(t, "WARN", record["level"])
	require.Equal(t, "waf strict quota denied", record["msg"])
	require.Equal(t, float64(http.StatusTooManyRequests), record["status"])
	require.Equal(t, "req-log-denied", record["request_id"])
	_, hasError := record["error"]
	require.False(t, hasError)

	badCtx := requestid.NewContext(context.Background(), "req-log-unavailable")
	bad := strictQuotaTestRequest(badCtx, http.MethodGet, "/health", "malformed-remote-address", nil)
	bad.Header.Set("Authorization", "Bearer another-secret")
	rec = serveStrictQuota(h, bad)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)

	record = lastStrictQuotaLog(t, &buf)
	require.Equal(t, "WARN", record["level"])
	require.Equal(t, "waf strict quota unavailable", record["msg"])
	require.Equal(t, float64(http.StatusServiceUnavailable), record["status"])
	require.Equal(t, "req-log-unavailable", record["request_id"])
	_, hasError = record["error"]
	require.False(t, hasError)

	logs := buf.String()
	for _, sensitive := range []string{
		"203.0.113.77",
		"198.51.100.66",
		"198.51.100.67",
		"token-secret",
		"cookie-secret",
		"query-secret",
		"body-secret",
		"another-secret",
		"malformed-remote-address",
	} {
		require.NotContains(t, logs, sensitive)
	}
}

func TestNewStrictQuotaRejectsNilClient(t *testing.T) {
	q, err := NewStrictQuota(nil, nil)
	require.Nil(t, q)
	require.ErrorIs(t, err, ErrStrictQuotaRedisUnavailable)
}

func startStrictQuotaConfigRedis(t *testing.T, config map[string]string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveStrictQuotaConfigRedis(conn, config)
		}
	}()
	return listener.Addr().String()
}

func serveStrictQuotaConfigRedis(conn net.Conn, config map[string]string) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	for {
		args, err := readStrictQuotaRedisCommand(reader)
		if err != nil || len(args) == 0 {
			return
		}
		var reply string
		switch strings.ToUpper(args[0]) {
		case "HELLO":
			reply = strictQuotaHelloReply(args)
		case "PING":
			reply = "+PONG\r\n"
		case "CLIENT", "AUTH", "SELECT":
			reply = "+OK\r\n"
		case "CONFIG":
			if len(args) < 3 || !strings.EqualFold(args[1], "GET") {
				reply = "-ERR unsupported CONFIG command\r\n"
				break
			}
			values := make([]string, 0, 2*len(config))
			for _, pattern := range args[2:] {
				for _, key := range []string{"maxmemory-policy", "maxmemory", "appendonly", "appendfsync"} {
					value, ok := config[key]
					if !ok || !strictQuotaConfigMatches(pattern, key) {
						continue
					}
					values = append(values, key, value)
				}
			}
			reply = strictQuotaRedisArray(values...)
		default:
			reply = "-ERR unknown command\r\n"
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
	}
}

func strictQuotaHelloReply(args []string) string {
	proto := "3"
	if len(args) > 1 {
		proto = args[1]
	}
	fields := []string{"server", "redis", "version", "7.0.0", "proto", proto}
	if proto == "2" {
		var b strings.Builder
		fmt.Fprintf(&b, "*%d\r\n", len(fields))
		for i := 0; i < len(fields); i += 2 {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n$%d\r\n%s\r\n", len(fields[i]), fields[i], len(fields[i+1]), fields[i+1])
		}
		return b.String()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%%%d\r\n", len(fields)/2)
	for i := 0; i < len(fields); i += 2 {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n$%d\r\n%s\r\n", len(fields[i]), fields[i], len(fields[i+1]), fields[i+1])
	}
	return b.String()
}

func readStrictQuotaRedisCommand(reader *bufio.Reader) ([]string, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("unexpected Redis command %q", line)
	}
	count, err := strconv.Atoi(line[1:])
	if err != nil || count < 0 {
		return nil, fmt.Errorf("invalid Redis command length %q", line)
	}
	args := make([]string, count)
	for i := range count {
		line, err = reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if !strings.HasPrefix(line, "$") {
			return nil, fmt.Errorf("unexpected Redis argument header %q", line)
		}
		size, err := strconv.Atoi(line[1:])
		if err != nil || size < 0 {
			return nil, fmt.Errorf("invalid Redis argument length %q", line)
		}
		data := make([]byte, size+2)
		if _, err := io.ReadFull(reader, data); err != nil {
			return nil, err
		}
		args[i] = string(data[:size])
	}
	return args, nil
}

func strictQuotaConfigMatches(pattern, key string) bool {
	if pattern == "*" {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(key, prefix)
	}
	return pattern == key
}

func strictQuotaRedisArray(values ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(values))
	for _, value := range values {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(value), value)
	}
	return b.String()
}

func strictQuotaValidationClient(t *testing.T, addr string) *redis.Client {
	t.Helper()
	client := redis.NewClient(&redis.Options{
		Addr:                  addr,
		MaxRetries:            -1,
		Protocol:              2,
		ContextTimeoutEnabled: true,
		DialTimeout:           250 * time.Millisecond,
		ReadTimeout:           250 * time.Millisecond,
		WriteTimeout:          250 * time.Millisecond,
		PoolTimeout:           500 * time.Millisecond,
	})
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestValidateStrictQuotaRedis(t *testing.T) {
	ctx := context.Background()
	validConfig := func() map[string]string {
		return map[string]string{
			"maxmemory-policy": "noeviction",
			"maxmemory":        "67108864",
			"appendonly":       "yes",
			"appendfsync":      "always",
		}
	}

	t.Run("nil client", func(t *testing.T) {
		require.ErrorIs(t, ValidateStrictQuotaRedis(ctx, nil), ErrStrictQuotaRedisUnavailable)
	})

	t.Run("closed client returns generic error", func(t *testing.T) {
		server := miniredis.RunT(t)
		addr := server.Addr()
		client := redis.NewClient(&redis.Options{Addr: addr, MaxRetries: -1})
		t.Cleanup(func() { _ = client.Close() })
		server.Close()

		err := ValidateStrictQuotaRedis(ctx, client)
		require.ErrorIs(t, err, ErrStrictQuotaRedisUnavailable)
		require.NotContains(t, err.Error(), addr)
	})

	t.Run("accepts positive bounded maxmemory and durable noeviction", func(t *testing.T) {
		addr := startStrictQuotaConfigRedis(t, validConfig())
		require.NoError(t, ValidateStrictQuotaRedis(ctx, strictQuotaValidationClient(t, addr)))
	})

	t.Run("requires noeviction policy", func(t *testing.T) {
		cases := []struct {
			name    string
			value   string
			missing bool
		}{
			{"different policy", "allkeys-lru", false},
			{"missing policy", "", true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				config := validConfig()
				if tc.missing {
					delete(config, "maxmemory-policy")
				} else {
					config["maxmemory-policy"] = tc.value
				}
				addr := startStrictQuotaConfigRedis(t, config)
				err := ValidateStrictQuotaRedis(ctx, strictQuotaValidationClient(t, addr))
				require.ErrorIs(t, err, ErrStrictQuotaRedisPolicy)
				require.NotContains(t, err.Error(), addr)
				if tc.value != "" {
					require.NotContains(t, err.Error(), tc.value)
				}
			})
		}
	})

	t.Run("rejects zero maxmemory", func(t *testing.T) {
		config := validConfig()
		config["maxmemory"] = "0"
		addr := startStrictQuotaConfigRedis(t, config)
		err := ValidateStrictQuotaRedis(ctx, strictQuotaValidationClient(t, addr))
		require.ErrorIs(t, err, ErrStrictQuotaRedisPolicy)
		require.NotContains(t, err.Error(), addr)
	})

	t.Run("rejects missing or malformed maxmemory", func(t *testing.T) {
		cases := []struct {
			name    string
			value   string
			missing bool
		}{
			{"missing", "", true},
			{"empty", "", false},
			{"negative", "-1", false},
			{"suffix", "64mb", false},
			{"whitespace", " 67108864", false},
			{"overflow", "18446744073709551616", false},
			{"non-numeric", "raw-config-secret", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				config := validConfig()
				if tc.missing {
					delete(config, "maxmemory")
				} else {
					config["maxmemory"] = tc.value
				}
				addr := startStrictQuotaConfigRedis(t, config)
				err := ValidateStrictQuotaRedis(ctx, strictQuotaValidationClient(t, addr))
				require.ErrorIs(t, err, ErrStrictQuotaRedisPolicy)
				require.NotContains(t, err.Error(), addr)
				if tc.value != "" {
					require.NotContains(t, err.Error(), tc.value)
				}
			})
		}
	})

	t.Run("requires durable append configuration", func(t *testing.T) {
		cases := []struct {
			name  string
			key   string
			value string
		}{
			{"appendonly off", "appendonly", "no"},
			{"appendfsync everysec", "appendfsync", "everysec"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				config := validConfig()
				config[tc.key] = tc.value
				addr := startStrictQuotaConfigRedis(t, config)
				err := ValidateStrictQuotaRedis(ctx, strictQuotaValidationClient(t, addr))
				require.ErrorIs(t, err, ErrStrictQuotaRedisPolicy)
				require.NotContains(t, err.Error(), addr)
				require.EqualError(t, err, ErrStrictQuotaRedisPolicy.Error())
			})
		}
	})
}

func TestValidateStrictQuotaRedisHonorsContextDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		var conns []net.Conn
		defer func() {
			for _, conn := range conns {
				_ = conn.Close()
			}
		}()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conns = append(conns, conn)
		}
	}()
	client := ratelimit.NewRedisClient(listener.Addr().String(), "")
	t.Cleanup(func() { _ = client.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = ValidateStrictQuotaRedis(ctx, client)
	require.ErrorIs(t, err, ErrStrictQuotaRedisUnavailable)
	require.NotContains(t, err.Error(), listener.Addr().String())
	require.Less(t, time.Since(start), 200*time.Millisecond, "validation must stop at the context deadline")
}
