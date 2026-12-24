package router_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/router"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

func newStrictQuotaRedis(t *testing.T) *miniredis.Miniredis {
	t.Helper()
	server := miniredis.RunT(t)
	server.SetTime(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	return server
}

func strictQuotaForRouter(t *testing.T, server *miniredis.Miniredis, logger *slog.Logger) *waf.StrictQuota {
	t.Helper()
	client := ratelimit.NewRedisClient(server.Addr(), "")
	t.Cleanup(func() { _ = client.Close() })
	quota, err := waf.NewStrictQuota(client, logger)
	require.NoError(t, err)
	return quota
}

func withStrictQuota(quota *waf.StrictQuota) func(*router.Deps) {
	return func(d *router.Deps) { d.StrictQuota = quota }
}

func serveStrictQuota(f *fixture, req *http.Request, remote string) *httptest.ResponseRecorder {
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func strictQuotaLegitRequest(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.Header.Set("User-Agent", "okhttp/4.12.0")
	req.Header.Set("Accept", "*/*")
	return req
}

func strictQuotaWSUpgradeRequest() *http.Request {
	req := strictQuotaLegitRequest(http.MethodGet, "/api/v1/ws")
	req.Header.Set("Connection", "keep-alive, Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	return req
}

// Two Gateway handlers share one Redis, as replicas do. The quota is the
// same rolling window across both and counts only the connection address.
func TestRouter_StrictQuotaSharedByTwoGateways(t *testing.T) {
	server := newStrictQuotaRedis(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	f1 := newFixture(t, withStrictQuota(strictQuotaForRouter(t, server, logger)))
	f2 := newFixture(t, withStrictQuota(strictQuotaForRouter(t, server, logger)))
	handlers := []*fixture{f1, f2}
	const remote = "203.0.113.21:41000"

	for i := range 10 {
		rec := serveStrictQuota(handlers[i%2], httptest.NewRequest(http.MethodGet, "/", nil), remote)
		require.Equal(t, http.StatusOK, rec.Code, "request %d", i)
	}
	denied := serveStrictQuota(f2, httptest.NewRequest(http.MethodGet, "/", nil), remote)
	require.Equal(t, http.StatusTooManyRequests, denied.Code)
	require.Equal(t, "60", denied.Header().Get("Retry-After"))
	require.JSONEq(t, `{"error":{"code":"rate_limited","message":"too many requests"}}`, denied.Body.String())
	require.True(t, requestid.Valid(denied.Header().Get(requestid.Header)), "cross-cutting middleware applies")
	require.Equal(t, "nosniff", denied.Header().Get("X-Content-Type-Options"))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.40")
	req.Header.Set("Forwarded", "for=198.51.100.41")
	denied = serveStrictQuota(f1, req, remote)
	require.Equal(t, http.StatusTooManyRequests, denied.Code, "forged forwarding headers must not select another quota")

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.21")
	req.Header.Set("Forwarded", "for=203.0.113.21")
	rec := serveStrictQuota(f1, req, "203.0.113.22:41000")
	require.Equal(t, http.StatusOK, rec.Code, "a different connection address has its own quota despite forged headers")
}

// Exact GET and HEAD probes bypass the quota and leave no state; the next
// guarded request still has all ten slots.
func TestRouter_StrictQuotaProbesAreNotCharged(t *testing.T) {
	server := newStrictQuotaRedis(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	f := newFixture(t, withStrictQuota(strictQuotaForRouter(t, server, logger)))
	const remote = "203.0.113.31:41000"

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, target := range []string{"/health", "/ready"} {
			for i := range 12 {
				req := httptest.NewRequest(method, target, nil)
				req.Header.Set("User-Agent", scanner)
				rec := serveStrictQuota(f, req, remote)
				require.Equal(t, http.StatusOK, rec.Code, "%s %s request %d", method, target, i)
			}
		}
	}
	require.Empty(t, server.Keys(), "probes must not create quota state")

	for i := range 10 {
		rec := serveStrictQuota(f, httptest.NewRequest(http.MethodGet, "/", nil), remote)
		require.Equal(t, http.StatusOK, rec.Code, "guarded request %d", i)
	}
	denied := serveStrictQuota(f, httptest.NewRequest(http.MethodGet, "/", nil), remote)
	require.Equal(t, http.StatusTooManyRequests, denied.Code)
}

// Encoded, traversal and lookalike paths are not the literal probe paths;
// each spends the same ten-request quota.
func TestRouter_StrictQuotaGuardsProbeLookalikes(t *testing.T) {
	server := newStrictQuotaRedis(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	f := newFixture(t, withStrictQuota(strictQuotaForRouter(t, server, logger)))

	cases := []struct {
		name   string
		method string
		target string
	}{
		{"encoded health", http.MethodGet, "/%68ealth"},
		{"encoded slash", http.MethodGet, "/health%2F"},
		{"traversal", http.MethodGet, "/health/../ready"},
		{"suffix", http.MethodGet, "/healthz"},
		{"suffix ready", http.MethodHead, "/ready.env"},
		{"case", http.MethodGet, "/HEALTH"},
		{"wrong method", http.MethodPost, "/health"},
		{"wrong ready method", http.MethodDelete, "/ready"},
	}
	for i, tc := range cases {
		remote := fmt.Sprintf("203.0.113.%d:5000", 100+i)
		for n := range 10 {
			rec := serveStrictQuota(f, httptest.NewRequest(tc.method, tc.target, nil), remote)
			require.NotEqual(t, http.StatusTooManyRequests, rec.Code, "%s request %d", tc.name, n)
		}
		rec := serveStrictQuota(f, httptest.NewRequest(tc.method, tc.target, nil), remote)
		require.Equal(t, http.StatusTooManyRequests, rec.Code, tc.name)
	}
}

// Static files, REST, WebSocket upgrades and malformed methods all spend the
// quota. Once it is spent, the next request is refused before the WAF, rate
// limiter and handlers, even when it would match a CRS rule.
func TestRouter_StrictQuotaCountsStaticRESTWebSocketAndMalformedMethods(t *testing.T) {
	server := newStrictQuotaRedis(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	var wsHits atomic.Int64
	f := newFixture(t,
		withWAF(t),
		withStrictQuota(strictQuotaForRouter(t, server, logger)),
		func(d *router.Deps) {
			d.Realtime = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				wsHits.Add(1)
				w.WriteHeader(http.StatusNoContent)
			})
		},
	)
	const remote = "203.0.113.7:5555"

	for range 3 {
		rec := serveStrictQuota(f, strictQuotaLegitRequest(http.MethodGet, "/"), remote)
		require.Equal(t, http.StatusOK, rec.Code)
	}
	for range 3 {
		f.allow("ip:203.0.113.7")
		rec := serveStrictQuota(f, strictQuotaLegitRequest(http.MethodGet, "/api/v1/nope"), remote)
		require.Equal(t, http.StatusNotFound, rec.Code)
	}
	for range 2 {
		f.allow("ip:203.0.113.7")
		rec := serveStrictQuota(f, strictQuotaWSUpgradeRequest(), remote)
		require.Equal(t, http.StatusNoContent, rec.Code)
	}
	require.Equal(t, int64(2), wsHits.Load())
	for _, method := range []string{http.MethodTrace, "PROPFIND"} {
		req := strictQuotaLegitRequest(method, "/api/v1/nope")
		rec := serveStrictQuota(f, req, remote)
		require.Equal(t, http.StatusForbidden, rec.Code, method)
	}

	denied := serveStrictQuota(f, func() *http.Request {
		req := strictQuotaLegitRequest(http.MethodGet, "/api/v1/ws")
		req.Header.Set("User-Agent", scanner)
		return req
	}(), remote)
	require.Equal(t, http.StatusTooManyRequests, denied.Code, "strict quota must deny before the WAF")
	require.Equal(t, "60", denied.Header().Get("Retry-After"))
	require.JSONEq(t, `{"error":{"code":"rate_limited","message":"too many requests"}}`, denied.Body.String())
	require.Empty(t, denied.Header().Get("X-RateLimit-Limit"), "the route limiter did not run")
	require.True(t, requestid.Valid(denied.Header().Get(requestid.Header)))
	require.Equal(t, "nosniff", denied.Header().Get("X-Content-Type-Options"))
	require.Equal(t, int64(2), wsHits.Load(), "the denied WebSocket upgrade reached no handler")
}

// A lost quota Redis fails closed with 503 before the WAF and handlers; it
// never passes the request through as the best-effort rate limiters do.
func TestRouter_StrictQuotaRedisOutageFailsClosed(t *testing.T) {
	server := newStrictQuotaRedis(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	f := newFixture(t,
		withWAF(t),
		withStrictQuota(strictQuotaForRouter(t, server, logger)),
	)
	server.Close()

	req := strictQuotaLegitRequest(http.MethodGet, "/")
	req.Header.Set("User-Agent", scanner)
	rec := serveStrictQuota(f, req, "203.0.113.7:5555")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	require.JSONEq(t, `{"error":{"code":"unavailable","message":"server busy, retry later"}}`, rec.Body.String())
	require.True(t, requestid.Valid(rec.Header().Get(requestid.Header)))
	require.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
}

// The quota is charged before real CRS rules inspect the request. Two
// existing rules reject their attacks as before, and those rejected requests
// still spend the quota; the eleventh request is denied by the quota.
func TestRouter_StrictQuotaCountsRequestsBeforeCRSRules(t *testing.T) {
	server := newStrictQuotaRedis(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	f := newFixture(t, withWAF(t), withStrictQuota(strictQuotaForRouter(t, server, logger)))
	const remote = "203.0.113.7:5555"
	attacks := []struct {
		name      string
		method    string
		target    string
		userAgent string
	}{
		{
			name:      "scanner detection 913100",
			method:    http.MethodGet,
			target:    "/api/v1/rooms",
			userAgent: scanner,
		},
		{
			name:      "path traversal 930100",
			method:    http.MethodGet,
			target:    "/api/v1/calls/5c3e9f20-aaaa-4bbb-8ccc-0123456789ab/signals?after=../../../../etc/passwd",
			userAgent: "okhttp/4.12.0",
		},
	}
	for i := range 10 {
		attack := attacks[i%len(attacks)]
		req := strictQuotaLegitRequest(attack.method, attack.target)
		req.Header.Set("User-Agent", attack.userAgent)
		rec := serveStrictQuota(f, req, remote)
		require.Equal(t, http.StatusForbidden, rec.Code, "%s request %d", attack.name, i)
		require.JSONEq(t, `{"error":{"code":"request_rejected","message":"request rejected by the web application firewall"}}`,
			rec.Body.String(), attack.name)
	}

	rec := serveStrictQuota(f, strictQuotaLegitRequest(http.MethodGet, "/"), remote)
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "60", rec.Header().Get("Retry-After"))
	require.JSONEq(t, `{"error":{"code":"rate_limited","message":"too many requests"}}`, rec.Body.String())
}

// ACL denial happens before shared quota state is allocated; allowed sources
// still receive the strict limit, including across Gateway replicas.
func TestRouter_StrictQuotaAfterIPACL(t *testing.T) {
	server := newStrictQuotaRedis(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	f := newFixture(t, withWAF(t), withIPACL(t, "deny", "203.0.113.21", ""), withStrictQuota(strictQuotaForRouter(t, server, logger)))
	for range 12 {
		requireIPACLDenied(t, serveStrictQuota(f, strictQuotaLegitRequest(http.MethodGet, "/"), "203.0.113.22:41000"))
	}
	require.Empty(t, server.Keys(), "denied sources must not allocate quota state")
	for range 10 {
		require.Equal(t, http.StatusOK, serveStrictQuota(f, strictQuotaLegitRequest(http.MethodGet, "/"), "203.0.113.21:41000").Code)
	}
	require.Equal(t, http.StatusTooManyRequests, serveStrictQuota(f, strictQuotaLegitRequest(http.MethodGet, "/"), "203.0.113.21:41000").Code)
	require.Len(t, server.Keys(), 1)
}
