package middleware_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
)

func TestRateLimit(t *testing.T) {
	serve := func(limiter middleware.Limiter) (*httptest.ResponseRecorder, bool, string) {
		logger, buf := newLogger()
		called := false
		h := middleware.RateLimit(limiter, middleware.ByClientIP, logger)(http.HandlerFunc(
			func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "203.0.113.7:5555"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, called, buf.String()
	}

	t.Run("allowed request carries quota headers", func(t *testing.T) {
		limiter := mocks.NewMockLimiter(t)
		limiter.EXPECT().Allow(mock.Anything, "ip:203.0.113.7").
			Return(ratelimit.Result{Allowed: true, Limit: 30, Remaining: 29}, nil)

		rec, called, _ := serve(limiter)

		require.True(t, called)
		require.Equal(t, "30", rec.Header().Get("X-RateLimit-Limit"))
		require.Equal(t, "29", rec.Header().Get("X-RateLimit-Remaining"))
	})

	t.Run("exhausted quota is rejected", func(t *testing.T) {
		limiter := mocks.NewMockLimiter(t)
		limiter.EXPECT().Allow(mock.Anything, mock.Anything).
			Return(ratelimit.Result{Limit: 30, RetryAfter: 1500 * time.Millisecond}, nil)

		rec, called, _ := serve(limiter)

		require.False(t, called)
		require.Equal(t, http.StatusTooManyRequests, rec.Code)
		require.Equal(t, "2", rec.Header().Get("Retry-After"))
		require.Equal(t, "0", rec.Header().Get("X-RateLimit-Remaining"))
		require.JSONEq(t, `{"error":{"code":"rate_limited","message":"too many requests"}}`, rec.Body.String())
	})

	t.Run("Retry-After is at least one second", func(t *testing.T) {
		limiter := mocks.NewMockLimiter(t)
		limiter.EXPECT().Allow(mock.Anything, mock.Anything).
			Return(ratelimit.Result{Limit: 30}, nil)

		rec, _, _ := serve(limiter)
		require.Equal(t, "1", rec.Header().Get("Retry-After"))
	})

	t.Run("limiter cut off by the request deadline does not fail open", func(t *testing.T) {
		limiter := mocks.NewMockLimiter(t)
		limiter.EXPECT().Allow(mock.Anything, mock.Anything).Return(ratelimit.Result{}, context.DeadlineExceeded)
		logger, _ := newLogger()
		called := false
		h := middleware.RateLimit(limiter, middleware.ByClientIP, logger)(http.HandlerFunc(
			func(http.ResponseWriter, *http.Request) { called = true }))

		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx))

		require.False(t, called, "no backend call may start after the budget is spent")
		require.Equal(t, http.StatusGatewayTimeout, rec.Code)
		require.JSONEq(t, `{"error":{"code":"timeout","message":"request timed out"}}`, rec.Body.String())
	})

	t.Run("limiter failure fails open", func(t *testing.T) {
		limiter := mocks.NewMockLimiter(t)
		limiter.EXPECT().Allow(mock.Anything, mock.Anything).
			Return(ratelimit.Result{}, errors.New("redis: connection refused"))

		rec, called, logs := serve(limiter)

		require.True(t, called)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Contains(t, logs, "rate limiter unavailable")
	})
}

func TestKeyFuncs(t *testing.T) {
	request := func(remoteAddr string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remoteAddr
		return req
	}

	require.Equal(t, "ip:203.0.113.7", middleware.ByClientIP(request("203.0.113.7:5555")))
	require.Equal(t, "ip:::/64", middleware.ByClientIP(request("[::1]:5555")))
	require.Equal(t, "ip:2001:db8:1234:5678::/64", middleware.ByClientIP(request("[2001:db8:1234:5678::1]:5555")))
	require.Equal(t, "ip:2001:db8:1234:5678::/64", middleware.ByClientIP(request("[2001:0db8:1234:5678::abcd]:5555")))
	require.Equal(t, "ip:203.0.113.7", middleware.ByClientIP(request("[::ffff:203.0.113.7]:5555")))
	require.Equal(t, "ip:pipe", middleware.ByClientIP(request("pipe")))

	// A client cannot choose its bucket: forwarding headers are never trusted
	// (docs/gateway/proxy-protocol.md).
	forged := request("203.0.113.7:5555")
	forged.Header.Set("X-Forwarded-For", "192.0.2.66")
	forged.Header.Set("Forwarded", "for=192.0.2.67")
	forged.Header.Set("X-Real-IP", "192.0.2.68")
	require.Equal(t, "ip:203.0.113.7", middleware.ByClientIP(forged))

	anonymous := request("203.0.113.7:5555")
	require.Equal(t, "ip:203.0.113.7", middleware.ByUserID(anonymous))

	authenticated := anonymous.WithContext(
		middleware.WithIdentity(context.Background(), middleware.Identity{UserID: "u-1"}))
	require.Equal(t, "user:u-1", middleware.ByUserID(authenticated))
}

func TestRequiredRateLimitRejectsUnavailableRedis(t *testing.T) {
	limiter := mocks.NewMockLimiter(t)
	limiter.EXPECT().Allow(mock.Anything, mock.Anything).
		Return(ratelimit.Result{}, errors.New("redis down"))
	logger, _ := newLogger()
	called := false
	h := middleware.RateLimitRequired(limiter, middleware.ByClientIP, logger)(http.HandlerFunc(
		func(http.ResponseWriter, *http.Request) { called = true }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", nil))
	require.False(t, called)
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
}

// countingLimiter admits everything unless down and counts refunds by key.
type countingLimiter struct {
	mu       sync.Mutex
	down     bool
	refunds  map[string]int
	refundOK bool
}

func (l *countingLimiter) Allow(context.Context, string) (ratelimit.Result, error) {
	if l.down {
		return ratelimit.Result{}, errors.New("redis down")
	}
	return ratelimit.Result{Allowed: true, Limit: 1}, nil
}

func (l *countingLimiter) Refund(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.refunds == nil {
		l.refunds = map[string]int{}
	}
	l.refunds[key]++
	if !l.refundOK {
		return errors.New("redis down")
	}
	return nil
}

func TestRefundReturnsOnlyTakenTokensOnce(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serve := func(limiters []*countingLimiter, status int, refund func(http.Handler) http.Handler) {
		t.Helper()
		var limits []func(http.Handler) http.Handler
		for _, l := range limiters {
			limits = append(limits, middleware.RateLimit(l, middleware.ByClientIP, logger, middleware.Refundable("ip")))
		}
		limits = append(limits, refund, refund)
		h := middleware.Chain(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		}), limits...)
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.RemoteAddr = "203.0.113.7:5555"
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	onCreated := middleware.RefundOnStatus(http.StatusCreated, logger, "ip")

	local, shared := &countingLimiter{refundOK: true}, &countingLimiter{}
	serve([]*countingLimiter{local, shared}, http.StatusCreated, onCreated)
	require.Equal(t, map[string]int{"ip:203.0.113.7": 1}, local.refunds, "twice wrapped, refunded once")
	require.Equal(t, map[string]int{"ip:203.0.113.7": 1}, shared.refunds, "a failed refund is attempted once and ignored")

	local = &countingLimiter{}
	serve([]*countingLimiter{local}, http.StatusBadRequest, onCreated)
	require.Empty(t, local.refunds, "a failed request keeps its token")

	down := &countingLimiter{down: true}
	serve([]*countingLimiter{down}, http.StatusCreated, onCreated)
	require.Empty(t, down.refunds, "a request let through by a failed limiter took no token")

	local = &countingLimiter{}
	serve([]*countingLimiter{local}, http.StatusUnauthorized, middleware.RefundAuthenticated(logger, "ip"))
	require.Equal(t, map[string]int{"ip:203.0.113.7": 1}, local.refunds)

	local = &countingLimiter{}
	serve([]*countingLimiter{local}, http.StatusCreated, middleware.RefundOnStatus(http.StatusCreated, logger, "other"))
	require.Empty(t, local.refunds, "only the named charges are refunded")
}

func FuzzClientIP(f *testing.F) {
	for _, input := range []string{"2001:db8:1234:5678::abcd", "::ffff:203.0.113.7", "127.0.0.1", "::1", "fe80::1%eth0", "bad"} {
		f.Add(input)
	}
	f.Fuzz(func(t *testing.T, input string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = input
		key := middleware.ByClientIP(r)
		require.NotEmpty(t, key)
		addr, err := netip.ParseAddr(input)
		if err != nil {
			return
		}
		// netip accepts arbitrary zone strings, including ']', which cannot
		// form a bracketed host:port. Zones do not contribute to our quota.
		r.RemoteAddr = net.JoinHostPort(addr.WithZone("").String(), "1234")
		require.Equal(t, key, middleware.ByClientIP(r), "ports cannot change the quota")
		addr = addr.Unmap().WithZone("")
		if addr.Is6() {
			r.RemoteAddr = netip.PrefixFrom(addr, 64).Masked().Addr().Next().String()
			require.Equal(t, key, middleware.ByClientIP(r), "addresses in one /64 share the quota")
		}
	})
}
