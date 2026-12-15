package router_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	callsv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/calls/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	handlermocks "github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
	middlewaremocks "github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware/mocks"
	gatewaylimit "github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/router"
)

const quotaAddr = "198.51.100.30:4000"

type creatingCallsClient struct{ callsv1.CallsServiceClient }

func (creatingCallsClient) Create(context.Context, *callsv1.CreateRequest, ...grpc.CallOption) (*callsv1.CreateResponse, error) {
	return &callsv1.CreateResponse{Call: &callsv1.Call{}}, nil
}

func (creatingCallsClient) ListActive(context.Context, *callsv1.ListActiveRequest, ...grpc.CallOption) (*callsv1.ListActiveResponse, error) {
	return &callsv1.ListActiveResponse{Calls: []*callsv1.Call{}}, nil
}

// sharedQuotaRouter wires the general, calls and call creation limiters to
// one Redis with the production defaults, as cmd/gateway does.
func sharedQuotaRouter(t *testing.T) http.Handler {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	limiter := func(perMinute, burst uint32) *gatewaylimit.RedisLimiter {
		l, err := gatewaylimit.NewRedisLimiter(client, perMinute, burst)
		require.NoError(t, err)
		return l
	}
	validator := middlewaremocks.NewMockTokenValidator(t)
	validator.EXPECT().ValidateToken(mock.Anything, mock.Anything).RunAndReturn(
		func(_ context.Context, in *authv1.ValidateTokenRequest, _ ...grpc.CallOption) (*authv1.ValidateTokenResponse, error) {
			user := strings.TrimPrefix(in.GetToken(), "access-")
			return &authv1.ValidateTokenResponse{Valid: true, UserId: user, SessionId: "session-" + user}, nil
		}).Maybe()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return router.New(router.Deps{
		Auth:               handler.NewAuthHandler(handlermocks.NewMockAuthClient(t), logger),
		Health:             handler.NewHealth(nil, logger),
		Calls:              handler.NewCallsHandler(creatingCallsClient{}, logger),
		TokenValidator:     validator,
		Limiter:            limiter(120, 30),
		CallsLimiter:       limiter(1200, 256),
		CallsCreateLimiter: limiter(10, 3),
		Logger:             logger,
		MaxBodyBytes:       1 << 20,
		RequestTimeout:     time.Second,
	})
}

func quotaRequest(h http.Handler, method, target, user string) int {
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(`{"room_id":"00000000-0000-4000-8000-000000000001","command_id":"c"}`)
	}
	r := httptest.NewRequest(method, target, body)
	r.RemoteAddr = quotaAddr
	if user != "" {
		r.Header.Set("Authorization", "Bearer access-"+user)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// The calls quota is larger than the general one. Calls requests must not
// refill the general quota of the same address: an address that spent its
// API budget stays limited however many calls requests it interleaves.
func TestRouter_CallsTrafficDoesNotRefillTheAPIQuota(t *testing.T) {
	h := sharedQuotaRouter(t)
	for i := range 30 {
		require.NotEqual(t, http.StatusTooManyRequests, quotaRequest(h, http.MethodGet, "/api/v1/nope", ""), "request %d", i)
	}
	require.Equal(t, http.StatusTooManyRequests, quotaRequest(h, http.MethodGet, "/api/v1/nope", ""))

	// 4 × 150 ms refill the general quota (2 a second) by 1.2 tokens.
	allowed := 0
	for range 4 {
		time.Sleep(150 * time.Millisecond)
		require.Equal(t, http.StatusUnauthorized, quotaRequest(h, http.MethodGet, "/api/v1/calls", ""))
		if quotaRequest(h, http.MethodGet, "/api/v1/nope", "") != http.StatusTooManyRequests {
			allowed++
		}
	}
	require.LessOrEqual(t, allowed, 1, "calls requests refilled the general API quota")
}

// Call creation is limited per user (docs/gateway/rate-limits.md): 3 at
// once, then 10 a minute, whatever else the user or the address sends.
func TestRouter_CallCreationIsLimitedPerUser(t *testing.T) {
	h := sharedQuotaRouter(t)
	for i := range 3 {
		require.Equal(t, http.StatusCreated, quotaRequest(h, http.MethodPost, "/api/v1/calls", "alice"), "alice call %d", i)
	}
	require.Equal(t, http.StatusTooManyRequests, quotaRequest(h, http.MethodPost, "/api/v1/calls", "alice"))

	// Bob behind the same address has a quota of his own.
	for i := range 3 {
		require.Equal(t, http.StatusCreated, quotaRequest(h, http.MethodPost, "/api/v1/calls", "bob"), "bob call %d", i)
	}
}

// The calls quota refills 120 times faster than the creation quota; other
// calls requests of the user must not refill the latter.
func TestRouter_CallsTrafficDoesNotRefillTheCreationQuota(t *testing.T) {
	h := sharedQuotaRouter(t)
	for i := range 3 {
		require.Equal(t, http.StatusCreated, quotaRequest(h, http.MethodPost, "/api/v1/calls", "alice"), "call %d", i)
	}
	require.Equal(t, http.StatusTooManyRequests, quotaRequest(h, http.MethodPost, "/api/v1/calls", "alice"))

	// 4 × 150 ms refill the creation quota (1 every 6 s) by 0.1 tokens.
	created := 0
	for range 4 {
		time.Sleep(150 * time.Millisecond)
		require.Equal(t, http.StatusOK, quotaRequest(h, http.MethodGet, "/api/v1/calls", "alice"))
		if quotaRequest(h, http.MethodPost, "/api/v1/calls", "alice") == http.StatusCreated {
			created++
		}
	}
	require.Zero(t, created, "calls requests refilled the call creation quota")
}
