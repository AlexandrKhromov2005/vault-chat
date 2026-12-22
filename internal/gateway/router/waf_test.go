package router_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/router"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

const scanner = "sqlmap/1.8.2#stable (https://sqlmap.org)"

// withWAF puts the blocking firewall in front of the routes; the WebSocket
// route fails the test if a request reaches it.
func withWAF(t *testing.T) func(*router.Deps) {
	t.Helper()
	firewall, err := waf.New(waf.Block, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	require.NoError(t, err)
	return func(d *router.Deps) {
		d.WAF = firewall
		d.Realtime = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("the WebSocket handler was reached")
		})
	}
}

// A rejected request costs no rate limit token and reaches no handler: the
// limiter and the clients are strict mocks without expectations.
func TestRouter_WAFRejectsBeforeRateLimitsAndHandlers(t *testing.T) {
	f := newFixture(t, withWAF(t))
	for _, target := range []string{
		"/api/v1/auth/login", "/api/v1/rooms", "/api/v1/ws", "/api/v1/calls", "/app/app.mjs", "/", "/nope",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("User-Agent", scanner)
		rec := f.serve(req)
		require.Equal(t, http.StatusForbidden, rec.Code, target)
		require.JSONEq(t, `{"error":{"code":"request_rejected","message":"request rejected by the web application firewall"}}`,
			rec.Body.String(), target)
		require.True(t, requestid.Valid(rec.Header().Get(requestid.Header)), "cross-cutting middleware applies")
		require.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	}
}

func TestRouter_WAFPassesTheAPI(t *testing.T) {
	f := newFixture(t, withWAF(t))
	f.allow("ip:203.0.113.7")
	f.auth.EXPECT().Login(mock.Anything, mock.Anything).
		Return(&authv1.LoginResponse{UserId: "u-1"}, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"email":"a@example.com","password":"../../etc/passwd"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "okhttp/4.12.0")
	rec := f.serve(req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestRouter_WAFPassesMessageEdit(t *testing.T) {
	f := newFixture(t, withWAF(t))
	f.allow("ip:203.0.113.7")
	f.allow("user:u-1")
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).
		Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Once()
	f.chat.EXPECT().EditMessage(mock.Anything, &chatv1.EditMessageRequest{RoomId: "room", MessageId: "msg", Text: "fixed", Revision: 4}).
		Return(&chatv1.EditMessageResponse{Message: &chatv1.Message{Id: "msg"}}, nil).Once()
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/rooms/room/messages/msg", strings.NewReader(`{"text":"fixed","revision":4}`))
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "okhttp/4.12.0")
	rec := f.serve(req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
}

// HAProxy checks /health over HTTP/1.0 without a Host header, which the
// protocol rules count as an anomaly; liveness must not depend on the WAF.
func TestRouter_ProbesBypassTheWAF(t *testing.T) {
	f := newFixture(t, withWAF(t))
	for _, target := range []string{"/health", "/ready"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/1.0", 1, 0
		req.Host = ""
		req.Header.Del("User-Agent")
		rec := f.serve(req)
		require.Equal(t, http.StatusOK, rec.Code, target)
	}

	// Only GET and HEAD of the probe paths bypass it.
	for _, probe := range []struct{ method, target string }{
		{http.MethodPost, "/health"}, {http.MethodGet, "/health/x"}, {http.MethodGet, "/ready.env"}, {http.MethodDelete, "/ready"},
	} {
		req := httptest.NewRequest(probe.method, probe.target, nil)
		req.Header.Set("User-Agent", scanner)
		require.Equal(t, http.StatusForbidden, f.serve(req).Code, probe)
	}
}

// A method the browser is told it may use must not be one the WAF rejects.
func TestRouter_CORSAllowsOnlyMethodsTheWAFAccepts(t *testing.T) {
	f := newFixture(t, withWAF(t))
	preflight := httptest.NewRequest(http.MethodOptions, "/api/v1/rooms", nil)
	preflight.Header.Set("Origin", "https://chat.example.com")
	preflight.Header.Set("Access-Control-Request-Method", http.MethodPatch)
	preflight.Header.Set("User-Agent", "okhttp/4.12.0")
	rec := f.serve(preflight)
	require.Equal(t, http.StatusNoContent, rec.Code)
	methods := strings.Split(rec.Header().Get("Access-Control-Allow-Methods"), ", ")
	require.Contains(t, methods, http.MethodPost)
	require.Contains(t, methods, http.MethodPatch)

	for _, method := range methods {
		// An unknown path outside the API takes no rate limit token.
		req := httptest.NewRequest(method, "/nope", nil)
		req.Header.Set("User-Agent", "okhttp/4.12.0")
		require.Equal(t, http.StatusNotFound, f.serve(req).Code, method)
	}
}
