package router_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ipacl"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/router"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

func withIPACL(t *testing.T, defaultAction, allowCSV, denyCSV string) func(*router.Deps) {
	t.Helper()
	policy, err := ipacl.Parse(defaultAction, allowCSV, denyCSV)
	require.NoError(t, err)
	require.NotNil(t, policy)
	return func(d *router.Deps) {
		d.IPACL = policy
	}
}

func requireIPACLDenied(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.JSONEq(t,
		`{"error":{"code":"ip_acl_denied","message":"request denied by IP access control list"}}`,
		rec.Body.String())
}

func TestRouter_IPACLDisabledByDefault(t *testing.T) {
	f := newFixture(t)

	req := httptest.NewRequest(http.MethodGet, "/nope", nil)
	req.RemoteAddr = "not-an-address"
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusNotFound, rec.Code)
	require.JSONEq(t, `{"error":{"code":"not_found","message":"route not found"}}`, rec.Body.String())
}

func TestRouter_IPACLRejectsBeforeWAFRateLimitsAndHandlers(t *testing.T) {
	f := newFixture(t, withWAF(t), withIPACL(t, "deny", "", ""))

	for _, target := range []string{
		"/api/v1/auth/login", "/api/v1/rooms", "/api/v1/ws", "/app/app.mjs", "/", "/nope",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("User-Agent", scanner)
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		rec := f.serve(req)
		requireIPACLDenied(t, rec)
		require.True(t, requestid.Valid(rec.Header().Get(requestid.Header)), "cross-cutting middleware applies")
		require.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	}
}

func TestRouter_IPACLDenyOverridesOverlappingAllow(t *testing.T) {
	f := newFixture(t, withIPACL(t, "allow", "203.0.113.0/24", "203.0.113.7/32"))

	requireIPACLDenied(t, f.serve(httptest.NewRequest(http.MethodGet, "/api/v1/rooms", nil)))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.8:5555"
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestRouter_IPACLIgnoresForwardedHeaders(t *testing.T) {
	t.Run("allowed forwarded address cannot bypass deny", func(t *testing.T) {
		f := newFixture(t, withIPACL(t, "deny", "198.51.100.10", ""))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/rooms", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		req.Header.Set("Forwarded", "for=198.51.100.10")
		req.Header.Set("X-Real-IP", "198.51.100.10")

		requireIPACLDenied(t, f.serve(req))
	})

	t.Run("denied forwarded address cannot block allowed remote", func(t *testing.T) {
		f := newFixture(t, withIPACL(t, "deny", "203.0.113.7", ""))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		req.Header.Set("Forwarded", "for=198.51.100.10")
		req.Header.Set("X-Real-IP", "198.51.100.10")

		require.Equal(t, http.StatusOK, f.serve(req).Code)
	})
}

func TestRouter_IPACLAllowsListedRemote(t *testing.T) {
	f := newFixture(t, withIPACL(t, "deny", "203.0.113.0/24", ""))
	f.allow("ip:203.0.113.7")
	f.auth.EXPECT().Login(mock.Anything, mock.Anything).
		Return(&authv1.LoginResponse{UserId: "u-1"}, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	require.Equal(t, http.StatusOK, f.serve(req).Code)
}

func TestRouter_IPACLProbesAndMalformedRemote(t *testing.T) {
	t.Run("exact GET and HEAD probes bypass", func(t *testing.T) {
		f := newFixture(t, withWAF(t), withIPACL(t, "deny", "", ""))
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			for _, target := range []string{"/health", "/ready"} {
				req := httptest.NewRequest(method, target, nil)
				req.Header.Set("User-Agent", scanner)
				rec := f.serve(req)
				require.Equal(t, http.StatusOK, rec.Code, method+" "+target)
			}
		}
	})

	t.Run("malformed remote address is denied when enabled", func(t *testing.T) {
		f := newFixture(t, withIPACL(t, "allow", "", ""))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/rooms", nil)
		req.RemoteAddr = "not-an-address"
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)

		requireIPACLDenied(t, rec)
	})
}

func TestRouter_IPACLProbeLookalikesAreNotExempt(t *testing.T) {
	f := newFixture(t, withIPACL(t, "deny", "", ""))

	for _, target := range []string{
		"/healthz", "/health/x", "/health/", "/health/../api/v1/rooms",
		"/ready.env", "/ready/", "/api/v1/health", "//health",
		"/%68ealth", "/he%61lth",
	} {
		rec := f.serve(httptest.NewRequest(http.MethodGet, target, nil))
		requireIPACLDenied(t, rec)
	}
}

func TestRouter_IPACLDenyLogsSafeEvent(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f := newFixture(t, withIPACL(t, "deny", "", ""), func(d *router.Deps) {
		d.Logger = logger
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/rooms?token=query-secret", strings.NewReader("body-secret"))
	req.Header.Set("Authorization", "Bearer header-secret")
	req.Header.Set("X-Forwarded-For", "forwarded-secret")
	rec := f.serve(req)
	requireIPACLDenied(t, rec)

	var denyLine string
	var deny map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry), line)
		if entry["msg"] == "IP ACL deny" {
			deny = entry
			denyLine = line
		}
	}
	require.NotNil(t, deny)
	require.Equal(t, "WARN", deny["level"])
	require.Equal(t, float64(http.StatusForbidden), deny["status"])
	require.Equal(t, rec.Header().Get(requestid.Header), deny["request_id"])
	for _, sensitive := range []string{
		"header-secret", "body-secret", "query-secret", "forwarded-secret", "/api/v1/rooms",
	} {
		require.NotContains(t, denyLine, sensitive)
	}
}
