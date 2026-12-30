package integration

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ownerreview"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

// Test-only HTTPS loopback route, with actual Auth service, verified JWT,
// shared PostgreSQL password admission, current password and review storage.
// This does not register a production listener, RPC or external AS.
func TestMCPOwnerReviewActualTLSBrowserBoundary(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	password := "synthetic-browser-review1"
	base := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	hash, err := base.Hash(password)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
	require.NoError(t, err)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	users, sessions := repository.NewUserRepository(runtime), repository.NewSessionRepository(runtime)
	owner, err := users.GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	privateKey, publicKey := generateRSAKeys(t)
	tokens, err := jwt.NewManager(privateKey, publicKey, time.Minute, time.Hour)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	origin := "https://" + server.Listener.Addr().String()
	store, err := repository.NewMCPReviewRepository(runtime, origin)
	require.NoError(t, err)
	hasher := &budgetCountingHasher{base: base}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	local, err := service.NewService(users, sessions, hasher, tokens, logger, service.WithMCPReviewStore(store))
	require.NoError(t, err)
	_, err = service.NewMCPReviewOwnerEndpoint(ctx, local)
	require.ErrorIs(t, err, repository.ErrMCPConsentUnavailable)
	auth, err := service.NewService(users, sessions, hasher, tokens, logger, service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	endpoint, err := service.NewMCPReviewOwnerEndpoint(ctx, auth)
	require.NoError(t, err)
	handler, err := ownerreview.New(origin, endpoint)
	require.NoError(t, err)
	server.Config.Handler = handler
	server.StartTLS()
	require.Equal(t, origin, server.URL)
	client := server.Client()
	client.Timeout = 10 * time.Second

	post := func(t *testing.T, path, body string, edit func(*http.Request), expected int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+ownerreview.Prefix+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "same-origin")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("X-Vault-MCP-Review", "1")
		req.Header.Set("Authorization", "Bearer "+access)
		req.Header.Set("Content-Type", "application/json")
		if edit != nil {
			edit(req)
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		require.NoError(t, err)
		require.Equal(t, expected, resp.StatusCode, string(data))
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		require.Equal(t, "no-referrer", resp.Header.Get("Referrer-Policy"))
		require.Empty(t, resp.Header.Get("Access-Control-Allow-Origin"))
		require.NotContains(t, string(data), access)
		require.NotContains(t, string(data), password)
		require.NotContains(t, string(data), "password_hash")
		return data
	}
	marshal := func(v any) string { t.Helper(); b, err := json.Marshal(v); require.NoError(t, err); return string(b) }
	p := f.request.Principal
	prepare := marshal(map[string]any{"agent_id": f.request.AgentID, "issuer": p.Issuer, "subject": p.Subject, "client_id": p.ClientID, "resource": p.Resource, "room_ids": f.request.RoomIDs, "scope": f.request.Scope, "grant_expires_at": f.request.GrantExpiresAt.Truncate(time.Microsecond), "prior_grant_id": "", "prior_epoch": "", "prior_version": ""})
	for _, tc := range []struct {
		name   string
		edit   func(*http.Request)
		status int
	}{
		{"foreign origin", func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") }, 403},
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"duplicate origin", func(r *http.Request) { r.Header.Add("Origin", origin) }, 403},
		{"wrong host", func(r *http.Request) { r.Host = "foreign.example.test" }, 403},
		{"cross site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403},
		{"same site not same origin", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }, 403},
		{"wrong fetch mode", func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "cors") }, 403},
		{"missing fetch dest", func(r *http.Request) { r.Header.Del("Sec-Fetch-Dest") }, 403},
		{"no csrf marker", func(r *http.Request) { r.Header.Del("X-Vault-MCP-Review") }, 403},
		{"cookie", func(r *http.Request) { r.Header.Set("Cookie", "synthetic=secret") }, 403},
		{"forwarded", func(r *http.Request) { r.Header.Set("X-Forwarded-Host", origin) }, 403},
		{"no bearer", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"duplicate bearer", func(r *http.Request) { r.Header.Add("Authorization", "Bearer synthetic-other") }, 401},
		{"invalid signed bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic-invalid") }, 401},
		{"form", func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }, 415},
		{"get", func(r *http.Request) { r.Method = http.MethodGet }, 405},
	} {
		t.Run(tc.name, func(t *testing.T) { post(t, "prepare", prepare, tc.edit, tc.status) })
	}
	post(t, "prepare?leak=synthetic", prepare, nil, 403)
	post(t, "prepare", strings.Repeat("x", 13*1024), nil, 413)
	post(t, "prepare", strings.Replace(prepare, "\"scope\":", "\"scope\":\"mcp:read\",\"scope\":", 1), nil, 400)
	post(t, "prepare", strings.Replace(prepare, "\"scope\":", "\"Scope\":", 1), nil, 400)
	post(t, "prepare", prepare+"{}", nil, 400)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_owner_reviews WHERE owner_user_id=$1::uuid", owner.ID).Scan(&n))
	require.Zero(t, n)
	require.Zero(t, hasher.verifications.Load())

	type prepared struct {
		ReviewID  string         `json:"review_id"`
		Challenge string         `json:"challenge"`
		Snapshot  map[string]any `json:"snapshot"`
	}
	readReview := func() prepared {
		t.Helper()
		var out prepared
		require.NoError(t, json.Unmarshal(post(t, "prepare", prepare, nil, 200), &out))
		require.NotEmpty(t, out.ReviewID)
		require.NotEmpty(t, out.Challenge)
		require.Equal(t, f.request.AgentID, out.Snapshot["agent_id"])
		return out
	}
	first := readReview()
	statusBody := marshal(map[string]string{"review_id": first.ReviewID})
	require.JSONEq(t, `{"state":"ready"}`, string(post(t, "status", statusBody, nil, 200)))
	confirmBody := func(review prepared, secret string) string {
		return marshal(map[string]string{"review_id": review.ReviewID, "challenge": review.Challenge, "password": secret})
	}
	mutated := strings.TrimSuffix(confirmBody(first, password), "}") + `,"room_ids":["ignored"]}`
	post(t, "confirm", mutated, nil, 400)
	post(t, "confirm", confirmBody(first, password), func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") }, 403)
	require.Zero(t, hasher.verifications.Load())
	require.JSONEq(t, `{"state":"ready"}`, string(post(t, "status", statusBody, nil, 200)))
	wrong := confirmBody(first, "wrong-synthetic-password")
	post(t, "confirm", wrong, nil, 403)
	require.EqualValues(t, 1, hasher.verifications.Load())
	post(t, "confirm", confirmBody(first, password), nil, 403)
	require.EqualValues(t, 1, hasher.verifications.Load())
	require.JSONEq(t, `{"state":"claimed"}`, string(post(t, "status", statusBody, nil, 200)))
	post(t, "cancel", statusBody, nil, 204)
	second := readReview()
	require.NotEqual(t, first.ReviewID, second.ReviewID)
	data := post(t, "confirm", confirmBody(second, password), nil, 200)
	var status map[string]string
	require.NoError(t, json.Unmarshal(data, &status))
	require.Len(t, status, 2)
	require.Equal(t, "pending", status["state"])
	require.NotEmpty(t, status["pending_id"])
	require.NotContains(t, string(data), second.Challenge)
	require.NotContains(t, string(data), "nonce")
	require.NotContains(t, string(data), "grant")
	require.JSONEq(t, string(data), string(post(t, "status", marshal(map[string]string{"review_id": second.ReviewID}), nil, 200)))
	post(t, "confirm", confirmBody(second, password), nil, 403)
	require.EqualValues(t, 2, hasher.verifications.Load())
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE id=$1::uuid AND agent_user_id=$2::uuid", status["pending_id"], f.request.AgentID).Scan(&n))
	require.Equal(t, 1, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid", f.request.AgentID).Scan(&n))
	require.Zero(t, n)
	// Plain HTTP cannot be upgraded by spoofing the configured browser headers.
	plain := httptest.NewServer(handler)
	defer plain.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, plain.URL+ownerreview.Prefix+"status", bytes.NewBufferString(statusBody))
	require.NoError(t, err)
	req.Host = server.Listener.Addr().String()
	req.Header.Set("Origin", origin)
	resp, err := plain.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
}
