package integration

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/ownerrpc"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ownerreview"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

// Synthetic test-only HTTPS -> mandatory private Gateway/Auth mTLS -> real
// Auth JWT/current password/shared budget/PG. No external AS, terminal
// redemption, production registration or browser UI auto-confirm action.
func TestMCPASStartBoundOwnerHTTPActual(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	const password = "synthetic-bound-owner-http-password"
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
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	origin := "https://" + server.Listener.Addr().String()
	store, err := repository.NewMCPReviewRepository(runtime, origin)
	require.NoError(t, err)
	hasher := &budgetCountingHasher{base: base}
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	endpoint, err := service.NewMCPReviewOwnerEndpoint(ctx, svc)
	require.NoError(t, err)
	rpcHandler, err := ownerrpc.NewHandler(endpoint)
	require.NoError(t, err)
	configs := keyPackageRPCConfigs(t, "mcp")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var rpcCalls atomic.Int32
	rpcServer := grpc.NewServer(configs["auth"].ServerOption(), grpc.ChainUnaryInterceptor(configs["auth"].Unary(), func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		rpcCalls.Add(1)
		return next(ctx, req)
	}))
	authv1.RegisterMCPOwnerReviewServiceServer(rpcServer, rpcHandler)
	go func() { _ = rpcServer.Serve(listener) }()
	t.Cleanup(rpcServer.Stop)
	addr := listener.Addr().String()
	backend, err := ownerreview.NewRPCBackend(configs["gateway"], addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	_, err = ownerreview.NewBound(origin, nil)
	require.Error(t, err)
	_, err = ownerreview.NewBound("http://owner.example.test", backend)
	require.Error(t, err)
	bound, err := ownerreview.NewBound(origin, backend)
	require.NoError(t, err)
	server.Config.Handler = bound
	server.StartTLS()
	require.Equal(t, origin, server.URL)
	server.Client().Timeout = 10 * time.Second
	ordinaryServer := httptest.NewUnstartedServer(nil)
	t.Cleanup(ordinaryServer.Close)
	ordinaryOrigin := "https://" + ordinaryServer.Listener.Addr().String()
	ordinary, err := ownerreview.New(ordinaryOrigin, backend)
	require.NoError(t, err)
	ordinaryServer.Config.Handler = ordinary
	ordinaryServer.StartTLS()
	ordinaryServer.Client().Timeout = 10 * time.Second
	transaction := uuid.NewString()
	digest := sha256.Sum256([]byte(transaction))
	var starts int
	p := f.owner.principal
	require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, transaction, digest[:], p.Issuer, p.Subject, p.ClientID, p.Resource).Scan(&starts))
	require.Equal(t, 1, starts)
	marshal := func(v any) string {
		t.Helper()
		data, err := json.Marshal(v)
		require.NoError(t, err)
		return string(data)
	}
	post := func(t *testing.T, s *httptest.Server, path, body string, edit func(*http.Request), expected int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Origin", s.URL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "same-origin")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("X-Vault-MCP-Review", "1")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+access)
		if edit != nil {
			edit(req)
		}
		resp, err := s.Client().Do(req)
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
	exactExpiry := f.request.GrantExpiresAt.Truncate(time.Microsecond)
	prepare := marshal(map[string]any{"transaction_id": transaction, "agent_id": f.owner.agent, "room_ids": f.request.RoomIDs, "grant_expires_at": exactExpiry})
	prefix := ownerreview.BoundPrefix
	// Constructor of the ordinary adapter does not mount bound routes; bound
	// adapter cannot fall back to ordinary methods or the common cancel action.
	post(t, ordinaryServer, prefix+"prepare", prepare, nil, 404)
	post(t, server, ownerreview.Prefix+"prepare", prepare, nil, 404)
	post(t, server, prefix+"cancel", `{"review_id":"synthetic"}`, nil, 404)
	require.Zero(t, rpcCalls.Load())
	for _, tc := range []struct {
		name   string
		edit   func(*http.Request)
		status int
	}{
		{"foreign origin", func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") }, 403},
		{"duplicate origin", func(r *http.Request) { r.Header.Add("Origin", origin) }, 403},
		{"cross site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403},
		{"no csrf marker", func(r *http.Request) { r.Header.Del("X-Vault-MCP-Review") }, 403},
		{"cookie", func(r *http.Request) { r.Header.Set("Cookie", "synthetic=secret") }, 403},
		{"forwarded", func(r *http.Request) { r.Header.Set("X-Forwarded-Host", origin) }, 403},
		{"no bearer", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"invalid signed bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic-invalid") }, 401},
	} {
		t.Run(tc.name, func(t *testing.T) { post(t, server, prefix+"prepare", prepare, tc.edit, tc.status) })
	}
	for _, field := range []string{`"issuer":"https://foreign.example.test"`, `"scope":"mcp:write"`, `"subject":"other"`, `"client_id":"other"`, `"resource":"https://foreign.example.test"`, `"prior_grant_id":"other"`, `"owner_id":"other"`, `"challenge":"other"`, `"transaction_handle":"other"`} {
		post(t, server, prefix+"prepare", strings.TrimSuffix(prepare, "}")+","+field+"}", nil, 400)
	}
	post(t, server, prefix+"prepare", strings.TrimSuffix(prepare, "}")+`,"transaction_id":"`+transaction+`"}`, nil, 400)
	post(t, server, prefix+"prepare", prepare+"{}", nil, 400)
	post(t, server, prefix+"prepare?synthetic=denied", prepare, nil, 403)
	post(t, server, prefix+"prepare", strings.Repeat("x", 13*1024), nil, 413)
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_owner_reviews WHERE as_transaction_id=$1::uuid", transaction).Scan(&count))
	require.Zero(t, count)
	// Only the invalid but syntactically valid bearer reaches Auth.
	require.EqualValues(t, 1, rpcCalls.Load())
	require.Zero(t, hasher.verifications.Load())
	raw := post(t, server, prefix+"prepare", prepare, nil, 200)
	var preview map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &preview))
	require.Len(t, preview, 6)
	var transactionOut, reviewID, challenge string
	require.NoError(t, json.Unmarshal(preview["transaction_id"], &transactionOut))
	require.Equal(t, transaction, transactionOut)
	require.NoError(t, json.Unmarshal(preview["review_id"], &reviewID))
	require.NotEmpty(t, reviewID)
	require.NoError(t, json.Unmarshal(preview["challenge"], &challenge))
	require.NotEmpty(t, challenge)
	require.NotEmpty(t, preview["created_at"])
	require.NotEmpty(t, preview["expires_at"])
	expectedSnapshot := marshal(map[string]any{"agent_id": f.owner.agent, "issuer": p.Issuer, "subject": p.Subject, "client_id": p.ClientID, "resource": p.Resource, "room_ids": f.request.RoomIDs, "scope": "mcp:read", "grant_expires_at": exactExpiry.UTC(), "prior_grant_id": "", "prior_epoch": "", "prior_version": ""})
	require.JSONEq(t, expectedSnapshot, string(preview["snapshot"]))
	// A separate explicit owner action is necessary even after a successful
	// Prepare. A second Prepare cannot recover the one-use challenge.
	require.Zero(t, hasher.verifications.Load())
	post(t, server, prefix+"prepare", prepare, nil, 403)
	statusBody := marshal(map[string]string{"review_id": reviewID})
	require.JSONEq(t, `{"state":"ready"}`, string(post(t, server, prefix+"status", statusBody, nil, 200)))
	var claimed, verified *time.Time
	var pending *string
	require.NoError(t, pool.QueryRow(ctx, "SELECT bound_claimed_at,bound_password_verified_at,bound_pending_intent_id::text FROM mcp_as_transactions WHERE id=$1::uuid", transaction).Scan(&claimed, &verified, &pending))
	require.Nil(t, claimed)
	require.Nil(t, verified)
	require.Nil(t, pending)
	confirm := marshal(map[string]string{"review_id": reviewID, "challenge": challenge, "password": password})
	post(t, server, prefix+"confirm", strings.TrimSuffix(confirm, "}")+`,"room_ids":[]}`, nil, 400)
	post(t, server, prefix+"confirm", confirm, func(r *http.Request) { r.Header.Del("X-Vault-MCP-Review") }, 403)
	require.Zero(t, hasher.verifications.Load())
	require.JSONEq(t, `{"state":"ready"}`, string(post(t, server, prefix+"status", statusBody, nil, 200)))
	// No cancellation is exposed here, even with a valid current review ID.
	beforeCancel := rpcCalls.Load()
	post(t, server, prefix+"cancel", statusBody, nil, 404)
	require.Equal(t, beforeCancel, rpcCalls.Load())
	result := post(t, server, prefix+"confirm", confirm, nil, 200)
	var receipt map[string]string
	require.NoError(t, json.Unmarshal(result, &receipt))
	require.Len(t, receipt, 2)
	require.Equal(t, "pending", receipt["state"])
	require.NotEmpty(t, receipt["pending_id"])
	require.NotContains(t, string(result), challenge)
	require.EqualValues(t, 1, hasher.verifications.Load())
	require.JSONEq(t, string(result), string(post(t, server, prefix+"status", statusBody, nil, 200)))
	require.NotContains(t, string(post(t, server, prefix+"confirm", confirm, nil, 403)), challenge)
	require.EqualValues(t, 1, hasher.verifications.Load())
	var exact bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT p.as_transaction_id=$2::uuid AND p.as_review_id=$3::uuid AND p.owner_user_id=$4::uuid AND p.agent_user_id=$5::uuid AND p.room_ids=$6::uuid[] AND p.redeemed_at IS NULL AND octet_length(p.nonce_digest)=32 FROM mcp_pending_consents p WHERE p.id=$1::uuid`, receipt["pending_id"], transaction, reviewID, f.owner.owner, f.owner.agent, f.request.RoomIDs).Scan(&exact))
	require.True(t, exact)
	var grants, replays, agentSessions, capabilities int
	require.NoError(t, pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid),(SELECT count(*) FROM mcp_consent_assertion_replays WHERE as_transaction_id=$2::uuid),(SELECT count(*) FROM sessions WHERE user_id=$1::uuid),(SELECT count(*) FROM mcp_read_capabilities WHERE agent_user_id=$1::uuid)`, f.owner.agent, transaction).Scan(&grants, &replays, &agentSessions, &capabilities))
	require.Zero(t, grants)
	require.Zero(t, replays)
	require.Zero(t, agentSessions)
	require.Zero(t, capabilities)
}
