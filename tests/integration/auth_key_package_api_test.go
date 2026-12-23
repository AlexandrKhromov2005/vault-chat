package integration

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/router"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

const keyPackageAPIAuth = "/api/v1/auth"

type keyPackageAPIPayload struct {
	Wire         string `json:"wire"`
	TrustVersion string `json:"trust_version"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
}

type keyPackageAPIFixture struct {
	t       *testing.T
	ctx     context.Context
	pool    *pgxpool.Pool
	repo    *repository.SessionRepository
	svc     *service.Service
	gateway *httptest.Server
}

// newKeyPackageAPI wires the real HTTP gateway, gRPC loopback, Auth service,
// PostgreSQL storage and Redis-backed rate limiting for KeyPackage publication.
func newKeyPackageAPI(t *testing.T) *keyPackageAPIFixture {
	t.Helper()
	pool := newTestPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	privatePEM, publicPEM := generateRSAKeys(t)
	tokenManager, err := jwt.NewManager(privatePEM, publicPEM, 15*time.Minute, time.Hour)
	require.NoError(t, err)
	repo := repository.NewSessionRepository(pool)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	svc, err := service.NewService(
		repository.NewUserRepository(pool),
		repo,
		service.NewArgon2idHasher(service.Argon2idParams{
			MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32,
		}),
		tokenManager,
		logger,
		service.WithDevices(repo),
		service.WithKeyPackages(repo),
	)
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	server := grpc.NewServer(grpc.UnaryInterceptor(requestid.UnaryServerInterceptor()))
	authv1.RegisterAuthServiceServer(server, authhandler.NewAuthGRPCHandler(svc))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn := newAuthConn(t, func(ctx context.Context, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
	})
	deps := gatewayDeps(t, conn, miniredis.RunT(t).Addr(), 1000)
	gateway := httptest.NewServer(router.New(deps))
	gateway.Client().Timeout = 10 * time.Second
	t.Cleanup(gateway.Close)
	return &keyPackageAPIFixture{t: t, ctx: ctx, pool: pool, repo: repo, svc: svc, gateway: gateway}
}

func (f *keyPackageAPIFixture) request(method, path, access string, body any) (int, []byte, map[string]any) {
	f.t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		require.NoError(f.t, err)
	}
	req, err := http.NewRequestWithContext(f.ctx, method, f.gateway.URL+path, bytes.NewReader(data))
	require.NoError(f.t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	resp, err := f.gateway.Client().Do(req)
	require.NoError(f.t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	require.NoError(f.t, err)
	var decoded map[string]any
	require.NoError(f.t, json.Unmarshal(raw, &decoded), string(raw))
	return resp.StatusCode, raw, decoded
}

func (f *keyPackageAPIFixture) registerAndLogin(label string) (string, tokens) {
	f.t.Helper()
	email := label + "-" + uuid.NewString() + "@example.invalid"
	username := label + uuid.NewString()[:8]
	const password = "SyntheticPass1"
	user, err := f.svc.Register(f.ctx, email, username, password)
	require.NoError(f.t, err)
	status, raw, body := f.request(http.MethodPost, keyPackageAPIAuth+"/login", "", map[string]string{
		"email": email, "password": password,
	})
	require.Equal(f.t, http.StatusOK, status, string(raw))
	require.Equal(f.t, "Bearer", body["token_type"])
	access, ok := body["access_token"].(string)
	require.True(f.t, ok)
	require.NotEmpty(f.t, access)
	refresh, ok := body["refresh_token"].(string)
	require.True(f.t, ok)
	require.NotEmpty(f.t, refresh)
	return user.ID, tokens{access: access, refresh: refresh}
}

func (f *keyPackageAPIFixture) publish(
	access, deviceID string, reference []byte, payload keyPackageAPIPayload,
) (int, []byte, map[string]any) {
	f.t.Helper()
	path := "/api/v1/devices/" + deviceID + "/key-packages/" + hex.EncodeToString(reference)
	return f.request(http.MethodPut, path, access, payload)
}

func keyPackageAPITimestamps(t *testing.T) (notBefore, notAfter time.Time) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	return now.Add(-time.Hour), now.Add(48 * time.Hour)
}

func keyPackageAPIWire(label string) []byte {
	return []byte("synthetic-opaque-key-package-wire-" + label + "-" + uuid.NewString())
}

func requireNoKeyPackageLeak(t *testing.T, raw []byte, secrets ...string) {
	t.Helper()
	body := string(raw)
	require.NotContains(t, body, `"wire"`)
	require.NotContains(t, body, `"access_token"`)
	require.NotContains(t, body, `"refresh_token"`)
	for _, secret := range secrets {
		require.NotContains(t, body, secret)
	}
}

func TestKeyPackageAPI_PublishRetryConflictForeignStaleAndUnauthenticated(t *testing.T) {
	f := newKeyPackageAPI(t)
	ownerID, ownerTokens := f.registerAndLogin("owner")
	ownerDevice := uuid.NewString()
	ownerLogin := newLogin(t, f.repo, ownerID)
	enrollDevice(t, f.repo, ownerID, ownerLogin.ID, ownerDevice, newDeviceBytes(t))
	publishTrustVersion(t, f.repo, ownerID, 1)

	notBefore, notAfter := keyPackageAPITimestamps(t)
	reference := sha256Sum([]byte("key-package-api-ref-" + uuid.NewString()))
	wire := keyPackageAPIWire("published")
	payload := keyPackageAPIPayload{
		Wire:         hex.EncodeToString(wire),
		TrustVersion: "1",
		NotBefore:    strconv.FormatInt(notBefore.Unix(), 10),
		NotAfter:     strconv.FormatInt(notAfter.Unix(), 10),
	}
	expectedReference := hex.EncodeToString(reference)
	expectedWireHex := hex.EncodeToString(wire)

	// Valid publication returns bounded metadata only, never raw wire or tokens.
	status, raw, published := f.publish(ownerTokens.access, ownerDevice, reference, payload)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Len(t, published, 7)
	require.Equal(t, ownerDevice, published["device_id"])
	require.Equal(t, expectedReference, published["reference"])
	require.Equal(t, hex.EncodeToString(sha256Sum(wire)), published["wire_digest"])
	require.Equal(t, "1", published["trust_version"])
	require.Equal(t, payload.NotBefore, published["not_before"])
	require.Equal(t, payload.NotAfter, published["not_after"])
	publishedAt, err := strconv.ParseInt(published["published_at"].(string), 10, 64)
	require.NoError(t, err)
	require.Positive(t, publishedAt)
	requireNoKeyPackageLeak(t, raw, expectedWireHex, string(wire), ownerTokens.access, ownerTokens.refresh)

	// Identical retry is idempotent and returns the original publication metadata.
	status, raw, retried := f.publish(ownerTokens.access, ownerDevice, reference, payload)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Equal(t, published, retried, "identical retry must return the same published metadata")
	require.Equal(t, published["published_at"], retried["published_at"])
	requireNoKeyPackageLeak(t, raw, expectedWireHex, string(wire), ownerTokens.access, ownerTokens.refresh)

	// Same reference with changed wire must conflict instead of replacing or adding a row.
	conflictWire := keyPackageAPIWire("conflict")
	conflictPayload := payload
	conflictPayload.Wire = hex.EncodeToString(conflictWire)
	status, raw, conflict := f.publish(ownerTokens.access, ownerDevice, reference, conflictPayload)
	require.Equal(t, http.StatusConflict, status, string(raw))
	require.Equal(t, "already_exists", conflict["error"].(map[string]any)["code"])
	requireNoKeyPackageLeak(t, raw, expectedWireHex, hex.EncodeToString(conflictWire),
		string(conflictWire), ownerTokens.access, ownerTokens.refresh)

	// A second authenticated account with its own trust state cannot publish to the owner's device.
	otherID, otherTokens := f.registerAndLogin("other")
	publishTrustVersion(t, f.repo, otherID, 1)
	foreignReference := sha256Sum([]byte("foreign-key-package-api-ref-" + uuid.NewString()))
	foreignWire := keyPackageAPIWire("foreign")
	foreignPayload := payload
	foreignPayload.Wire = hex.EncodeToString(foreignWire)
	status, raw, foreign := f.publish(otherTokens.access, ownerDevice, foreignReference, foreignPayload)
	require.Equal(t, http.StatusNotFound, status, string(raw))
	require.Equal(t, "not_found", foreign["error"].(map[string]any)["code"])
	require.Equal(t, "device not found", foreign["error"].(map[string]any)["message"])
	requireNoKeyPackageLeak(t, raw, hex.EncodeToString(foreignWire), string(foreignWire),
		otherTokens.access, otherTokens.refresh)

	// Publishing against an obsolete trust version is a conflict, not a new row.
	staleReference := sha256Sum([]byte("stale-key-package-api-ref-" + uuid.NewString()))
	staleWire := keyPackageAPIWire("stale")
	stalePayload := payload
	stalePayload.Wire = hex.EncodeToString(staleWire)
	stalePayload.TrustVersion = "2"
	status, raw, stale := f.publish(ownerTokens.access, ownerDevice, staleReference, stalePayload)
	require.Equal(t, http.StatusConflict, status, string(raw))
	require.Equal(t, "failed_precondition", stale["error"].(map[string]any)["code"])
	require.Equal(t, "key package trust version stale", stale["error"].(map[string]any)["message"])
	requireNoKeyPackageLeak(t, raw, hex.EncodeToString(staleWire), string(staleWire),
		ownerTokens.access, ownerTokens.refresh)

	// Unauthenticated requests are rejected before reaching Auth.
	unauthReference := sha256Sum([]byte("unauth-key-package-api-ref-" + uuid.NewString()))
	unauthWire := keyPackageAPIWire("unauth")
	unauthPayload := payload
	unauthPayload.Wire = hex.EncodeToString(unauthWire)
	status, raw, unauth := f.publish("", ownerDevice, unauthReference, unauthPayload)
	require.Equal(t, http.StatusUnauthorized, status, string(raw))
	require.Equal(t, "unauthenticated", unauth["error"].(map[string]any)["code"])
	requireNoKeyPackageLeak(t, raw, hex.EncodeToString(unauthWire), string(unauthWire),
		ownerTokens.access, ownerTokens.refresh)

	// Invalid attempts left the original row and its wire untouched.
	var stored struct {
		count       int
		reference   []byte
		wire        []byte
		wireDigest  []byte
		trust       int64
		notBefore   time.Time
		notAfter    time.Time
		publishedAt time.Time
		consumedAt  *time.Time
		retiredAt   *time.Time
	}
	require.NoError(t, f.pool.QueryRow(f.ctx, `SELECT count(*) FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid`, ownerID, ownerDevice).Scan(&stored.count))
	require.Equal(t, 1, stored.count)
	require.NoError(t, f.pool.QueryRow(f.ctx, `SELECT reference, wire, wire_digest, trust_version,
 not_before, not_after, published_at, consumed_at, retired_at
FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		ownerID, ownerDevice, reference).Scan(&stored.reference, &stored.wire, &stored.wireDigest,
		&stored.trust, &stored.notBefore, &stored.notAfter, &stored.publishedAt,
		&stored.consumedAt, &stored.retiredAt))
	require.Equal(t, reference, stored.reference)
	require.Equal(t, wire, stored.wire)
	require.Equal(t, sha256Sum(wire), stored.wireDigest)
	require.Equal(t, int64(1), stored.trust)
	require.True(t, notBefore.Equal(stored.notBefore))
	require.True(t, notAfter.Equal(stored.notAfter))
	require.Equal(t, publishedAt, stored.publishedAt.Unix())
	require.Nil(t, stored.consumedAt)
	require.Nil(t, stored.retiredAt)

	var otherDeviceRows int
	require.NoError(t, f.pool.QueryRow(f.ctx, `SELECT count(*) FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid`, otherID, ownerDevice).Scan(&otherDeviceRows))
	require.Zero(t, otherDeviceRows)
}
