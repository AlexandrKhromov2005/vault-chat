package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	gatewayhandler "github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// pairNativeHTTPSBridge is a test-only loopback endpoint for the future native
// client acceptance. Its trust root and deployment are created independently
// from challenge responses. It mounts exactly the existing Auth refresh
// and device lookup/trust-version/KeyPackage handlers, plus the unregistered
// private TAKE/PUBLISH/READ/ACK muxes, never the default router.
// This helper cannot by itself prove Android native durable state.
type pairNativeHTTPSBridge struct {
	origin     string
	caDER      []byte
	deployment uuid.UUID
	client     *http.Client
}

type pairHTTPSReply struct {
	Code int
	Body *bytes.Buffer
}

func newPairNativeHTTPSBridge(t *testing.T, cfg *rpctls.Config, authAddr, chatAddr string, deployment uuid.UUID) pairNativeHTTPSBridge {
	t.Helper()
	require.NotEqual(t, uuid.Nil, deployment)
	ack, closeAck, err := gatewayhandler.NewPairAckAcceptanceHandler(cfg, authAddr, chatAddr, deployment)
	require.NoError(t, err)
	t.Cleanup(closeAck)
	take, closeTake, err := gatewayhandler.NewPairTakeAcceptanceHandler(cfg, authAddr, chatAddr, deployment)
	require.NoError(t, err)
	t.Cleanup(closeTake)
	publish, closePublish, err := gatewayhandler.NewPairPublishAcceptanceHandler(cfg, authAddr, chatAddr, deployment)
	require.NoError(t, err)
	t.Cleanup(closePublish)
	read, closeRead, err := gatewayhandler.NewPairReadAcceptanceHandler(cfg, authAddr, chatAddr, deployment)
	require.NoError(t, err)
	t.Cleanup(closeRead)
	ownerStatus, closeOwnerStatus, err := gatewayhandler.NewPairOwnerManifestStatusAcceptanceHandler(cfg, authAddr, chatAddr, deployment)
	require.NoError(t, err)
	t.Cleanup(closeOwnerStatus)
	authConn, err := cfg.Dial(authAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = authConn.Close() })
	authClient := authv1.NewAuthServiceClient(authConn)
	auth := gatewayhandler.NewAuthHandler(authClient, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	protected := middleware.Authenticate(authClient)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/refresh", auth.Refresh)
	mux.Handle("GET /api/v1/devices/{device_id}", protected(http.HandlerFunc(auth.GetDevice)))
	mux.Handle("GET /api/v1/users/{user_id}/device-trust", protected(http.HandlerFunc(auth.GetDeviceTrust)))
	mux.Handle("PUT /api/v1/devices/{device_id}/key-packages/{ref}", protected(http.HandlerFunc(auth.PublishKeyPackage)))
	mux.Handle("POST /pair-delivery/take/challenge", take)
	mux.Handle("POST /pair-delivery/take", take)
	mux.Handle("POST /pair-delivery/publish/challenge", publish)
	mux.Handle("POST /pair-delivery/publish", publish)
	mux.Handle("POST /pair-delivery/read/challenge", read)
	mux.Handle("POST /pair-delivery/read", read)
	mux.Handle("POST /pair-delivery/ack/challenge", ack)
	mux.Handle("POST /pair-delivery/ack", ack)
	mux.Handle("POST /pair-delivery/owner-manifest-status/challenge", ownerStatus)
	mux.Handle("POST /pair-delivery/owner-manifest-status", ownerStatus)

	// Ephemeral fixture CA and leaf. IP SAN intentionally permits only the
	// exact numeric loopback origin, not localhost aliases or other hosts.
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "Vault Chat synthetic fixture CA"}, SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "Vault Chat synthetic fixture leaf"}, SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(mux)
	t.Cleanup(server.Close)
	addr, ok := server.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)
	require.True(t, addr.IP.Equal(net.IPv4(127, 0, 0, 1)))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}}
	server.StartTLS()
	root, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
		// No proxy or DNS/network fallback: one exact fixture endpoint only.
		DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
			if network != "tcp" || target != addr.String() {
				return nil, &net.OpError{Op: "dial", Net: network, Err: net.ErrClosed}
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", addr.String())
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return pairNativeHTTPSBridge{origin: server.URL, caDER: caDER, deployment: deployment, client: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b pairNativeHTTPSBridge) post(ctx context.Context, t *testing.T, path, token string, body []byte) pairHTTPSReply {
	t.Helper()
	require.Contains(t, []string{"/api/v1/auth/refresh", "/pair-delivery/ack/challenge", "/pair-delivery/ack", "/pair-delivery/take/challenge", "/pair-delivery/take", "/pair-delivery/publish/challenge", "/pair-delivery/publish", "/pair-delivery/read/challenge", "/pair-delivery/read", "/pair-delivery/owner-manifest-status/challenge", "/pair-delivery/owner-manifest-status"}, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.origin+path, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := b.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.NotNil(t, resp.TLS)
	require.NotEmpty(t, resp.TLS.VerifiedChains)
	chain := resp.TLS.VerifiedChains[0]
	require.NotEmpty(t, chain)
	require.Equal(t, b.caDER, chain[len(chain)-1].Raw)
	if path != "/api/v1/auth/refresh" {
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	}
	limit := 4096
	if path == "/pair-delivery/take" {
		limit = 32 * 1024
	}
	if path == "/pair-delivery/read" {
		limit = 448 * 1024
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit+1)))
	require.NoError(t, err)
	require.LessOrEqual(t, len(raw), limit)
	return pairHTTPSReply{Code: resp.StatusCode, Body: bytes.NewBuffer(raw)}
}

// Real refresh uses Auth's normal mTLS RPC and actual persisted session family.
// Do not return or log raw bearer tokens from test failures.
func (b pairNativeHTTPSBridge) refresh(ctx context.Context, t *testing.T, token, user string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"refresh_token": token})
	require.NoError(t, err)
	resp := b.post(ctx, t, "/api/v1/auth/refresh", "", body)
	require.Equal(t, http.StatusOK, resp.Code)
	var out struct {
		UserID    string `json:"user_id"`
		TokenType string `json:"token_type"`
		Access    string `json:"access_token"`
		Refresh   string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &out))
	require.Equal(t, user, out.UserID)
	require.Equal(t, "Bearer", out.TokenType)
	require.True(t, out.Access != "" && out.Refresh != "" && out.Refresh != token, "invalid fixture refresh result")
	return out.Access
}
