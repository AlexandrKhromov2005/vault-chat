package backchannel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type contextReadFunc func(context.Context, ContextEnvelope) (*ContextResult, error)

func (f contextReadFunc) ReadContext(ctx context.Context, e ContextEnvelope) (*ContextResult, error) {
	return f(ctx, e)
}

func TestASContextDistinctVerifiedTLSBoundary(t *testing.T) {
	ca := makeAuthority(t, "synthetic-context-ca")
	cert, pin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	wrong, _ := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	serverCA := makeAuthority(t, "synthetic-context-server")
	serverCert, _ := makeLeaf(t, serverCA, "", testDNS, x509.ExtKeyUsageServerAuth, false)
	s := httptest.NewUnstartedServer(nil)
	defer s.Close()
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	require.NoError(t, err)
	resource := "https://mcp.example.test/mcp"
	config := ContextConfig{Trust: Config{Enabled: true, Endpoint: "https://" + net.JoinHostPort(testDNS, port) + ContextPath, Issuer: testIssuer, PeerURI: testPeer, Roots: rootsFor(ca), ActiveClientSPKIPins: [][32]byte{pin}}, Resource: resource}
	handle := transactionPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("q", 32)))
	digest, ok := DigestTransaction(testIssuer, handle)
	require.True(t, ok)
	p := ContextPayload{TransactionID: "11111111-1111-4111-8111-111111111111", IntentID: "22222222-2222-4222-8222-222222222222", ProposedGrantID: "33333333-3333-4333-8333-333333333333", OwnerID: "44444444-4444-4444-8444-444444444444", AgentID: "55555555-5555-4555-8555-555555555555", Issuer: testIssuer, Subject: "synthetic-subject", ClientID: "synthetic-client", Resource: resource, Scope: "mcp:read", RoomIDs: []string{"66666666-6666-4666-8666-666666666666"}, GrantExpiresAt: time.Now().Add(time.Hour), PendingCreatedAt: time.Now().Add(-time.Second), PendingExpiresAt: time.Now().Add(time.Minute), NonceDigest: base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("d", 32)))}
	var calls int
	h, err := NewContextHandler(config, contextReadFunc(func(_ context.Context, e ContextEnvelope) (*ContextResult, error) {
		calls++
		require.True(t, e.Verified())
		require.Equal(t, digest, e.TransactionDigest())
		require.Equal(t, testIssuer, e.Issuer())
		_, err := json.Marshal(e)
		require.Error(t, err)
		return NewContextResult(p)
	}))
	require.NoError(t, err)
	s.Config.Handler = h
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: rootsFor(ca)}
	s.StartTLS()
	post := func(c tls.Certificate, body, path string, edit func(*http.Request), expected int) string {
		t.Helper()
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: rootsFor(serverCA), ServerName: testDNS, Certificates: []tls.Certificate{c}}}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.URL+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Host = net.JoinHostPort(testDNS, port)
		req.Header.Set("Content-Type", "application/json")
		if edit != nil {
			edit(req)
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, expected, resp.StatusCode, string(raw))
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		return string(raw)
	}
	body := `{"transaction_handle":"` + handle + `"}`
	post(wrong, body, ContextPath, nil, 401)
	post(cert, body, ProofPath, nil, 404)
	post(cert, body, ContextPath, func(r *http.Request) { r.Header.Set("Origin", "https://browser.example.test") }, 400)
	post(cert, `{"transaction_handle":"`+handle+`","owner_id":"forged"}`, ContextPath, nil, 400)
	post(cert, `{"transaction_handle":"`+handle+`","transaction_handle":"`+handle+`"}`, ContextPath, nil, 400)
	post(cert, `{"transaction_handle":"invalid"}`, ContextPath, nil, 400)
	require.Zero(t, calls)
	raw := post(cert, body, ContextPath, nil, 200)
	require.Equal(t, 1, calls)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	require.Len(t, out, 15)
	require.Equal(t, p.TransactionID, out["transaction_id"])
	require.Equal(t, p.NonceDigest, out["nonce_digest"])
	require.NotContains(t, raw, handle)
	require.NotContains(t, raw, "password")
	require.NotContains(t, raw, "session")
	require.NotContains(t, raw, "token")
	result, err := NewContextResult(p)
	require.NoError(t, err)
	_, err = json.Marshal(result)
	require.Error(t, err)
	_, err = json.Marshal(p)
	require.Error(t, err)
	config.Trust.Enabled = false
	_, err = NewContextHandler(config, contextReadFunc(func(context.Context, ContextEnvelope) (*ContextResult, error) { return nil, nil }))
	require.Error(t, err)
}
