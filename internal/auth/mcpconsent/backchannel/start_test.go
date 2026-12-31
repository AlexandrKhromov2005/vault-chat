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

type startFunc func(context.Context, StartEnvelope) (*StartResult, error)

func (f startFunc) Start(ctx context.Context, e StartEnvelope) (*StartResult, error) {
	return f(ctx, e)
}

func TestASStartDistinctVerifiedTLSBoundary(t *testing.T) {
	ca := makeAuthority(t, "synthetic-start-ca")
	cert, pin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	wrong, _ := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	serverCA := makeAuthority(t, "synthetic-start-server-ca")
	serverCert, _ := makeLeaf(t, serverCA, "", testDNS, x509.ExtKeyUsageServerAuth, false)
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	endpoint := "https://" + net.JoinHostPort(testDNS, port) + StartPath
	resource := "https://mcp.example.test/mcp"
	var calls int
	handle := transactionPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	id := "11111111-1111-4111-8111-111111111111"
	config := StartConfig{Trust: Config{Enabled: true, Endpoint: endpoint, Issuer: testIssuer, PeerURI: testPeer, Roots: rootsFor(ca), ActiveClientSPKIPins: [][32]byte{pin}}, Resource: resource}
	h, err := NewStartHandler(config, startFunc(func(_ context.Context, e StartEnvelope) (*StartResult, error) {
		calls++
		require.True(t, e.Verified())
		require.Equal(t, testIssuer, e.Issuer())
		require.Equal(t, "synthetic-subject", e.Subject())
		require.Equal(t, "synthetic-client", e.ClientID())
		require.Equal(t, resource, e.Resource())
		_, err := json.Marshal(e)
		require.Error(t, err)
		return NewStartResult(testIssuer, id, handle, time.Now().Add(time.Minute))
	}))
	require.NoError(t, err)
	server.Config.Handler = h
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: rootsFor(ca)}
	server.StartTLS()
	post := func(c tls.Certificate, body string, edit func(*http.Request), expected int) string {
		t.Helper()
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: rootsFor(serverCA), ServerName: testDNS, Certificates: []tls.Certificate{c}}}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+StartPath, strings.NewReader(body))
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
		require.Empty(t, resp.Header.Get("Access-Control-Allow-Origin"))
		return string(raw)
	}
	body := `{"subject":"synthetic-subject","client_id":"synthetic-client","resource":"https://mcp.example.test/mcp","scope":"mcp:read"}`
	post(wrong, body, nil, 401)
	post(cert, body, func(r *http.Request) { r.Header.Set("Origin", "https://browser.example.test") }, 400)
	post(cert, strings.TrimSuffix(body, "}")+`,"owner_id":"forged"}`, nil, 400)
	post(cert, strings.Replace(body, `"scope":`, `"scope":"mcp:read","scope":`, 1), nil, 400)
	post(cert, strings.Replace(body, "mcp.example.test", "foreign.example.test", 1), nil, 400)
	post(cert, strings.Replace(body, "mcp:read", "mcp:send", 1), nil, 400)
	post(cert, `{"transaction_handle":"fake","assertion":"fake"}`, nil, 400)
	require.Zero(t, calls)
	raw := post(cert, body, nil, 201)
	require.Equal(t, 1, calls)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	require.Len(t, out, 3)
	require.Equal(t, id, out["transaction_id"])
	require.Equal(t, handle, out["transaction_handle"])
	require.NotContains(t, raw, "owner_id")
	require.NotContains(t, raw, "nonce")
	config.Trust.Enabled = false
	_, err = NewStartHandler(config, startFunc(func(context.Context, StartEnvelope) (*StartResult, error) { return nil, nil }))
	require.Error(t, err)
}
