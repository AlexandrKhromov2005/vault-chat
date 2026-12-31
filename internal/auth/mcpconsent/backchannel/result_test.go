package backchannel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type resultReadFunc func(context.Context, ResultEnvelope) (*Result, error)

func (f resultReadFunc) ReadResult(ctx context.Context, e ResultEnvelope) (*Result, error) {
	return f(ctx, e)
}

func syntheticResultPayload(now time.Time) ResultPayload {
	// Preserve microsecond precision through the UTC wire conversion.
	local := time.FixedZone("synthetic-offset", 3*60*60)
	return ResultPayload{TransactionID: "11111111-1111-4111-8111-111111111111", GrantID: "22222222-2222-4222-8222-222222222222", AgentID: "33333333-3333-4333-8333-333333333333", GrantVersion: 1, Scope: "mcp:read", GrantCreatedAt: now.Add(-time.Minute).In(local), GrantExpiresAt: now.Add(time.Hour).In(local), ObservedAt: now.Add(-time.Second).In(local), ValidUntil: now.Add(5 * time.Second).In(local)}
}

func TestASResultObservationShapeAndExpiry(t *testing.T) {
	e := ResultEnvelope{issuer: testIssuer, resource: "https://mcp.example.test/mcp", peerPin: [32]byte{1}, transaction: [32]byte{2}, verified: true}
	now := time.Now().Truncate(time.Microsecond)
	p := syntheticResultPayload(now)
	_, err := NewResult(ResultEnvelope{}, p)
	require.ErrorIs(t, err, ErrDenied)
	for _, v := range []struct {
		name string
		edit func(*ResultPayload)
	}{
		{"foreign scope", func(p *ResultPayload) { p.Scope = "mcp:send" }},
		{"renewal", func(p *ResultPayload) { p.GrantVersion = 2 }},
		{"invalid transaction", func(p *ResultPayload) { p.TransactionID = "invalid" }},
		{"noncanonical grant", func(p *ResultPayload) { p.GrantID = "{22222222-2222-4222-8222-222222222222}" }},
		{"nil agent", func(p *ResultPayload) { p.AgentID = "00000000-0000-0000-0000-000000000000" }},
		{"future observation", func(p *ResultPayload) { p.ObservedAt = now.Add(time.Second) }},
		{"expired observation", func(p *ResultPayload) { p.ValidUntil = now.Add(-time.Second) }},
		{"long observation", func(p *ResultPayload) { p.ValidUntil = p.ObservedAt.Add(10*time.Second + time.Microsecond) }},
		{"before commit", func(p *ResultPayload) { p.GrantCreatedAt = p.ObservedAt.Add(time.Microsecond) }},
		{"after grant expiry", func(p *ResultPayload) { p.GrantExpiresAt = p.ValidUntil.Add(-time.Microsecond) }},
		{"nonstored precision", func(p *ResultPayload) { p.ObservedAt = p.ObservedAt.Add(time.Nanosecond) }},
	} {
		t.Run(v.name, func(t *testing.T) {
			bad := p
			v.edit(&bad)
			_, err := NewResult(e, bad)
			require.ErrorIs(t, err, ErrUnavailable)
		})
	}
	result, err := NewResult(e, p)
	require.NoError(t, err)
	require.Equal(t, e, result.envelope)
	require.True(t, result.payload.ObservedAt.Equal(p.ObservedAt))
	require.Equal(t, time.UTC, result.payload.ObservedAt.Location())
	require.NotContains(t, fmt.Sprintf("%+v", result), p.GrantID)
	for _, value := range []any{e, p, result} {
		_, err := json.Marshal(value)
		require.Error(t, err)
	}
}

func TestASResultDistinctVerifiedTLSBoundary(t *testing.T) {
	ca := makeAuthority(t, "synthetic-result-ca")
	cert, pin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	wrong, _ := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	serverCA := makeAuthority(t, "synthetic-result-server")
	serverCert, _ := makeLeaf(t, serverCA, "", testDNS, x509.ExtKeyUsageServerAuth, false)
	s := httptest.NewUnstartedServer(nil)
	defer s.Close()
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	require.NoError(t, err)
	resource := "https://mcp.example.test/mcp"
	config := ResultConfig{Trust: Config{Enabled: true, Endpoint: "https://" + net.JoinHostPort(testDNS, port) + ResultPath, Issuer: testIssuer, PeerURI: testPeer, Roots: rootsFor(ca), ActiveClientSPKIPins: [][32]byte{pin}}, Resource: resource}
	handle := transactionPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("q", 32)))
	digest, ok := DigestTransaction(testIssuer, handle)
	require.True(t, ok)
	var calls, mode atomic.Int32
	h, err := NewResultHandler(config, resultReadFunc(func(ctx context.Context, e ResultEnvelope) (*Result, error) {
		calls.Add(1)
		require.True(t, e.Verified())
		require.Equal(t, digest, e.TransactionDigest())
		require.Equal(t, testIssuer, e.Issuer())
		require.Equal(t, resource, e.Resource())
		require.Equal(t, pin, e.peerPin)
		deadline, hasDeadline := ctx.Deadline()
		require.True(t, hasDeadline)
		require.LessOrEqual(t, time.Until(deadline), admissionTimeout)
		p := syntheticResultPayload(time.Now().Truncate(time.Microsecond))
		switch mode.Load() {
		case 1:
			return nil, ErrDenied
		case 2:
			return nil, errors.New("synthetic private database detail")
		case 3:
			e.transaction = [32]byte{7}
		case 4:
			e.resource = "https://foreign.example.test/mcp"
		case 5:
			e.issuer = "https://foreign.example.test"
		case 6:
			e.peerPin = [32]byte{8}
		case 7:
			result, err := NewResult(e, p)
			require.NoError(t, err)
			result.payload.ValidUntil = time.Now().Truncate(time.Microsecond).Add(-time.Second)
			return result, nil
		case 8:
			return nil, nil
		case 9:
			result, err := NewResult(e, p)
			require.NoError(t, err)
			result.payload.GrantVersion = 2
			return result, nil
		}
		return NewResult(e, p)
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
		require.NotContains(t, string(raw), handle)
		return string(raw)
	}
	body := `{"transaction_handle":"` + handle + `"}`
	plain := httptest.NewRequest(http.MethodPost, ResultPath, strings.NewReader(body))
	plain.Host = net.JoinHostPort(testDNS, port)
	plain.Header.Set("Content-Type", "application/json")
	plain.TLS = nil
	w := httptest.NewRecorder()
	h.ServeHTTP(w, plain)
	require.Equal(t, http.StatusUnauthorized, w.Code)
	post(wrong, body, ResultPath, nil, 401)
	for _, path := range []string{ProofPath, ContextPath, StartPath, ResultPath + "?q=1"} {
		post(cert, body, path, nil, 404)
	}
	post(cert, body, ResultPath, func(r *http.Request) { r.Host = "wrong.example.test" }, 404)
	post(cert, body, ResultPath, func(r *http.Request) { r.Method = http.MethodGet }, 405)
	for _, header := range []string{"Origin", "Authorization", "Cookie", "X-Forwarded-For", "Sec-Fetch-Site"} {
		post(cert, body, ResultPath, func(r *http.Request) { r.Header.Set(header, "synthetic") }, 400)
	}
	post(cert, body, ResultPath, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415)
	for _, malformed := range []string{body + `{}`, `{"transaction_handle":"invalid"}`, `{"transaction_handle":"` + handle + `","resource":"foreign"}`, `{"transaction_handle":"` + handle + `","transaction_handle":"` + handle + `"}`} {
		post(cert, malformed, ResultPath, nil, 400)
	}
	post(cert, strings.Repeat("x", maxResultBytes+1), ResultPath, nil, 413)
	post(cert, strings.Repeat("x", maxResultBytes+1), ResultPath, func(r *http.Request) { r.ContentLength = -1; r.TransferEncoding = []string{"chunked"} }, 413)
	require.Zero(t, calls.Load())
	for range 2 {
		raw := post(cert, body, ResultPath, nil, 200)
		var out map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &out))
		require.Len(t, out, 9)
		require.Equal(t, "11111111-1111-4111-8111-111111111111", out["transaction_id"])
		require.Equal(t, "22222222-2222-4222-8222-222222222222", out["grant_id"])
		require.Equal(t, "33333333-3333-4333-8333-333333333333", out["agent_id"])
		require.Equal(t, float64(1), out["grant_version"])
		require.Equal(t, "mcp:read", out["scope"])
		for _, field := range []string{"grant_created_at", "grant_expires_at", "observed_at", "valid_until"} {
			require.True(t, strings.HasSuffix(out[field].(string), "Z"))
			_, err := time.Parse(time.RFC3339Nano, out[field].(string))
			require.NoError(t, err)
		}
		for _, forbidden := range []string{"token", "password", "nonce", "replay", "subject", "owner_id", "session", "resource", "issuer", "synthetic private"} {
			require.NotContains(t, raw, forbidden)
		}
	}
	mode.Store(1)
	post(cert, body, ResultPath, nil, 403)
	for modeValue := int32(2); modeValue <= 9; modeValue++ {
		mode.Store(modeValue)
		raw := post(cert, body, ResultPath, nil, 503)
		require.Equal(t, `{"error":"backchannel_unavailable"}`, raw)
	}
	require.EqualValues(t, 11, calls.Load())
	reader := resultReadFunc(func(context.Context, ResultEnvelope) (*Result, error) { return nil, nil })
	for _, edit := range []func(*ResultConfig){
		func(c *ResultConfig) {
			c.Trust.Endpoint = strings.ReplaceAll(c.Trust.Endpoint, ResultPath, ContextPath)
		},
		func(c *ResultConfig) { c.Resource = "http://mcp.example.test/mcp" },
		func(c *ResultConfig) { c.Resource = "https://mcp.example.test/other" },
		func(c *ResultConfig) { c.Resource += "?x=1" },
	} {
		bad := config
		edit(&bad)
		_, err := NewResultHandler(bad, reader)
		require.ErrorIs(t, err, ErrUnavailable)
	}
	config.Trust.Enabled = false
	_, err = NewResultHandler(config, resultReadFunc(func(context.Context, ResultEnvelope) (*Result, error) { return nil, nil }))
	require.ErrorIs(t, err, ErrUnavailable)
}
