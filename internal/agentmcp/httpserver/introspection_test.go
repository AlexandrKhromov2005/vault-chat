package httpserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
)

const (
	introspectionTestResource = "https://mcp.example.test/mcp"
	introspectionTestGrant    = "11111111-1111-4111-8111-111111111111"
	introspectionTestAgent    = "22222222-2222-4222-8222-222222222222"
)

func introspectionClaimsData(issuer string, now time.Time) map[string]any {
	return map[string]any{"active": true, "iss": issuer, "sub": "synthetic-user", "client_id": "synthetic-client",
		introspectionGrantClaim: introspectionTestGrant, introspectionAgentClaim: introspectionTestAgent, "jti": "synthetic-token-id", "aud": []string{introspectionTestResource}, "scope": ReadScope,
		"token_type": "Bearer", "exp": now.Add(2 * time.Minute).Unix(), "iat": now.Add(-time.Second).Unix()}
}

func TestIntrospectionStrictClaims(t *testing.T) {
	now := time.Now()
	issuer := "https://issuer.example.test"
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"inactive", func(m map[string]any) { m["active"] = false }},
		{"other issuer", func(m map[string]any) { m["iss"] = "https://other.example.test" }},
		{"other audience", func(m map[string]any) { m["aud"] = "https://other.example.test/mcp" }},
		{"multiple audiences", func(m map[string]any) { m["aud"] = []string{introspectionTestResource, "other"} }},
		{"resource conflict", func(m map[string]any) { m["resource"] = "https://other.example.test/mcp" }},
		{"missing subject", func(m map[string]any) { delete(m, "sub") }},
		{"missing client", func(m map[string]any) { delete(m, "client_id") }},
		{"no grant binding", func(m map[string]any) { delete(m, introspectionGrantClaim) }},
		{"zero grant", func(m map[string]any) { m[introspectionGrantClaim] = "00000000-0000-0000-0000-000000000000" }},
		{"bad grant", func(m map[string]any) { m[introspectionGrantClaim] = "*" }},
		{"no agent binding", func(m map[string]any) { delete(m, introspectionAgentClaim) }},
		{"zero agent", func(m map[string]any) { m[introspectionAgentClaim] = "00000000-0000-0000-0000-000000000000" }},
		{"bad agent", func(m map[string]any) { m[introspectionAgentClaim] = "*" }},
		{"ambiguous agent representation", func(m map[string]any) {
			m[introspectionAgentClaim] = strings.ReplaceAll(introspectionTestAgent, "-", "")
		}},
		{"null agent", func(m map[string]any) { m[introspectionAgentClaim] = nil }},
		{"missing issue time", func(m map[string]any) { delete(m, "iat") }},
		{"no token id", func(m map[string]any) { delete(m, "jti") }},
		{"other scope", func(m map[string]any) { m["scope"] = "mcp:send" }},
		{"extra scope", func(m map[string]any) { m["scope"] = "mcp:read mcp:send" }},
		{"refresh", func(m map[string]any) { m["token_type"] = "Refresh" }},
		{"expired", func(m map[string]any) { m["exp"] = now.Add(-time.Second).Unix() }},
		{"too long", func(m map[string]any) { m["exp"] = now.Add(10 * time.Minute).Unix() }},
		{"future issue", func(m map[string]any) { m["iat"] = now.Add(time.Minute).Unix() }},
		{"future nbf", func(m map[string]any) { m["nbf"] = now.Add(time.Minute).Unix() }},
		{"bound proof missing", func(m map[string]any) { m["cnf"] = map[string]string{"jkt": "synthetic"} }},
		{"null claim", func(m map[string]any) { m["active"] = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := introspectionClaimsData(issuer, now)
			tc.mutate(m)
			b, _ := json.Marshal(m)
			if _, err := parseIntrospectionClaims(b, issuer, introspectionTestResource, now); !errors.Is(err, errIntrospectionDenied) {
				t.Fatalf("invalid claims accepted: %v", err)
			}
		})
	}
	base, _ := json.Marshal(introspectionClaimsData(issuer, now))
	claims, err := parseIntrospectionClaims(base, issuer, introspectionTestResource, now)
	if err != nil || claims.GrantID != introspectionTestGrant || claims.AgentID != introspectionTestAgent || !claims.IssuedAt.Equal(time.Unix(now.Add(-time.Second).Unix(), 0)) || claims.Audience != introspectionTestResource || claims.Resource != introspectionTestResource || claims.Principal.Subject != "synthetic-user" {
		t.Fatalf("valid claims rejected: %#v %v", claims, err)
	}
	for _, bad := range []string{string(base[:len(base)-1]) + `,"active":true}`, string(base[:len(base)-1]) + `,"` + introspectionAgentClaim + `":"` + introspectionTestAgent + `"}`, string(base) + `{}`, `[]`, `{"active":true`, `{"active":true,"active":false}`} {
		if _, err := parseIntrospectionClaims([]byte(bad), issuer, introspectionTestResource, now); err == nil {
			t.Fatal("malformed/duplicate accepted")
		}
	}
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
	pool *x509.CertPool
}

func makeCA(t *testing.T) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return testCA{cert, key, der, pool}
}

func (ca testCA) leaf(t *testing.T, name string, serial int64, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}
}

func TestIntrospectionMTLSRevocationAndRotation(t *testing.T) {
	ca := makeCA(t)
	serverCert := ca.leaf(t, "synthetic AS", 2, x509.ExtKeyUsageServerAuth)
	old := ca.leaf(t, "old-client", 3, x509.ExtKeyUsageClientAuth)
	next := ca.leaf(t, "new-client", 4, x509.ExtKeyUsageClientAuth)
	var current atomic.Pointer[tls.Certificate]
	current.Store(&old)
	var active, oldRevoked, redirect, oversized, foreignAgent, preGrant atomic.Bool
	active.Store(true)
	var requests, redirected atomic.Int32
	server := httptest.NewUnstartedServer(nil)
	issuer := "https://" + server.Listener.Addr().String()
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 && len(state.PeerCertificates) != 2 {
				return errors.New("synthetic reject")
			}
			if oldRevoked.Load() && state.PeerCertificates[0].Subject.CommonName == "old-client" {
				return errors.New("synthetic revoked")
			}
			return nil
		}}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			redirected.Add(1)
			return
		}
		requests.Add(1)
		if r.URL.Path != "/introspect" || r.Method != http.MethodPost || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.ParseForm() != nil || r.PostForm.Get("client_id") != "synthetic-resource-client" || r.PostForm.Get("token") != "synthetic-token" || r.PostForm.Get("token_type_hint") != "access_token" {
			w.WriteHeader(401)
			return
		}
		if redirect.Load() {
			w.Header().Set("Location", issuer+"/redirected")
			w.WriteHeader(307)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if oversized.Load() {
			_, _ = w.Write([]byte(strings.Repeat("x", maxIntrospectionResponse+1)))
			return
		}
		m := introspectionClaimsData(issuer, time.Now())
		m["active"] = active.Load()
		if foreignAgent.Load() {
			m[introspectionAgentClaim] = otherAgent
		}
		if preGrant.Load() {
			m["iat"] = time.Now().Add(-2 * time.Minute).Unix()
		}
		_ = json.NewEncoder(w).Encode(m)
	})
	server.StartTLS()
	defer server.Close()
	config := IntrospectionConfig{Enabled: true, Issuer: issuer, ResourceURL: introspectionTestResource, Endpoint: issuer + "/introspect", IntrospectionClientID: "synthetic-resource-client", Roots: ca.pool, Certificate: func(context.Context) (tls.Certificate, error) { return *current.Load(), nil }}
	v, err := NewIntrospectionVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if claims, err := v.Verify(ctx, "synthetic-token"); err != nil || claims.GrantID != introspectionTestGrant || claims.AgentID != introspectionTestAgent || claims.IssuedAt.IsZero() {
		t.Fatalf("initial verify: %v", err)
	}
	active.Store(false)
	if _, err := v.Verify(ctx, "synthetic-token"); !errors.Is(err, errIntrospectionDenied) {
		t.Fatalf("revoked token accepted: %v", err)
	}
	active.Store(true)
	oldRevoked.Store(true)
	if _, err := v.Verify(ctx, "synthetic-token"); !errors.Is(err, errIntrospectionUnavailable) {
		t.Fatalf("revoked cert reused: %v", err)
	}
	current.Store(&next)
	if _, err := v.Verify(ctx, "synthetic-token"); err != nil {
		t.Fatalf("rotated cert failed: %v", err)
	}
	redirect.Store(true)
	if _, err := v.Verify(ctx, "synthetic-token"); !errors.Is(err, errIntrospectionUnavailable) {
		t.Fatalf("redirect accepted: %v", err)
	}
	redirect.Store(false)
	oversized.Store(true)
	if _, err := v.Verify(ctx, "synthetic-token"); !errors.Is(err, errIntrospectionUnavailable) {
		t.Fatalf("oversized response accepted: %v", err)
	}
	if redirected.Load() != 0 || requests.Load() != 5 {
		t.Fatalf("requests/redirected %d/%d", requests.Load(), redirected.Load())
	}
	wrongRoots := makeCA(t).pool
	config.Roots = wrongRoots
	other, err := NewIntrospectionVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Verify(ctx, "synthetic-token"); !errors.Is(err, errIntrospectionUnavailable) {
		t.Fatal("untrusted AS accepted")
	}

	// Model the Auth-only typed admission RPC with real TLS AS verification.
	// The HTTP handler has no verifier or grant-store injection; the RPC test
	// double plays Auth. The actual Auth resolver+PG is covered in integration.
	oversized.Store(false)
	f := newFixture(introspectionTestResource)
	f.config.Issuer = issuer
	f.claims.Principal.Issuer = issuer
	f.grant.Binding.Principal = f.claims.Principal
	f.chat.admit = func(ctx context.Context, bearer string) (*authv1.ResolveReadGrantResponse, error) {
		claims, err := v.Verify(ctx, bearer)
		if err != nil || !validGrant(f.grant, claims, time.Now()) {
			return nil, status.Error(codes.PermissionDenied, "synthetic denied")
		}
		return admissionResponse(claims, f.grant), nil
	}
	handler, err := newHandler(f.config, f.bridge)
	if err != nil {
		t.Fatal(err)
	}
	r := rawRequest(listRooms)
	r.Header.Set("Authorization", "Bearer synthetic-token")
	first := rawResponse(handler, r)
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), allowedRoom) {
		t.Fatalf("verified route failed: %d %s", first.Code, first.Body.String())
	}
	active.Store(false)
	r = rawRequest(listRooms)
	r.Header.Set("Authorization", "Bearer synthetic-token")
	denied := rawResponse(handler, r)
	if denied.Code != http.StatusUnauthorized || strings.Contains(denied.Body.String(), "synthetic-token") || f.chat.issues.Load() != 1 {
		t.Fatalf("revoked credential reached route: %d %s", denied.Code, denied.Body.String())
	}
	active.Store(true)
	for _, flag := range []*atomic.Bool{&foreignAgent, &preGrant} {
		flag.Store(true)
		r = rawRequest(listRooms)
		r.Header.Set("Authorization", "Bearer synthetic-token")
		denied = rawResponse(handler, r)
		if denied.Code != http.StatusUnauthorized || f.chat.issues.Load() != 1 || f.chat.reads.Load() != 1 {
			t.Fatalf("foreign agent or pre-grant token reached backend: %d %s", denied.Code, denied.Body.String())
		}
		flag.Store(false)
	}
}

func TestIntrospectionConfigFailsClosed(t *testing.T) {
	if _, err := NewIntrospectionVerifier(IntrospectionConfig{}); err == nil {
		t.Fatal("disabled config accepted")
	}
	if _, err := NewIntrospectionVerifier(IntrospectionConfig{Enabled: true, ResourceURL: introspectionTestResource}); err == nil {
		t.Fatal("missing trust accepted")
	}
}

// A trusted AS certificate alone is not sufficient: the server must request
// and receive a client certificate before the bearer token is transmitted.
func TestIntrospectionRejectsASWithoutClientCertificateRequest(t *testing.T) {
	ca := makeCA(t)
	serverCert := ca.leaf(t, "synthetic AS", 2, x509.ExtKeyUsageServerAuth)
	clientCert := ca.leaf(t, "synthetic client", 3, x509.ExtKeyUsageClientAuth)
	var received atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}}
	issuer := "https://" + server.Listener.Addr().String()
	server.StartTLS()
	defer server.Close()
	verifier, err := NewIntrospectionVerifier(IntrospectionConfig{Enabled: true, Issuer: issuer, ResourceURL: introspectionTestResource,
		Endpoint: issuer + "/introspect", IntrospectionClientID: "synthetic-resource-client", Roots: ca.pool,
		Certificate: func(context.Context) (tls.Certificate, error) { return clientCert, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(context.Background(), "synthetic-token"); !errors.Is(err, errIntrospectionUnavailable) {
		t.Fatalf("AS without client certificate request accepted: %v", err)
	}
	if received.Load() != 0 {
		t.Fatal("bearer sent to AS without client certificate request")
	}
}
