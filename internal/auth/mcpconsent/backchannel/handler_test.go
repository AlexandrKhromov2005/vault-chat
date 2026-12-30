package backchannel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	testDNS    = "backchannel.example.test"
	testIssuer = "https://issuer.example.test"
	testPeer   = "spiffe://issuer.example.test/mcp-consent"
)

type testAuthority struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
}

func makeAuthority(t *testing.T, name string) testAuthority {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return testAuthority{cert, key}
}

func makeLeaf(t *testing.T, ca testAuthority, uri, dns string, usage x509.ExtKeyUsage, expired bool) (tls.Certificate, [32]byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	number, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: number, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, BasicConstraintsValid: true}
	if expired {
		template.NotAfter = time.Now().Add(-time.Minute)
	}
	if uri != "" {
		parsed, err := url.Parse(uri)
		require.NoError(t, err)
		template.URIs = []*url.URL{parsed}
	}
	if dns != "" {
		template.DNSNames = []string{dns}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, pub, ca.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key, Leaf: leaf}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
}

func rootsFor(authorities ...testAuthority) *x509.CertPool {
	roots := x509.NewCertPool()
	for _, ca := range authorities {
		roots.AddCert(ca.cert)
	}
	return roots
}

type admissionFunc func(context.Context, ProofEnvelope) error

func (f admissionFunc) Check(ctx context.Context, proof ProofEnvelope) error { return f(ctx, proof) }

type transportStand struct {
	server      *httptest.Server
	serverRoots *x509.CertPool
	policy      atomic.Pointer[Handler]
	connections atomic.Int32
	config      Config
}

func newTransportStand(t *testing.T, appRoots, listenerRoots *x509.CertPool, clientAuth tls.ClientAuthType, pins [][32]byte, admission ContextAdmission) *transportStand {
	t.Helper()
	serverCA := makeAuthority(t, "synthetic-server-ca")
	serverCert, _ := makeLeaf(t, serverCA, "", testDNS, x509.ExtKeyUsageServerAuth, false)
	s := &transportStand{serverRoots: rootsFor(serverCA)}
	s.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.policy.Load().ServeHTTP(w, r)
	}))
	_, port, err := net.SplitHostPort(s.server.Listener.Addr().String())
	require.NoError(t, err)
	s.config = Config{Enabled: true, Endpoint: "https://" + net.JoinHostPort(testDNS, port) + ProofPath,
		Issuer: testIssuer, PeerURI: testPeer, Roots: appRoots, ActiveClientSPKIPins: pins}
	h, err := NewHandler(s.config, admission)
	require.NoError(t, err)
	s.policy.Store(h)
	s.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.connections.Add(1)
		}
	}
	s.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: clientAuth, ClientCAs: listenerRoots}
	s.server.StartTLS()
	t.Cleanup(s.server.Close)
	return s
}

func (s *transportStand) client(t *testing.T, certs ...tls.Certificate) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: s.serverRoots, ServerName: testDNS, Certificates: certs},
		MaxIdleConnsPerHost: 1}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (s *transportStand) request(t *testing.T, method, path string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, s.server.URL+path, body)
	require.NoError(t, err)
	endpoint, err := url.Parse(s.config.Endpoint)
	require.NoError(t, err)
	req.Host = endpoint.Host
	req.Header.Set("Content-Type", "application/json")
	return req
}

func consumeResponse(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Empty(t, resp.Header.Get("Access-Control-Allow-Origin"))
	return string(body)
}

func fakeProof() (handle, assertion, body string) {
	handle = transactionPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	// Structurally compact EdDSA shape only, NOT a valid signed assertion.
	// This boundary must not itself regard it as cryptographic authorization.
	assertion = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"test","typ":"vault-mcp-consent+jwt"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"synthetic":"not-a-real-assertion"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 64))
	body = fmt.Sprintf(`{"transaction_handle":%q,"assertion":%q}`, handle, assertion)
	return
}

func TestBackchannelActualTLSExactTransportOnly(t *testing.T) {
	ca := makeAuthority(t, "synthetic-as-client-ca")
	cert, pin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	handle, assertion, body := fakeProof()
	var calls atomic.Int32
	var received ProofEnvelope
	s := newTransportStand(t, rootsFor(ca), rootsFor(ca), tls.RequireAndVerifyClientCert, [][32]byte{pin},
		admissionFunc(func(_ context.Context, proof ProofEnvelope) error {
			received = proof
			calls.Add(1)
			return nil
		}))
	resp, err := s.client(t, cert).Do(s.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
	require.NoError(t, err)
	require.Equal(t, http.StatusNotImplemented, resp.StatusCode)
	result := consumeResponse(t, resp)
	require.Equal(t, `{"error":"backchannel_not_activated"}`, result)
	require.EqualValues(t, 1, calls.Load())
	digest, ok := DigestTransaction(testIssuer, handle)
	require.True(t, ok)
	require.Equal(t, testIssuer, received.Issuer())
	require.Equal(t, pin, received.PeerSPKI())
	require.Equal(t, digest, received.TransactionDigest())
	require.Equal(t, assertion, received.Assertion())
	for _, formatted := range []string{fmt.Sprint(received), fmt.Sprintf("%+v", received), fmt.Sprintf("%#v", received)} {
		require.NotContains(t, formatted, assertion)
		require.NotContains(t, formatted, handle)
	}
	_, err = json.Marshal(received)
	require.ErrorIs(t, err, ErrDenied)
	require.NotContains(t, result, assertion)
	require.NotContains(t, result, handle)
	require.NotContains(t, result, "grant_id")
}

func TestBackchannelActualTLSRejectsWrongPeerAndUnverifiedTransport(t *testing.T) {
	ca, foreign := makeAuthority(t, "as-client-ca"), makeAuthority(t, "foreign-client-ca")
	good, goodPin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	wrongURI, wrongURIPin := makeLeaf(t, ca, "spiffe://issuer.example.test/other", "", x509.ExtKeyUsageClientAuth, false)
	wrongCA, wrongCAPin := makeLeaf(t, foreign, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	wrongPin, _ := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	wrongEKU, wrongEKUPin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageServerAuth, false)
	expired, expiredPin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, true)
	_, _, body := fakeProof()
	var calls atomic.Int32
	admission := admissionFunc(func(context.Context, ProofEnvelope) error { calls.Add(1); return nil })
	// Listener trust intentionally broader than application trust. Matching
	// pins alone do not accept a wrong verified identity or CA.
	pins := [][32]byte{goodPin, wrongURIPin, wrongCAPin, wrongEKUPin, expiredPin}
	s := newTransportStand(t, rootsFor(ca), rootsFor(ca, foreign), tls.RequireAndVerifyClientCert, pins, admission)
	for _, tc := range []struct {
		name string
		cert tls.Certificate
	}{
		{"wrong URI despite active pin", wrongURI},
		{"wrong CA despite listener verification and active pin", wrongCA},
		{"wrong pin", wrongPin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := s.client(t, tc.cert).Do(s.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
			require.NoError(t, err)
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			require.Equal(t, `{"error":"backchannel_denied"}`, consumeResponse(t, resp))
		})
	}
	for _, certs := range [][]tls.Certificate{nil, {wrongEKU}, {expired}} {
		resp, err := s.client(t, certs...).Do(s.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
		if resp != nil {
			resp.Body.Close()
		}
		require.Error(t, err) // real TLS handshake rejection
	}
	tls12 := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		RootCAs: s.serverRoots, ServerName: testDNS, Certificates: []tls.Certificate{good}}}
	defer tls12.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tls12, Timeout: 5 * time.Second}).Do(s.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
	if resp != nil {
		resp.Body.Close()
	}
	require.Error(t, err)
	unverified := newTransportStand(t, rootsFor(ca), rootsFor(ca), tls.RequireAnyClientCert, pins, admission)
	resp, err = unverified.client(t, good).Do(unverified.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	consumeResponse(t, resp)
	plain := httptest.NewServer(s.policy.Load())
	defer plain.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, plain.URL+ProofPath, strings.NewReader(body))
	require.NoError(t, err)
	endpoint, err := url.Parse(s.config.Endpoint)
	require.NoError(t, err)
	req.Host = endpoint.Host
	req.Header.Set("Content-Type", "application/json")
	resp, err = plain.Client().Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	consumeResponse(t, resp)
	require.Zero(t, calls.Load())
}

func TestBackchannelActualTLSPinRotationRechecksPooledPeer(t *testing.T) {
	ca := makeAuthority(t, "rotation-ca")
	oldCert, oldPin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	newCert, newPin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	_, _, body := fakeProof()
	var calls atomic.Int32
	admission := admissionFunc(func(context.Context, ProofEnvelope) error { calls.Add(1); return nil })
	pins := [][32]byte{oldPin}
	s := newTransportStand(t, rootsFor(ca), rootsFor(ca), tls.RequireAndVerifyClientCert, pins, admission)
	pins[0] = newPin // configured snapshot is defensive, not mutable caller data
	oldClient := s.client(t, oldCert)
	resp, err := oldClient.Do(s.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
	require.NoError(t, err)
	require.Equal(t, http.StatusNotImplemented, resp.StatusCode)
	consumeResponse(t, resp)
	previousConnections := s.connections.Load()
	updated := s.config
	updated.ActiveClientSPKIPins = [][32]byte{newPin}
	h, err := NewHandler(updated, admission)
	require.NoError(t, err)
	s.policy.Store(h)
	resp, err = oldClient.Do(s.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	consumeResponse(t, resp)
	require.Equal(t, previousConnections, s.connections.Load(), "same pooled TLS peer must be rechecked")
	resp, err = s.client(t, newCert).Do(s.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
	require.NoError(t, err)
	require.Equal(t, http.StatusNotImplemented, resp.StatusCode)
	consumeResponse(t, resp)
	require.EqualValues(t, 2, calls.Load())
}

func TestBackchannelActualTLSStrictEnvelopeAndHeaders(t *testing.T) {
	ca := makeAuthority(t, "request-validation-ca")
	cert, pin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	handle, assertion, body := fakeProof()
	var calls atomic.Int32
	s := newTransportStand(t, rootsFor(ca), rootsFor(ca), tls.RequireAndVerifyClientCert, [][32]byte{pin},
		admissionFunc(func(context.Context, ProofEnvelope) error { calls.Add(1); return nil }))
	client := s.client(t, cert)
	for _, tc := range []struct {
		name, method, path, body string
		mutate                   func(*http.Request)
		want                     int
	}{
		{"wrong route", http.MethodPost, ProofPath + "/", body, nil, http.StatusNotFound},
		{"query", http.MethodPost, ProofPath + "?x=1", body, nil, http.StatusNotFound},
		{"escaped path", http.MethodPost, "/internal/mcp/consent/%70roof", body, nil, http.StatusNotFound},
		{"wrong host", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Host = "other.example.test" }, http.StatusNotFound},
		{"get", http.MethodGet, ProofPath, body, nil, http.StatusMethodNotAllowed},
		{"origin", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Set("Origin", "https://issuer.example.test") }, http.StatusBadRequest},
		{"browser fetch", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }, http.StatusBadRequest},
		{"ordinary bearer", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") }, http.StatusBadRequest},
		{"cookie", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Set("Cookie", "synthetic=1") }, http.StatusBadRequest},
		{"forwarded identity", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Set("X-Forwarded-Client-Cert", "synthetic") }, http.StatusBadRequest},
		{"forwarded host", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Set("Forwarded", "host=backchannel.example.test") }, http.StatusBadRequest},
		{"compression", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusBadRequest},
		{"header bound", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Set("X-Synthetic", strings.Repeat("x", maxHeaderBytes)) }, http.StatusBadRequest},
		{"wrong content type", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		{"duplicate content type", http.MethodPost, ProofPath, body, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, http.StatusUnsupportedMediaType},
		{"duplicate envelope", http.MethodPost, ProofPath, fmt.Sprintf(`{"transaction_handle":%q,"assertion":%q,"assertion":%q}`, handle, assertion, assertion), nil, http.StatusBadRequest},
		{"unknown owner field", http.MethodPost, ProofPath, fmt.Sprintf(`{"transaction_handle":%q,"assertion":%q,"owner_id":"synthetic"}`, handle, assertion), nil, http.StatusBadRequest},
		{"case alias", http.MethodPost, ProofPath, fmt.Sprintf(`{"Transaction_handle":%q,"assertion":%q}`, handle, assertion), nil, http.StatusBadRequest},
		{"trailing object", http.MethodPost, ProofPath, body + "{}", nil, http.StatusBadRequest},
		{"short handle", http.MethodPost, ProofPath, strings.Replace(body, handle, transactionPrefix+"short", 1), nil, http.StatusBadRequest},
		{"padded handle", http.MethodPost, ProofPath, strings.Replace(body, handle, handle+"=", 1), nil, http.StatusBadRequest},
		{"malformed proof", http.MethodPost, ProofPath, strings.Replace(body, assertion, "x.y.z.extra", 1), nil, http.StatusBadRequest},
		{"null proof", http.MethodPost, ProofPath, fmt.Sprintf(`{"transaction_handle":%q,"assertion":null}`, handle), nil, http.StatusBadRequest},
		{"oversize known length", http.MethodPost, ProofPath, strings.Repeat("x", maxEnvelopeBytes+1), nil, http.StatusRequestEntityTooLarge},
		{"oversize streamed", http.MethodPost, ProofPath, strings.Repeat("x", maxEnvelopeBytes+1), func(r *http.Request) { r.ContentLength = -1; r.TransferEncoding = []string{"chunked"} }, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := s.request(t, tc.method, tc.path, strings.NewReader(tc.body))
			if tc.mutate != nil {
				tc.mutate(req)
			}
			resp, err := client.Do(req)
			require.NoError(t, err)
			require.Equal(t, tc.want, resp.StatusCode)
			result := consumeResponse(t, resp)
			require.NotContains(t, result, assertion)
			require.NotContains(t, result, handle)
		})
	}
	require.Zero(t, calls.Load())
	// Standard explicit UTF-8 is accepted, but still never authorizes or
	// returns a grant.
	req := s.request(t, http.MethodPost, ProofPath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotImplemented, resp.StatusCode)
	consumeResponse(t, resp)
	require.EqualValues(t, 1, calls.Load())
}

func TestBackchannelAdmissionFailureRedactionAndTimeout(t *testing.T) {
	ca := makeAuthority(t, "admission-ca")
	cert, pin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	_, _, body := fakeProof()
	for _, tc := range []struct {
		name  string
		check admissionFunc
		want  int
	}{
		{"denied", admissionFunc(func(context.Context, ProofEnvelope) error { return ErrDenied }), http.StatusForbidden},
		{"storage failure", admissionFunc(func(context.Context, ProofEnvelope) error { return errors.New("synthetic-secret-error") }), http.StatusServiceUnavailable},
		{"timeout", admissionFunc(func(ctx context.Context, _ ProofEnvelope) error { <-ctx.Done(); return ctx.Err() }), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTransportStand(t, rootsFor(ca), rootsFor(ca), tls.RequireAndVerifyClientCert, [][32]byte{pin}, tc.check)
			resp, err := s.client(t, cert).Do(s.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
			require.NoError(t, err)
			require.Equal(t, tc.want, resp.StatusCode)
			require.NotContains(t, consumeResponse(t, resp), "synthetic-secret-error")
		})
	}
}

func TestBackchannelAdmissionConcurrencyBound(t *testing.T) {
	ca := makeAuthority(t, "capacity-ca")
	cert, pin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	_, _, body := fakeProof()
	arrived := make(chan struct{}, maxInFlight)
	release := make(chan struct{})
	var calls atomic.Int32
	admission := admissionFunc(func(ctx context.Context, _ ProofEnvelope) error {
		calls.Add(1)
		arrived <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	s := newTransportStand(t, rootsFor(ca), rootsFor(ca), tls.RequireAndVerifyClientCert, [][32]byte{pin}, admission)
	client := s.client(t, cert)
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, maxInFlight)
	var once sync.Once
	defer once.Do(func() { close(release) })
	for range maxInFlight {
		req := s.request(t, http.MethodPost, ProofPath, strings.NewReader(body))
		go func() {
			resp, err := client.Do(req)
			done <- result{resp, err}
		}()
	}
	for range maxInFlight {
		select {
		case <-arrived:
		case <-time.After(2 * time.Second):
			t.Fatal("admission slots not reached")
		}
	}
	resp, err := client.Do(s.request(t, http.MethodPost, ProofPath, strings.NewReader(body)))
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	consumeResponse(t, resp)
	require.EqualValues(t, maxInFlight, calls.Load())
	// Release exactly the admitted callers, not the rejected ninth.
	once.Do(func() { close(release) })
	for range maxInFlight {
		select {
		case got := <-done:
			require.NoError(t, got.err)
			require.Equal(t, http.StatusNotImplemented, got.resp.StatusCode)
			consumeResponse(t, got.resp)
		case <-time.After(5 * time.Second):
			t.Fatal("admission did not complete")
		}
	}
}

func TestBackchannelConfigAndTransactionDigestFailClosed(t *testing.T) {
	ca := makeAuthority(t, "config-ca")
	_, pin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	valid := Config{Enabled: true, Endpoint: "https://backchannel.example.test" + ProofPath, Issuer: testIssuer, PeerURI: testPeer,
		Roots: rootsFor(ca), ActiveClientSPKIPins: [][32]byte{pin}}
	gate := admissionFunc(func(context.Context, ProofEnvelope) error { return nil })
	for _, change := range []func(*Config){
		func(c *Config) { c.Enabled = false },
		func(c *Config) { c.Roots = nil },
		func(c *Config) { c.ActiveClientSPKIPins = nil },
		func(c *Config) { c.ActiveClientSPKIPins = [][32]byte{{}} },
		func(c *Config) { c.ActiveClientSPKIPins = [][32]byte{pin, pin} },
		func(c *Config) { c.Endpoint = "http://backchannel.example.test" + ProofPath },
		func(c *Config) { c.Endpoint += "?x=1" },
		func(c *Config) { c.Endpoint = "https://*.example.test" + ProofPath },
		func(c *Config) { c.Endpoint = "https://user@backchannel.example.test" + ProofPath },
		func(c *Config) { c.PeerURI = "spiffe://issuer.example.test/*" },
		func(c *Config) { c.PeerURI += "/.." },
		func(c *Config) { c.Issuer = "https://issuer.example.test#bad" },
	} {
		c := valid
		change(&c)
		h, err := NewHandler(c, gate)
		require.ErrorIs(t, err, ErrUnavailable)
		require.Nil(t, h)
	}
	h, err := NewHandler(valid, nil)
	require.ErrorIs(t, err, ErrUnavailable)
	require.Nil(t, h)
	handle, _, _ := fakeProof()
	first, ok := DigestTransaction(testIssuer, handle)
	require.True(t, ok)
	second, ok := DigestTransaction("https://other.example.test", handle)
	require.True(t, ok)
	require.NotEqual(t, first, second)
	for _, invalid := range []string{"", handle + "=", transactionPrefix + strings.Repeat("A", 43), "other-" + handle} {
		_, ok = DigestTransaction(testIssuer, invalid)
		require.False(t, ok)
	}
}

func TestBackchannelActualTLSBodyReadDeadline(t *testing.T) {
	ca := makeAuthority(t, "body-deadline-ca")
	cert, pin := makeLeaf(t, ca, testPeer, "", x509.ExtKeyUsageClientAuth, false)
	var calls atomic.Int32
	s := newTransportStand(t, rootsFor(ca), rootsFor(ca), tls.RequireAndVerifyClientCert, [][32]byte{pin},
		admissionFunc(func(context.Context, ProofEnvelope) error { calls.Add(1); return nil }))
	conn, err := tls.Dial("tcp", s.server.Listener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: s.serverRoots, ServerName: testDNS, Certificates: []tls.Certificate{cert},
	})
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(6*time.Second)))
	endpoint, err := url.Parse(s.config.Endpoint)
	require.NoError(t, err)
	start := time.Now()
	// Deliberately incomplete request body from a real mutually authenticated
	// TLS connection. The handler's actual read deadline must bound it and
	// never reach the admission adapter.
	_, err = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", ProofPath, endpoint.Host)
	require.NoError(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Contains(t, []int{http.StatusBadRequest, http.StatusRequestTimeout}, response.StatusCode)
	require.Less(t, time.Since(start), 5*time.Second)
	require.Zero(t, calls.Load())
}
