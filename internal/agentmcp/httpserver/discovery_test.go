package httpserver

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/stretchr/testify/require"
)

// discoveryOnlyTransport limits SDK discovery to one exact synthetic HTTPS
// URL and method. It cannot attach credentials, follow URLs to other hosts,
// or make authorization/token/client-registration requests.
type discoveryOnlyTransport struct {
	base     http.RoundTripper
	url      string
	requests atomic.Int32
}

func (d *discoveryOnlyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL.String() != d.url || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		return nil, errors.New("synthetic discovery endpoint mismatch")
	}
	d.requests.Add(1)
	return d.base.RoundTrip(r)
}

func TestOfficialSDKProtectedResourceDiscoverySyntheticTLS(t *testing.T) {
	ctx := t.Context()
	// The synthetic issuer serves only RFC 8414 metadata. It has no
	// authorization, token, registration, introspection or other handlers.
	// Endpoint fields describe the fixture profile only, not actual issuance.
	as := httptest.NewUnstartedServer(nil)
	defer as.Close()
	trustedIssuer := "https://" + as.Listener.Addr().String() + "/synthetic"
	asMetadataURL := "https://" + as.Listener.Addr().String() + "/.well-known/oauth-authorization-server/synthetic"
	var asHits, unexpectedASHits atomic.Int32
	as.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Method != http.MethodGet || r.URL.Path != "/.well-known/oauth-authorization-server/synthetic" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			unexpectedASHits.Add(1)
			http.NotFound(w, r)
			return
		}
		asHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oauthex.AuthServerMeta{Issuer: trustedIssuer, AuthorizationEndpoint: trustedIssuer + "/authorize", TokenEndpoint: trustedIssuer + "/token", JWKSURI: trustedIssuer + "/jwks", ResponseTypesSupported: []string{"code"}, GrantTypesSupported: []string{"authorization_code"}, CodeChallengeMethodsSupported: []string{"S256"}, ScopesSupported: []string{ReadScope}})
	})
	as.StartTLS()
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	f := newFixture("https://" + server.Listener.Addr().String() + "/mcp")
	f.config.Issuer = trustedIssuer
	f.config.ProtectedResourceDiscovery = true
	f.claims.Principal.Issuer = trustedIssuer
	f.grant.Binding.Principal.Issuer = trustedIssuer
	h := f.newHandler(t)
	server.Config.Handler = h
	server.StartTLS()

	// Standard client first receives the challenge during anonymous initialize.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.config.ResourceURL, strings.NewReader(initialize))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := server.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	challenges, err := oauthex.ParseWWWAuthenticate(resp.Header.Values("WWW-Authenticate"))
	require.NoError(t, err)
	require.Len(t, challenges, 1)
	require.Equal(t, "bearer", challenges[0].Scheme)
	metadataURL := server.URL + protectedResourceMetadataPath
	require.Equal(t, metadataURL, challenges[0].Params["resource_metadata"])
	require.Equal(t, ReadScope, challenges[0].Params["scope"])
	require.Zero(t, f.chat.admissions.Load())
	require.Zero(t, f.chat.issues.Load())
	require.Zero(t, f.chat.reads.Load())

	rc := *server.Client()
	rt := &discoveryOnlyTransport{base: rc.Transport, url: metadataURL}
	rc.Transport = rt
	rc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	meta, err := oauthex.GetProtectedResourceMetadata(ctx, challenges[0].Params["resource_metadata"], f.config.ResourceURL, &rc)
	require.NoError(t, err)
	require.Equal(t, f.config.ResourceURL, meta.Resource)
	require.Equal(t, []string{trustedIssuer}, meta.AuthorizationServers)
	require.Equal(t, []string{ReadScope}, meta.ScopesSupported)
	require.Equal(t, []string{"header"}, meta.BearerMethodsSupported)
	require.Empty(t, meta.JWKSURI)
	require.Empty(t, meta.ResourceDocumentation)
	_, err = oauthex.GetProtectedResourceMetadata(ctx, metadataURL, server.URL+"/foreign", &rc)
	require.Error(t, err, "SDK must reject a mismatched resource")
	require.EqualValues(t, 2, rt.requests.Load())

	ac := *as.Client()
	at := &discoveryOnlyTransport{base: ac.Transport, url: asMetadataURL}
	ac.Transport = at
	ac.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	issuerMetadata, err := mcpauth.GetAuthServerMetadata(ctx, meta.AuthorizationServers[0], &ac)
	require.NoError(t, err)
	require.NotNil(t, issuerMetadata)
	require.Equal(t, trustedIssuer, issuerMetadata.Issuer)
	require.Equal(t, []string{"S256"}, issuerMetadata.CodeChallengeMethodsSupported)
	require.Equal(t, []string{ReadScope}, issuerMetadata.ScopesSupported)
	require.Empty(t, issuerMetadata.RegistrationEndpoint)
	_, err = oauthex.GetAuthServerMeta(ctx, asMetadataURL, trustedIssuer+"/foreign", &ac)
	require.Error(t, err, "SDK must reject a mismatched issuer")
	require.EqualValues(t, 2, at.requests.Load())
	require.EqualValues(t, 2, asHits.Load())
	require.Zero(t, unexpectedASHits.Load())
	require.Zero(t, f.chat.admissions.Load())
	require.Zero(t, f.chat.issues.Load())
	require.Zero(t, f.chat.reads.Load())

	// Discovery changes no resource authorization. A rejected token still
	// receives the same non-identifying challenge and never mints a cap.
	bad, err := http.NewRequestWithContext(ctx, http.MethodPost, f.config.ResourceURL, strings.NewReader(initialize))
	require.NoError(t, err)
	bad.Header.Set("Content-Type", "application/json")
	bad.Header.Set("Authorization", "Bearer synthetic-invalid")
	badResp, err := server.Client().Do(bad)
	require.NoError(t, err)
	defer badResp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, badResp.StatusCode)
	require.Equal(t, resp.Header.Get("WWW-Authenticate"), badResp.Header.Get("WWW-Authenticate"))
	require.EqualValues(t, 1, f.chat.admissions.Load())
	require.Zero(t, f.chat.issues.Load())
	require.Zero(t, f.chat.reads.Load())
}

func TestProtectedResourceDiscoveryDefaultOffAndBoundary(t *testing.T) {
	f := newFixture(resource)
	disabled := f.newHandler(t)
	anonymous := rawRequest(initialize)
	anonymous.Header.Del("Authorization")
	w := rawResponse(disabled, anonymous)
	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Equal(t, "Bearer", w.Header().Get("WWW-Authenticate"))
	metadataURL := "https://mcp.example.test" + protectedResourceMetadataPath
	w = rawResponse(disabled, httptest.NewRequest(http.MethodGet, metadataURL, nil))
	require.Equal(t, http.StatusForbidden, w.Code)
	f.config.ProtectedResourceDiscovery = true
	enabled := f.newHandler(t)
	for _, tc := range []struct {
		name, method, target string
		edit                 func(*http.Request)
		status               int
	}{
		{"wrong host", http.MethodGet, "https://foreign.example.test" + protectedResourceMetadataPath, nil, 403},
		{"plain", http.MethodGet, "http://mcp.example.test" + protectedResourceMetadataPath, nil, 403},
		{"root metadata not advertised", http.MethodGet, "https://mcp.example.test/.well-known/oauth-protected-resource", nil, 403},
		{"authorization server endpoint absent", http.MethodGet, "https://mcp.example.test/.well-known/oauth-authorization-server", nil, 403},
		{"no authorization endpoint", http.MethodGet, "https://mcp.example.test/authorize", nil, 403},
		{"no token endpoint", http.MethodPost, "https://mcp.example.test/token", nil, 403},
		{"query", http.MethodGet, metadataURL + "?resource=other", nil, 403},
		{"foreign origin", http.MethodGet, metadataURL, func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") }, 403},
		{"duplicate origin", http.MethodGet, metadataURL, func(r *http.Request) {
			r.Header.Add("Origin", "https://client.example.test")
			r.Header.Add("Origin", "https://client.example.test")
		}, 403},
		{"POST", http.MethodPost, metadataURL, nil, 405},
		{"credentials", http.MethodGet, metadataURL, func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic-credential") }, 400},
		{"cookie", http.MethodGet, metadataURL, func(r *http.Request) { r.Header.Set("Cookie", "synthetic=secret") }, 400},
		{"body", http.MethodGet, metadataURL, func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("x")); r.ContentLength = 1 }, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.target, nil)
			if tc.edit != nil {
				tc.edit(r)
			}
			w := rawResponse(enabled, r)
			require.Equal(t, tc.status, w.Code)
			require.NotContains(t, w.Body.String(), "synthetic-credential")
			require.Empty(t, w.Header().Get("Access-Control-Allow-Origin"))
		})
	}
	r := httptest.NewRequest(http.MethodGet, metadataURL, nil)
	r.Header.Set("Origin", "https://client.example.test")
	w = rawResponse(enabled, r)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "https://client.example.test", w.Header().Get("Access-Control-Allow-Origin"))
	require.Empty(t, w.Header().Get("Access-Control-Allow-Credentials"))
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.JSONEq(t, `{"resource":"https://mcp.example.test/mcp","authorization_servers":["https://issuer.example.test"],"scopes_supported":["mcp:read"],"bearer_methods_supported":["header"]}`, w.Body.String())
	require.Zero(t, f.chat.admissions.Load())
	require.Zero(t, f.chat.issues.Load())
	require.Zero(t, f.chat.reads.Load())
}
