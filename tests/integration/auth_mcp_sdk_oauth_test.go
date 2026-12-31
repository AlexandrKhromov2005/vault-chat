package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp/httpserver"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/backchannel"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread"
	authrpc "github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread/rpc"
	authrepo "github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	chatrpc "github.com/AlexandrKhromov2005/vault-chat/internal/chat/mcpread/rpc"
	chatrepo "github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

// A test-only, single-attempt, in-memory AS. This fixture is not a production
// OAuth server, does not authenticate a real user, and has no refresh/DCR.
// The only code release follows an explicitly committed private Auth receipt.
type syntheticSDKAS struct {
	mu                                                 sync.Mutex
	issuer, resource, client, subject, agent, redirect string
	introspectionPin                                   [32]byte
	state, challenge, code, token                      string
	receipt                                            *authrepo.BoundInitialReceipt
	deadline, issued, expires                          time.Time
	codeUsed                                           bool
	tokenIssues, introspections                        int
	// The synthetic verifier is held only until the explicit replay assertion.
	replayVerifier string
}

func (a *syntheticSDKAS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.TLS == nil || r.Host != strings.TrimPrefix(a.issuer, "https://") || r.Header.Get("Cookie") != "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	fail := func() {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request"})
	}
	switch r.URL.Path {
	case "/.well-known/oauth-authorization-server":
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" {
			fail()
			return
		}
		_ = json.NewEncoder(w).Encode(oauthex.AuthServerMeta{Issuer: a.issuer, AuthorizationEndpoint: a.issuer + "/authorize", TokenEndpoint: a.issuer + "/token", ResponseTypesSupported: []string{"code"}, GrantTypesSupported: []string{"authorization_code"}, CodeChallengeMethodsSupported: []string{"S256"}, ScopesSupported: []string{httpserver.ReadScope}, TokenEndpointAuthMethodsSupported: []string{"none"}, AuthorizationResponseIssParameterSupported: true})
	case "/authorize":
		q := r.URL.Query()
		challenge, e := base64.RawURLEncoding.Strict().DecodeString(q.Get("code_challenge"))
		if r.Method != http.MethodGet || a.state != "" || r.Header.Get("Authorization") != "" || !syntheticOAuthExact(q, "response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "resource") || q.Get("response_type") != "code" || q.Get("client_id") != a.client || q.Get("redirect_uri") != a.redirect || q.Get("resource") != a.resource || q.Get("scope") != httpserver.ReadScope || q.Get("state") == "" || len(q.Get("state")) > 128 || q.Get("code_challenge_method") != "S256" || e != nil || len(challenge) != 32 {
			fail()
			return
		}
		a.state = q.Get("state")
		a.challenge = q.Get("code_challenge")
		a.deadline = time.Now().Add(time.Minute)
		w.WriteHeader(http.StatusAccepted) // explicit separate synthetic owner's decision required
	case "/complete":
		q := r.URL.Query()
		if r.Method != http.MethodGet || !syntheticOAuthExact(q, "state") || q.Get("state") != a.state || a.state == "" || a.receipt == nil || a.code != "" || !time.Now().Before(a.deadline) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		a.code = uuid.NewString()
		dest, e := url.Parse(a.redirect)
		if e != nil {
			fail()
			return
		}
		dest.RawQuery = url.Values{"code": {a.code}, "state": {a.state}, "iss": {a.issuer}}.Encode()
		w.Header().Set("Location", dest.String())
		w.WriteHeader(http.StatusFound)
	case "/token":
		if r.Method != http.MethodPost || r.URL.RawQuery != "" {
			fail()
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		if r.ParseForm() != nil {
			fail()
			return
		}
		q := r.PostForm
		// Public client identity, not client authentication. The SDK's oauth2
		// implementation may probe Basic with an empty secret; reject it before
		// consuming anything, then accept the registered public client in form.
		verifier := q.Get("code_verifier")
		challenge := sha256.Sum256([]byte(verifier))
		if r.Header.Get("Authorization") != "" || !syntheticOAuthExact(q, "grant_type", "code", "redirect_uri", "client_id", "code_verifier", "resource") || q.Get("grant_type") != "authorization_code" || q.Get("code") != a.code || a.code == "" || a.codeUsed || a.receipt == nil || q.Get("client_id") != a.client || q.Get("redirect_uri") != a.redirect || q.Get("resource") != a.resource || len(verifier) < 43 || len(verifier) > 128 || base64.RawURLEncoding.EncodeToString(challenge[:]) != a.challenge || !time.Now().Before(a.deadline) {
			fail()
			return
		}
		issued := time.Now().Truncate(time.Second)
		if issued.Before(a.receipt.CreatedAt) {
			fail()
			return
		}
		a.codeUsed = true
		a.token = uuid.NewString()
		a.issued = issued
		a.expires = issued.Add(time.Minute)
		a.tokenIssues++
		a.replayVerifier = verifier
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": a.token, "token_type": "Bearer", "expires_in": 60, "scope": httpserver.ReadScope})
	case "/introspect":
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != a.introspectionPin || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		if r.ParseForm() != nil || !syntheticOAuthExact(r.PostForm, "token", "token_type_hint", "client_id") || r.PostForm.Get("client_id") != "synthetic-rs" || r.PostForm.Get("token_type_hint") != "access_token" {
			fail()
			return
		}
		a.introspections++
		if a.token == "" || r.PostForm.Get("token") != a.token || a.receipt == nil || !time.Now().Before(a.expires) {
			_ = json.NewEncoder(w).Encode(map[string]bool{"active": false})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "iss": a.issuer, "sub": a.subject, "client_id": a.client, "scope": httpserver.ReadScope, "aud": a.resource, "resource": a.resource, "token_type": "Bearer", "iat": a.issued.Unix(), "exp": a.expires.Unix(), "jti": a.token, "urn:vault-chat:mcp:grant_id": a.receipt.GrantID, "urn:vault-chat:mcp:agent_id": a.agent})
	default:
		http.NotFound(w, r)
	}
}

func syntheticOAuthExact(q url.Values, names ...string) bool {
	if len(q) != len(names) {
		return false
	}
	for _, name := range names {
		if len(q[name]) != 1 {
			return false
		}
	}
	return true
}

// Two independent calls produce independent test mTLS trust domains.
func syntheticSDKClientCert(t *testing.T, peer string) (*x509.CertPool, tls.Certificate, [32]byte) {
	t.Helper()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, pub, key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cp, ck, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	uri, err := url.Parse(peer)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, cp, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return roots, tls.Certificate{Certificate: [][]byte{der, raw}, PrivateKey: ck}, sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
}

// This transport only restricts destinations; it never injects a bearer.
// The actual SDK OAuthHandler obtains and attaches the synthetic token.
type syntheticOAuthSDKTransport struct {
	base             http.RoundTripper
	issuer, resource string
}

func (a syntheticOAuthSDKTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	u := r.URL
	exact := u.Scheme + "://" + u.Host + u.EscapedPath()
	switch {
	case r.Method == http.MethodPost && exact == a.resource && u.RawQuery == "":
	case r.Method == http.MethodGet && exact == strings.TrimSuffix(a.resource, "/mcp")+"/.well-known/oauth-protected-resource/mcp" && u.RawQuery == "" && r.Header.Get("Authorization") == "":
	case r.Method == http.MethodGet && exact == a.issuer+"/.well-known/oauth-authorization-server" && u.RawQuery == "" && r.Header.Get("Authorization") == "":
	case r.Method == http.MethodGet && (exact == a.issuer+"/authorize" || exact == a.issuer+"/complete") && r.Header.Get("Authorization") == "":
	case r.Method == http.MethodPost && exact == a.issuer+"/token" && u.RawQuery == "":
	default:
		return nil, errors.New("synthetic OAuth endpoint denied")
	}
	return a.base.RoundTrip(r)
}

func TestMCPASStartOfficialOAuthSDKRealConsentSynthetic(t *testing.T) {
	for _, approved := range []bool{false, true} {
		name := "owner_denied"
		if approved {
			name = "owner_approved"
		}
		t.Run(name, func(t *testing.T) { runSyntheticOAuthSDK(t, approved) })
	}
}

func runSyntheticOAuthSDK(t *testing.T, approved bool) {
	t.Helper()
	authPool, chatPool := newTestPool(t), newChatPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	asServer := httptest.NewUnstartedServer(nil)
	t.Cleanup(asServer.Close)
	resourceServer := httptest.NewUnstartedServer(nil)
	t.Cleanup(resourceServer.Close)
	privateServer := httptest.NewUnstartedServer(nil)
	t.Cleanup(privateServer.Close)
	issuer := "https://" + asServer.Listener.Addr().String()
	resource := "https://" + resourceServer.Listener.Addr().String() + "/mcp"
	redirect := "https://" + resourceServer.Listener.Addr().String() + "/synthetic-callback"
	f := seedPendingConsent(t, authPool)
	f.owner.link = uuid.NewString()
	f.owner.principal.Issuer = issuer
	f.owner.principal.Resource = resource
	f.request.Principal = f.owner.principal
	_, err := authPool.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version) VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, f.owner.link, f.owner.owner, issuer, f.owner.principal.Subject, f.owner.principal.ClientID, resource)
	require.NoError(t, err)
	require.NoError(t, migration.ProvisionRuntime(ctx, authPool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, authPool)
	rooms := chatrepo.NewRoomRepository(chatPool)
	rf := seedMCPGrantedRooms(t, rooms, f.owner.owner, f.owner.agent)
	f.request.RoomIDs = rf.granted
	users := authrepo.NewUserRepository(runtime)
	sessions := authrepo.NewSessionRepository(runtime)
	hasher := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	const syntheticPassword = "synthetic-sdk-owner-password"
	hash, err := hasher.Hash(syntheticPassword)
	require.NoError(t, err)
	_, err = authPool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
	require.NoError(t, err)
	jwtPrivate, jwtPublic := generateRSAKeys(t)
	tokens, err := jwt.NewManager(jwtPrivate, jwtPublic, time.Minute, time.Hour)
	require.NoError(t, err)
	u, err := users.GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(u.ID, u.Email, u.Username, f.session)
	require.NoError(t, err)
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(newReviewStore(t, runtime)), service.WithPasswordBudget(authrepo.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	privateRepo, err := authrepo.NewMCPASTransactionRepository(runtime, issuer, resource)
	require.NoError(t, err)
	signPublic, signPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	verifier, err := mcpconsent.NewVerifier(mcpconsent.Config{Enabled: true, Issuer: issuer, ResourceURL: resource, Keys: map[string]ed25519.PublicKey{"synthetic-key": signPublic}})
	require.NoError(t, err)
	proofAS := syntheticConsentAS{private: signPrivate, verifier: verifier}
	redeemer, err := authrepo.NewMCPBoundInitialRedeemer(privateRepo, verifier)
	require.NoError(t, err)
	const asPeer = "spiffe://synthetic-issuer.invalid/mcp"
	asRoots, asCert, asPin := syntheticSDKClientCert(t, asPeer)
	privateServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: asRoots}
	trust := func(path string) backchannel.Config {
		return backchannel.Config{Enabled: true, Endpoint: "https://" + privateServer.Listener.Addr().String() + path, Issuer: issuer, PeerURI: asPeer, Roots: asRoots, ActiveClientSPKIPins: [][32]byte{asPin}}
	}
	startHandler, err := backchannel.NewStartHandler(backchannel.StartConfig{Trust: trust(backchannel.StartPath), Resource: resource}, privateRepo)
	require.NoError(t, err)
	contextHandler, err := backchannel.NewContextHandler(backchannel.ContextConfig{Trust: trust(backchannel.ContextPath), Resource: resource}, privateRepo)
	require.NoError(t, err)
	capture := boundSyntheticProofCapture{envelopes: make(chan backchannel.ProofEnvelope, 1)}
	proofHandler, err := backchannel.NewHandler(trust(backchannel.ProofPath), capture)
	require.NoError(t, err)
	// Only test-local registration of existing admission-only private handlers.
	mux := http.NewServeMux()
	mux.Handle(backchannel.StartPath, startHandler)
	mux.Handle(backchannel.ContextPath, contextHandler)
	mux.Handle(backchannel.ProofPath, proofHandler)
	privateServer.Config.Handler = mux
	privateServer.StartTLS()
	privateHTTP := *privateServer.Client()
	privateTransport := privateHTTP.Transport.(*http.Transport).Clone()
	privateTransport.TLSClientConfig = privateTransport.TLSClientConfig.Clone()
	privateTransport.TLSClientConfig.MinVersion = tls.VersionTLS13
	privateTransport.TLSClientConfig.Certificates = []tls.Certificate{asCert}
	privateHTTP.Transport = privateTransport
	privateHTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	privateHTTP.Timeout = 5 * time.Second
	t.Cleanup(privateTransport.CloseIdleConnections)
	privatePost := func(path string, body map[string]string, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, privateServer.URL+path, bytes.NewReader(raw))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := privateHTTP.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, want, resp.StatusCode)
		out, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		require.NoError(t, err)
		return out
	}
	rsRoots, rsCert, rsPin := syntheticSDKClientCert(t, "spiffe://synthetic-vault.invalid/introspection")
	fixture := &syntheticSDKAS{issuer: issuer, resource: resource, client: f.owner.principal.ClientID, subject: f.owner.principal.Subject, agent: f.owner.agent, redirect: redirect, introspectionPin: rsPin}
	asServer.Config.Handler = fixture
	asServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: rsRoots}
	asServer.StartTLS()
	asTrust := x509.NewCertPool()
	asTrust.AddCert(asServer.Certificate())
	actualVerifier, err := httpserver.NewIntrospectionVerifier(httpserver.IntrospectionConfig{Enabled: true, Issuer: issuer, ResourceURL: resource, Endpoint: issuer + "/introspect", IntrospectionClientID: "synthetic-rs", Roots: asTrust, Certificate: func(context.Context) (tls.Certificate, error) { return rsCert, nil }})
	require.NoError(t, err)
	grants := authrepo.NewMCPGrantRepository(runtime)
	broker, err := mcpread.NewBroker(actualVerifier, authrepo.NewMCPCapabilityRepository(runtime), issuer, resource)
	require.NoError(t, err)
	resolver, err := mcpread.NewResolver(actualVerifier, grants, issuer, resource)
	require.NoError(t, err)
	ah, err := authrpc.NewHandlerWithResolver(broker, resolver)
	require.NoError(t, err)
	cfg := keyPackageRPCConfigs(t, "mcp")
	authAddr := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) { authv1.RegisterMCPDelegationServiceServer(s, ah) })
	ch, err := chatrpc.NewHandler(cfg["chat"], authAddr, rooms)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	observed := &observedMCPChat{MCPReadServiceServer: ch, capabilities: make(chan string, 8)}
	chatAddr := keyPackageRPCListener(t, cfg["chat"], func(s *grpc.Server) { chatv1.RegisterMCPReadServiceServer(s, observed) })
	rh, err := httpserver.NewHandler(httpserver.Config{Enabled: true, ResourceURL: resource, Issuer: issuer, ProtectedResourceDiscovery: true}, cfg["mcp"], authAddr, chatAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = rh.Close() })
	resourceServer.Config.Handler = rh
	resourceServer.StartTLS()
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(resourceServer.Certificate())
	clientRoots.AddCert(asServer.Certificate())
	base := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: clientRoots}, Proxy: nil}
	t.Cleanup(base.CloseIdleConnections)
	hc := &http.Client{Transport: syntheticOAuthSDKTransport{base: base, issuer: issuer, resource: resource}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 5 * time.Second}
	request := func(method, target string, form url.Values, want int) *http.Response {
		t.Helper()
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, method, target, body)
		require.NoError(t, err)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := hc.Do(req)
		require.NoError(t, err)
		require.Equal(t, want, resp.StatusCode)
		_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		return resp
	}
	var fetchCalls, ownerAttempts, blockedReconsent atomic.Int32
	oauthHandler, err := mcpauth.NewAuthorizationCodeHandler(&mcpauth.AuthorizationCodeHandlerConfig{PreregisteredClient: &oauthex.ClientCredentials{ClientID: fixture.client, Issuer: issuer}, RedirectURL: redirect, Client: hc, AuthorizationCodeFetcher: func(_ context.Context, args *mcpauth.AuthorizationArgs) (*mcpauth.AuthorizationResult, error) {
		if fetchCalls.Add(1) != 1 {
			blockedReconsent.Add(1)
			return nil, errors.New("synthetic owner reconsent forbidden")
		}
		for key, bad := range map[string]string{"scope": "mcp:send", "resource": resource + "/foreign", "client_id": "foreign-synthetic-client", "redirect_uri": redirect + "/foreign"} {
			badURL, parseErr := url.Parse(args.URL)
			require.NoError(t, parseErr)
			q := badURL.Query()
			q.Set(key, bad)
			badURL.RawQuery = q.Encode()
			request(http.MethodGet, badURL.String(), nil, http.StatusBadRequest)
		}
		request(http.MethodGet, args.URL, nil, http.StatusAccepted)
		fixture.mu.Lock()
		state := fixture.state
		fixture.mu.Unlock()
		request(http.MethodGet, issuer+"/complete?"+url.Values{"state": {state}}.Encode(), nil, http.StatusForbidden)
		var start struct {
			ID     string `json:"transaction_id"`
			Handle string `json:"transaction_handle"`
		}
		require.NoError(t, json.Unmarshal(privatePost(backchannel.StartPath, map[string]string{"subject": fixture.subject, "client_id": fixture.client, "resource": resource, "scope": httpserver.ReadScope}, http.StatusCreated), &start))
		require.NotEmpty(t, start.ID)
		require.NotEmpty(t, start.Handle)
		privatePost(backchannel.ContextPath, map[string]string{"transaction_handle": start.Handle}, http.StatusForbidden)
		review, challenge, err := svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: start.ID, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt})
		require.NoError(t, err)
		// Distinct test-only synthetic owner action; no browser or AS receives
		// the owner JWT or password. A failed owner confirmation cannot release code.
		ownerAttempts.Add(1)
		if !approved {
			_, err = svc.ConfirmMCPBoundReviewToPending(ctx, access, "synthetic-wrong-password", reviewTestOrigin, review.ID, challenge)
			require.Error(t, err)
			request(http.MethodGet, issuer+"/complete?"+url.Values{"state": {state}}.Encode(), nil, http.StatusForbidden)
			return nil, errors.New("synthetic owner declined")
		}
		status, err := svc.ConfirmMCPBoundReviewToPending(ctx, access, syntheticPassword, reviewTestOrigin, review.ID, challenge)
		require.NoError(t, err)
		var projection backchannel.ContextPayload
		require.NoError(t, json.Unmarshal(privatePost(backchannel.ContextPath, map[string]string{"transaction_handle": start.Handle}, http.StatusOK), &projection))
		require.Equal(t, status.PendingID, projection.IntentID)
		require.Equal(t, start.ID, projection.TransactionID)
		require.Equal(t, issuer, projection.Issuer)
		require.Equal(t, resource, projection.Resource)
		require.Equal(t, f.owner.agent, projection.AgentID)
		nonce, err := base64.RawURLEncoding.Strict().DecodeString(projection.NonceDigest)
		require.NoError(t, err)
		require.Len(t, nonce, 32)
		signedExpected := mcpconsent.BoundExpected{TransactionID: projection.TransactionID, Expected: mcpconsent.Expected{Pending: domain.MCPPendingConsent{ID: projection.IntentID, ProposedGrantID: projection.ProposedGrantID, OwnerID: projection.OwnerID, AgentID: projection.AgentID, Principal: domain.MCPPrincipal{Issuer: projection.Issuer, Subject: projection.Subject, ClientID: projection.ClientID, Resource: projection.Resource}, RoomIDs: projection.RoomIDs, Scope: projection.Scope, GrantExpiresAt: projection.GrantExpiresAt, CreatedAt: projection.PendingCreatedAt, ExpiresAt: projection.PendingExpiresAt}}}
		copy(signedExpected.Expected.NonceDigest[:], nonce)
		signed := signSyntheticBoundInitial(t, proofAS, signedExpected, "synthetic-sdk-"+uuid.NewString(), "")
		privatePost(backchannel.ProofPath, map[string]string{"transaction_handle": start.Handle, "assertion": signed}, http.StatusNotImplemented)
		var before int
		require.NoError(t, authPool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid`, f.owner.agent).Scan(&before))
		require.Zero(t, before)
		envelope := <-capture.envelopes
		receipt, err := redeemer.Redeem(ctx, envelope)
		require.NoError(t, err)
		require.Equal(t, projection.ProposedGrantID, receipt.GrantID)
		// Only test orchestration bridges the private committed receipt to the
		// fixture AS. The actual proof Handler remains 501, never a writer.
		fixture.mu.Lock()
		fixture.receipt = receipt
		fixture.mu.Unlock()
		if delay := time.Until(receipt.CreatedAt.Truncate(time.Second).Add(time.Second)); delay > 0 {
			time.Sleep(delay + 10*time.Millisecond)
		}
		request(http.MethodGet, issuer+"/complete?"+url.Values{"state": {"foreign-synthetic-state"}}.Encode(), nil, http.StatusForbidden)
		resp := request(http.MethodGet, issuer+"/complete?"+url.Values{"state": {state}}.Encode(), nil, http.StatusFound)
		location, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, redirect, location.Scheme+"://"+location.Host+location.Path)
		code := location.Query().Get("code")
		wrong := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "client_id": {fixture.client}, "resource": {resource}, "code_verifier": {strings.Repeat("w", 43)}}
		request(http.MethodPost, issuer+"/token", wrong, http.StatusBadRequest)
		fixture.mu.Lock()
		issued := fixture.tokenIssues
		fixture.mu.Unlock()
		require.Zero(t, issued)
		return &mcpauth.AuthorizationResult{Code: code, State: location.Query().Get("state"), Iss: location.Query().Get("iss")}, nil
	}})
	require.NoError(t, err)
	initialToken, err := oauthHandler.TokenSource(ctx)
	require.NoError(t, err)
	require.Nil(t, initialToken)
	sdk := mcp.NewClient(&mcp.Implementation{Name: "vault-synthetic-oauth-sdk", Version: "1"}, nil)
	session, err := sdk.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: resource, HTTPClient: hc, OAuthHandler: oauthHandler, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	if !approved {
		require.Error(t, err)
		// SDK 1.8 falls back from discovery to legacy initialize after
		// rejection. That second callback must not re-open consent.
		require.EqualValues(t, 2, fetchCalls.Load())
		require.EqualValues(t, 1, ownerAttempts.Load())
		require.EqualValues(t, 1, blockedReconsent.Load())
		fixture.mu.Lock()
		issued, code := fixture.tokenIssues, fixture.code
		fixture.mu.Unlock()
		require.Zero(t, issued)
		require.Empty(t, code)
		var starts, reviews, pending, n int
		require.NoError(t, authPool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mcp_as_transactions WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_owner_reviews WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_pending_consents WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_grants WHERE agent_user_id=$2::uuid)`, f.owner.owner, f.owner.agent).Scan(&starts, &reviews, &pending, &n))
		require.Equal(t, 1, starts)
		require.Equal(t, 1, reviews)
		require.Zero(t, pending)
		require.Zero(t, n)
		return
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	require.EqualValues(t, 1, fetchCalls.Load())
	require.EqualValues(t, 1, ownerAttempts.Load())
	require.Zero(t, blockedReconsent.Load())
	fixture.mu.Lock()
	receipt := fixture.receipt
	fixture.mu.Unlock()
	require.NotNil(t, receipt)
	expectedGrant := receipt.GrantID
	tools, err := session.ListTools(ctx, nil)
	require.NoError(t, err)
	require.Len(t, tools.Tools, 1)
	require.Equal(t, "rooms_list", tools.Tools[0].Name)
	var count int
	require.NoError(t, authPool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE grant_id=$1::uuid`, expectedGrant).Scan(&count))
	require.Zero(t, count)
	require.Empty(t, observed.capabilities)
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "rooms_list", Arguments: map[string]any{}})
	require.NoError(t, err)
	require.False(t, result.IsError)
	wire, err := json.Marshal(result.StructuredContent)
	require.NoError(t, err)
	var output agentmcp.RoomsOutput
	require.NoError(t, json.Unmarshal(wire, &output))
	require.Len(t, output.Rooms, 3)
	var ids []string
	for _, room := range output.Rooms {
		ids = append(ids, room.ID)
	}
	require.ElementsMatch(t, []string{rf.channel, rf.thirdChannel, rf.direct}, ids)
	fixture.mu.Lock()
	issued := fixture.tokenIssues
	introspections := fixture.introspections
	token := fixture.token
	code := fixture.code
	replayVerifier := fixture.replayVerifier
	fixture.replayVerifier = ""
	fixture.mu.Unlock()
	require.Equal(t, 1, issued)
	require.Positive(t, introspections)
	require.NotContains(t, string(wire), token)
	select {
	case capability := <-observed.capabilities:
		require.NotContains(t, capability, token)
	default:
		t.Fatal("no private capability observed")
	}
	request(http.MethodPost, issuer+"/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "client_id": {fixture.client}, "resource": {resource}, "code_verifier": {replayVerifier}}, http.StatusBadRequest)
	require.NoError(t, authPool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE grant_id=$1::uuid AND consumed_at IS NOT NULL`, expectedGrant).Scan(&count))
	require.Equal(t, 1, count)
	require.NoError(t, rooms.RemoveChannelMember(ctx, rf.channel, f.owner.owner, f.owner.agent))
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "rooms_list", Arguments: map[string]any{}})
	require.NoError(t, err)
	require.False(t, result.IsError)
	wire, err = json.Marshal(result.StructuredContent)
	require.NoError(t, err)
	require.NotContains(t, string(wire), rf.channel)
	require.NoError(t, grants.Revoke(ctx, f.owner.owner, expectedGrant))
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "rooms_list", Arguments: map[string]any{}})
	if err == nil {
		require.NotNil(t, result)
		require.True(t, result.IsError)
		wire, err = json.Marshal(result.StructuredContent)
		require.NoError(t, err)
		require.NotContains(t, string(wire), rf.direct)
	}
	fixture.mu.Lock()
	issued = fixture.tokenIssues
	fixture.mu.Unlock()
	require.Equal(t, 1, issued)
	require.LessOrEqual(t, fetchCalls.Load(), int32(2))
	require.EqualValues(t, 1, ownerAttempts.Load())
	require.Equal(t, fetchCalls.Load()-1, blockedReconsent.Load())
}
