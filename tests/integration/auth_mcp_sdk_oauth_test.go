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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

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
// Code and token release require independent current Auth Result observations.
// The owner action remains a distinct interim synthetic service call, not browser acceptance.
type syntheticSDKAS struct {
	mu                                                 sync.Mutex
	issuer, resource, client, subject, agent, redirect string
	introspectionPin                                   [32]byte
	state, challenge, code, token                      string
	privateOrigin, transactionID, transactionHandle    string
	privateHTTP                                        *http.Client
	rooms                                              []string
	grantExpiry                                        time.Time
	startAttempted                                     bool
	expected                                           *backchannel.ContextPayload
	result                                             *backchannel.ResultPayload
	deadline, issued, expires                          time.Time
	codeUsed                                           bool
	tokenIssues, introspections, resultReads           int
	// The synthetic verifier is held only until the explicit replay assertion.
	replayVerifier string
}

// Only the existing test-only, pinned private mTLS origin and fixed paths.
// Return ordinary errors, never testing.T.FailNow inside an HTTP worker.
func syntheticSDKPrivatePost(ctx context.Context, client *http.Client, origin, path string, body map[string]string) (int, []byte, error) {
	switch path {
	case backchannel.StartPath, backchannel.ContextPath, backchannel.ProofPath, backchannel.ResultPath:
	default:
		return 0, nil, errors.New("synthetic private endpoint denied")
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, (16<<10)+1))
	if err != nil || len(out) > 16<<10 || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Content-Type") != "application/json" {
		return 0, nil, errors.New("synthetic private response denied")
	}
	return resp.StatusCode, out, nil
}

// Exact top-level JSON object, including rejecting duplicates and extra fields.
// Private Start/Context/Result expose only explicit known wire projections.
func syntheticSDKDecode(raw []byte, dst any, fields ...string) error {
	if !utf8.Valid(raw) {
		return errors.New("synthetic private projection denied")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("synthetic private projection denied")
	}
	seen := make(map[string]bool, len(fields))
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] || !slices.Contains(fields, name) {
			return errors.New("synthetic private projection denied")
		}
		seen[name] = true
		var value json.RawMessage
		if err = d.Decode(&value); err != nil {
			return err
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("synthetic private projection denied")
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(seen) != len(fields) {
		return errors.New("synthetic private projection denied")
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("synthetic private projection denied")
	}
	return json.Unmarshal(raw, dst)
}

// Caller holds the AS lock; the actual current pending context, not a
// caller-supplied result, determines the exact expected initial receipt.
func (a *syntheticSDKAS) readContext(ctx context.Context) (*backchannel.ContextPayload, error) {
	status, body, err := syntheticSDKPrivatePost(ctx, a.privateHTTP, a.privateOrigin, backchannel.ContextPath, map[string]string{"transaction_handle": a.transactionHandle})
	var p backchannel.ContextPayload
	if err != nil || status != http.StatusOK || a.expected != nil || syntheticSDKDecode(body, &p, "transaction_id", "intent_id", "proposed_grant_id", "owner_id", "agent_id", "issuer", "subject", "client_id", "resource", "scope", "room_ids", "grant_expires_at", "pending_created_at", "pending_expires_at", "nonce_digest") != nil ||
		p.TransactionID != a.transactionID || p.Issuer != a.issuer || p.Subject != a.subject || p.ClientID != a.client || p.Resource != a.resource || p.AgentID != a.agent || p.Scope != httpserver.ReadScope || !slices.Equal(p.RoomIDs, a.rooms) || !p.GrantExpiresAt.Equal(a.grantExpiry) {
		return nil, errors.New("synthetic pending context denied")
	}
	if _, err = backchannel.NewContextResult(p); err != nil {
		return nil, errors.New("synthetic pending context denied")
	}
	a.expected = &p
	projection := p
	projection.RoomIDs = append([]string(nil), p.RoomIDs...)
	return &projection, nil
}

// Caller holds the AS lock. Each gate makes its own authenticated read of
// committed current state; neither pending/501 nor a writer receipt suffices.
func (a *syntheticSDKAS) readResult(ctx context.Context) (*backchannel.ResultPayload, error) {
	a.resultReads++
	status, body, err := syntheticSDKPrivatePost(ctx, a.privateHTTP, a.privateOrigin, backchannel.ResultPath, map[string]string{"transaction_handle": a.transactionHandle})
	var p backchannel.ResultPayload
	if err != nil || ctx.Err() != nil || status != http.StatusOK || a.expected == nil || syntheticSDKDecode(body, &p, "transaction_id", "grant_id", "agent_id", "grant_version", "scope", "grant_created_at", "grant_expires_at", "observed_at", "valid_until") != nil {
		return nil, errors.New("synthetic committed result denied")
	}
	for _, instant := range []time.Time{p.GrantCreatedAt, p.GrantExpiresAt, p.ObservedAt, p.ValidUntil} {
		if instant.Location() != time.UTC || instant.Nanosecond()%1000 != 0 {
			return nil, errors.New("synthetic committed result denied")
		}
	}
	now := time.Now()
	if p.TransactionID != a.expected.TransactionID || p.GrantID != a.expected.ProposedGrantID || p.AgentID != a.expected.AgentID || p.GrantVersion != 1 || p.Scope != httpserver.ReadScope || !p.GrantExpiresAt.Equal(a.expected.GrantExpiresAt) || p.GrantCreatedAt.Before(a.expected.PendingCreatedAt) || p.GrantCreatedAt.After(p.ObservedAt) || p.ObservedAt.After(now) || !p.ValidUntil.After(now) || !p.ValidUntil.After(p.ObservedAt) || p.ValidUntil.After(p.ObservedAt.Add(10*time.Second)) || p.ValidUntil.After(p.GrantExpiresAt) {
		return nil, errors.New("synthetic committed result denied")
	}
	if a.result != nil && (!p.GrantCreatedAt.Equal(a.result.GrantCreatedAt) || p.ObservedAt.Before(a.result.ObservedAt)) {
		return nil, errors.New("synthetic committed result changed")
	}
	return &p, nil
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
		if r.Method != http.MethodGet || a.startAttempted || r.Header.Get("Authorization") != "" || !syntheticOAuthExact(q, "response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "resource") || q.Get("response_type") != "code" || q.Get("client_id") != a.client || q.Get("redirect_uri") != a.redirect || q.Get("resource") != a.resource || q.Get("scope") != httpserver.ReadScope || q.Get("state") == "" || len(q.Get("state")) > 128 || q.Get("code_challenge_method") != "S256" || e != nil || len(challenge) != 32 || base64.RawURLEncoding.EncodeToString(challenge) != q.Get("code_challenge") {
			fail()
			return
		}
		// A valid authorization request gets exactly one actual private Start;
		// an ambiguous start cannot be replayed to acquire a second handle.
		a.startAttempted = true
		attemptedAt := time.Now()
		status, body, err := syntheticSDKPrivatePost(r.Context(), a.privateHTTP, a.privateOrigin, backchannel.StartPath, map[string]string{"subject": a.subject, "client_id": a.client, "resource": a.resource, "scope": httpserver.ReadScope})
		var start struct {
			ID        string    `json:"transaction_id"`
			Handle    string    `json:"transaction_handle"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		if err != nil || status != http.StatusCreated || syntheticSDKDecode(body, &start, "transaction_id", "transaction_handle", "expires_at") != nil {
			fail()
			return
		}
		if _, err = backchannel.NewStartResult(a.issuer, start.ID, start.Handle, start.ExpiresAt); err != nil {
			fail()
			return
		}
		a.transactionID, a.transactionHandle = start.ID, start.Handle
		a.state = q.Get("state")
		a.challenge = q.Get("code_challenge")
		a.deadline = attemptedAt.Add(time.Minute)
		if start.ExpiresAt.Before(a.deadline) {
			a.deadline = start.ExpiresAt
		}
		w.WriteHeader(http.StatusAccepted) // explicit separate synthetic owner's decision required
	case "/complete":
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || !syntheticOAuthExact(q, "state") || q.Get("state") != a.state || a.state == "" || a.transactionHandle == "" || a.code != "" || !time.Now().Before(a.deadline) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		observed, err := a.readResult(r.Context())
		if err != nil || r.Context().Err() != nil || !time.Now().Before(a.deadline) || !observed.ValidUntil.After(time.Now()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		a.result = observed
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
		if r.Header.Get("Authorization") != "" || !syntheticOAuthExact(q, "grant_type", "code", "redirect_uri", "client_id", "code_verifier", "resource") || q.Get("grant_type") != "authorization_code" || q.Get("code") != a.code || a.code == "" || a.codeUsed || a.result == nil || q.Get("client_id") != a.client || q.Get("redirect_uri") != a.redirect || q.Get("resource") != a.resource || len(verifier) < 43 || len(verifier) > 128 || base64.RawURLEncoding.EncodeToString(challenge[:]) != a.challenge || !time.Now().Before(a.deadline) {
			fail()
			return
		}
		// A correctly bound one-use code attempt is consumed before the
		// independent current check. Invalid PKCE did not consume it.
		a.codeUsed = true
		observed, err := a.readResult(r.Context())
		a.transactionHandle = "" // valid code attempt consumed; no further readback through it
		if err != nil || r.Context().Err() != nil || !time.Now().Before(a.deadline) || !observed.ValidUntil.After(time.Now()) {
			fail()
			return
		}
		issued := time.Now().Truncate(time.Second)
		if issued.Before(observed.GrantCreatedAt) {
			fail()
			return
		}
		expires := issued.Add(time.Minute)
		if observed.GrantExpiresAt.Before(expires) {
			expires = observed.GrantExpiresAt.Truncate(time.Second)
		}
		if !expires.After(issued) {
			fail()
			return
		}
		a.result = observed
		a.token = uuid.NewString()
		a.issued = issued
		a.expires = expires
		a.tokenIssues++
		a.replayVerifier = verifier
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": a.token, "token_type": "Bearer", "expires_in": int64(a.expires.Sub(a.issued) / time.Second), "scope": httpserver.ReadScope})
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
		if a.token == "" || r.PostForm.Get("token") != a.token || a.result == nil || !time.Now().Before(a.expires) {
			_ = json.NewEncoder(w).Encode(map[string]bool{"active": false})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "iss": a.issuer, "sub": a.subject, "client_id": a.client, "scope": httpserver.ReadScope, "aud": a.resource, "resource": a.resource, "token_type": "Bearer", "iat": a.issued.Unix(), "exp": a.expires.Unix(), "jti": a.token, "urn:vault-chat:mcp:grant_id": a.result.GrantID, "urn:vault-chat:mcp:agent_id": a.agent})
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
	t.Run("strict_private_projection", func(t *testing.T) {
		var value struct {
			ID string `json:"id"`
		}
		require.NoError(t, syntheticSDKDecode([]byte(`{"id":"synthetic"}`), &value, "id"))
		require.Equal(t, "synthetic", value.ID)
		for _, raw := range []string{`{"id":"a","id":"b"}`, `{"id":"a","extra":"b"}`, `{"id":null}`, `{"ID":"a"}`, `{"id":"a"}{}`, `{}`, string([]byte{0xff})} {
			require.Error(t, syntheticSDKDecode([]byte(raw), &value, "id"))
		}
	})
	for _, scenario := range []struct {
		name                           string
		approved, revokeBeforeExchange bool
	}{
		{"owner_denied", false, false},
		{"owner_approved", true, false},
		{"revoked_after_code", true, true},
	} {
		t.Run(scenario.name, func(t *testing.T) { runSyntheticOAuthSDK(t, scenario.approved, scenario.revokeBeforeExchange) })
	}
}

func runSyntheticOAuthSDK(t *testing.T, approved, revokeBeforeExchange bool) {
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
	f.request.GrantExpiresAt = f.request.GrantExpiresAt.UTC().Truncate(time.Microsecond)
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
	resultHandler, err := backchannel.NewResultHandler(backchannel.ResultConfig{Trust: trust(backchannel.ResultPath), Resource: resource}, privateRepo)
	require.NoError(t, err)
	// Only test-local registration of existing private handlers; ProofPath remains 501.
	mux := http.NewServeMux()
	mux.Handle(backchannel.StartPath, startHandler)
	mux.Handle(backchannel.ContextPath, contextHandler)
	mux.Handle(backchannel.ProofPath, proofHandler)
	mux.Handle(backchannel.ResultPath, resultHandler)
	privateServer.Config.Handler = mux
	privateServer.StartTLS()
	privateHTTP := *privateServer.Client()
	privateTransport := privateHTTP.Transport.(*http.Transport).Clone()
	privateTransport.TLSClientConfig = privateTransport.TLSClientConfig.Clone()
	privateTransport.TLSClientConfig.MinVersion = tls.VersionTLS13
	privateTransport.TLSClientConfig.Certificates = []tls.Certificate{asCert}
	privateTransport.Proxy = nil
	privateHTTP.Transport = privateTransport
	privateHTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	privateHTTP.Timeout = 5 * time.Second
	t.Cleanup(privateTransport.CloseIdleConnections)
	privatePost := func(path string, body map[string]string, want int) {
		t.Helper()
		status, _, err := syntheticSDKPrivatePost(ctx, &privateHTTP, privateServer.URL, path, body)
		require.NoError(t, err)
		require.Equal(t, want, status)
	}
	rsRoots, rsCert, rsPin := syntheticSDKClientCert(t, "spiffe://synthetic-vault.invalid/introspection")
	fixture := &syntheticSDKAS{issuer: issuer, resource: resource, client: f.owner.principal.ClientID, subject: f.owner.principal.Subject, agent: f.owner.agent, redirect: redirect, introspectionPin: rsPin, privateOrigin: privateServer.URL, privateHTTP: &privateHTTP, rooms: append([]string(nil), f.request.RoomIDs...), grantExpiry: f.request.GrantExpiresAt}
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
		state, transactionID, handle := fixture.state, fixture.transactionID, fixture.transactionHandle
		fixture.mu.Unlock()
		require.NotEmpty(t, transactionID)
		require.NotEmpty(t, handle)
		request(http.MethodGet, args.URL, nil, http.StatusBadRequest) // one valid AS start only
		request(http.MethodGet, issuer+"/complete?"+url.Values{"state": {state}}.Encode(), nil, http.StatusForbidden)
		privatePost(backchannel.ContextPath, map[string]string{"transaction_handle": handle}, http.StatusForbidden)
		review, challenge, err := svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: transactionID, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt})
		require.NoError(t, err)
		// Interim distinct test-only synthetic owner action; no browser or AS receives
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
		fixture.mu.Lock()
		projection, err := fixture.readContext(ctx)
		fixture.mu.Unlock()
		require.NoError(t, err)
		require.Equal(t, status.PendingID, projection.IntentID)
		require.Equal(t, transactionID, projection.TransactionID)
		request(http.MethodGet, issuer+"/complete?"+url.Values{"state": {state}}.Encode(), nil, http.StatusForbidden)
		require.Equal(t, issuer, projection.Issuer)
		require.Equal(t, resource, projection.Resource)
		require.Equal(t, f.owner.agent, projection.AgentID)
		nonce, err := base64.RawURLEncoding.Strict().DecodeString(projection.NonceDigest)
		require.NoError(t, err)
		require.Len(t, nonce, 32)
		signedExpected := mcpconsent.BoundExpected{TransactionID: projection.TransactionID, Expected: mcpconsent.Expected{Pending: domain.MCPPendingConsent{ID: projection.IntentID, ProposedGrantID: projection.ProposedGrantID, OwnerID: projection.OwnerID, AgentID: projection.AgentID, Principal: domain.MCPPrincipal{Issuer: projection.Issuer, Subject: projection.Subject, ClientID: projection.ClientID, Resource: projection.Resource}, RoomIDs: projection.RoomIDs, Scope: projection.Scope, GrantExpiresAt: projection.GrantExpiresAt, CreatedAt: projection.PendingCreatedAt, ExpiresAt: projection.PendingExpiresAt}}}
		copy(signedExpected.Expected.NonceDigest[:], nonce)
		signed := signSyntheticBoundInitial(t, proofAS, signedExpected, "synthetic-sdk-"+uuid.NewString(), "")
		privatePost(backchannel.ProofPath, map[string]string{"transaction_handle": handle, "assertion": signed}, http.StatusNotImplemented)
		var before int
		require.NoError(t, authPool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid`, f.owner.agent).Scan(&before))
		require.Zero(t, before)
		envelope := <-capture.envelopes
		request(http.MethodGet, issuer+"/complete?"+url.Values{"state": {state}}.Encode(), nil, http.StatusForbidden) // 501 did not commit
		// Existing test-only orchestration invokes the private writer, but
		// the AS does not receive or rely on its in-process result.
		_, err = redeemer.Redeem(ctx, envelope)
		require.NoError(t, err)
		request(http.MethodGet, issuer+"/complete?"+url.Values{"state": {"foreign-synthetic-state"}}.Encode(), nil, http.StatusForbidden)
		resp := request(http.MethodGet, issuer+"/complete?"+url.Values{"state": {state}}.Encode(), nil, http.StatusFound)
		location, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, redirect, location.Scheme+"://"+location.Host+location.Path)
		code := location.Query().Get("code")
		fixture.mu.Lock()
		observed := fixture.result
		fixture.mu.Unlock()
		require.NotNil(t, observed)
		require.Equal(t, projection.ProposedGrantID, observed.GrantID)
		if delay := time.Until(observed.GrantCreatedAt.Truncate(time.Second).Add(time.Second)); delay > 0 {
			time.Sleep(delay + 10*time.Millisecond)
		}
		wrong := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "client_id": {fixture.client}, "resource": {resource}, "code_verifier": {strings.Repeat("w", 43)}}
		request(http.MethodPost, issuer+"/token", wrong, http.StatusBadRequest)
		fixture.mu.Lock()
		issued, reads, used := fixture.tokenIssues, fixture.resultReads, fixture.codeUsed
		fixture.mu.Unlock()
		require.Zero(t, issued)
		require.Equal(t, 4, reads) // before review, pending, 501, valid code; wrong PKCE/state did not read
		require.False(t, used)
		if revokeBeforeExchange {
			require.NoError(t, grants.Revoke(ctx, f.owner.owner, observed.GrantID))
		}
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
		issued, code, reads := fixture.tokenIssues, fixture.code, fixture.resultReads
		fixture.mu.Unlock()
		require.Zero(t, issued)
		require.Empty(t, code)
		require.Equal(t, 2, reads)
		var starts, reviews, pending, n int
		require.NoError(t, authPool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mcp_as_transactions WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_owner_reviews WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_pending_consents WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_grants WHERE agent_user_id=$2::uuid)`, f.owner.owner, f.owner.agent).Scan(&starts, &reviews, &pending, &n))
		require.Equal(t, 1, starts)
		require.Equal(t, 1, reviews)
		require.Zero(t, pending)
		require.Zero(t, n)
		return
	}
	if revokeBeforeExchange {
		require.Error(t, err)
		require.EqualValues(t, 1, ownerAttempts.Load())
		require.LessOrEqual(t, fetchCalls.Load(), int32(2))
		require.Equal(t, fetchCalls.Load()-1, blockedReconsent.Load())
		fixture.mu.Lock()
		issued, reads, used, code, observed := fixture.tokenIssues, fixture.resultReads, fixture.codeUsed, fixture.code, fixture.result
		fixture.mu.Unlock()
		require.Zero(t, issued)
		require.Equal(t, 5, reads)
		require.True(t, used)
		require.NotEmpty(t, code)
		require.NotNil(t, observed)
		var starts, reviews, pending, revoked, capabilities int
		require.NoError(t, authPool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mcp_as_transactions WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_owner_reviews WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_pending_consents WHERE owner_user_id=$1::uuid AND redeemed_at IS NOT NULL),(SELECT count(*) FROM mcp_grants WHERE id=$2::uuid AND revoked_at IS NOT NULL),(SELECT count(*) FROM mcp_read_capabilities WHERE grant_id=$2::uuid)`, f.owner.owner, observed.GrantID).Scan(&starts, &reviews, &pending, &revoked, &capabilities))
		require.Equal(t, []int{1, 1, 1, 1, 0}, []int{starts, reviews, pending, revoked, capabilities})
		return
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	require.EqualValues(t, 1, fetchCalls.Load())
	require.EqualValues(t, 1, ownerAttempts.Load())
	require.Zero(t, blockedReconsent.Load())
	fixture.mu.Lock()
	observedResult, resultReads := fixture.result, fixture.resultReads
	fixture.mu.Unlock()
	require.NotNil(t, observedResult)
	require.Equal(t, 5, resultReads) // code and token each required a separate successful observation
	expectedGrant := observedResult.GrantID
	var starts, reviews, pending, granted int
	require.NoError(t, authPool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mcp_as_transactions WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_owner_reviews WHERE owner_user_id=$1::uuid),(SELECT count(*) FROM mcp_pending_consents WHERE owner_user_id=$1::uuid AND redeemed_at IS NOT NULL),(SELECT count(*) FROM mcp_grants WHERE id=$2::uuid)`, f.owner.owner, expectedGrant).Scan(&starts, &reviews, &pending, &granted))
	require.Equal(t, []int{1, 1, 1, 1}, []int{starts, reviews, pending, granted})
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
	issued, resultReads = fixture.tokenIssues, fixture.resultReads
	fixture.mu.Unlock()
	require.Equal(t, 1, issued)
	require.Equal(t, 5, resultReads)
	require.LessOrEqual(t, fetchCalls.Load(), int32(2))
	require.EqualValues(t, 1, ownerAttempts.Load())
	require.Equal(t, fetchCalls.Load()-1, blockedReconsent.Load())
}
