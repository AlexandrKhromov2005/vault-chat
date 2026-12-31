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
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/backchannel"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

type boundExpectedContextCapture struct {
	repo      *repository.MCPASTransactionRepository
	envelopes chan backchannel.ContextEnvelope
}

func (c boundExpectedContextCapture) ReadContext(ctx context.Context, e backchannel.ContextEnvelope) (*backchannel.ContextResult, error) {
	result, err := c.repo.ReadContext(ctx, e)
	if err == nil {
		c.envelopes <- e
	}
	return result, err
}

type boundSyntheticProofCapture struct {
	envelopes chan backchannel.ProofEnvelope
}

func (c boundSyntheticProofCapture) Check(_ context.Context, e backchannel.ProofEnvelope) error {
	c.envelopes <- e
	return nil
}

func signSyntheticBoundInitial(t *testing.T, a syntheticConsentAS, e mcpconsent.BoundExpected, jti, mode string) string {
	t.Helper()
	p := e.Expected.Pending
	if delay := time.Until(p.CreatedAt.Truncate(time.Second).Add(time.Second)); delay > 0 {
		time.Sleep(delay + 10*time.Millisecond)
	}
	issued := time.Now().Truncate(time.Second)
	expiry := issued.Add(time.Minute)
	if expiry.After(p.ExpiresAt) {
		expiry = p.ExpiresAt.Truncate(time.Second)
	}
	claims := jwtv5.MapClaims{"iss": p.Principal.Issuer, "sub": p.Principal.Subject, "aud": []string{"urn:vault-chat:auth:mcp-bound-consent:v1"}, "iat": issued.Unix(), "exp": expiry.Unix(), "jti": jti, "purpose": "vault-mcp-bound-consent:v1", "client_id": p.Principal.ClientID, "resource": p.Principal.Resource, "intent_id": p.ID, "proposed_grant_id": p.ProposedGrantID, "owner_id": p.OwnerID, "agent_id": p.AgentID, "room_ids": p.RoomIDs, "scope": p.Scope, "grant_expires_at": p.GrantExpiresAt.UTC().Format(time.RFC3339Nano), "nonce_digest": base64.RawURLEncoding.EncodeToString(e.Expected.NonceDigest[:]), "transaction_id": e.TransactionID, "pending_created_at": p.CreatedAt.UTC().Format(time.RFC3339Nano), "pending_expires_at": p.ExpiresAt.UTC().Format(time.RFC3339Nano)}
	typ := "vault-mcp-bound-consent+jwt"
	if p.Renewal != (domain.MCPConsentRenewal{}) {
		typ = "vault-mcp-bound-consent-renewal+jwt"
		claims["aud"] = []string{"urn:vault-chat:auth:mcp-bound-consent-renewal:v1"}
		claims["purpose"] = "vault-mcp-bound-consent-renewal:v1"
		claims["prior_grant_id"] = p.Renewal.PriorGrantID
		claims["prior_epoch"] = p.Renewal.PriorEpoch
		claims["prior_version"] = p.Renewal.PriorVersion
	}
	switch mode {
	case "legacy":
		typ = "vault-mcp-consent+jwt"
		claims["aud"] = []string{"urn:vault-chat:auth:mcp-consent:v1"}
		claims["purpose"] = "vault-mcp-consent:v1"
		delete(claims, "transaction_id")
		delete(claims, "pending_created_at")
		delete(claims, "pending_expires_at")
	case "foreign_transaction":
		claims["transaction_id"] = uuid.NewString()
	case "expire_at_commit":
		// Whole-second assertion deadline only for the disposable test.
		claims["exp"] = issued.Add(5 * time.Second).Unix()
	}
	token := jwtv5.NewWithClaims(jwtv5.SigningMethodEdDSA, claims)
	token.Header["typ"] = typ
	token.Header["kid"] = "synthetic-key"
	raw, err := token.SignedString(a.private)
	require.NoError(t, err)
	return raw
}

func TestMCPASStartProofContextActualTLS(t *testing.T) {
	for _, scenario := range []string{"initial", "renewal_logout", "owner_credential_changed", "expired"} {
		t.Run(scenario, func(t *testing.T) { assertMCPASProofContext(t, scenario) })
	}
}

// The synthetic test explicitly invokes the internal repository only after
// the existing private TLS Handler returns admission-only 501. No public
// activation, real AS, human account or token issuance is exercised.
func TestMCPASStartBoundInitialTerminalActualSynthetic(t *testing.T) {
	for _, scenario := range []string{"terminal_invalid", "terminal_renewal", "terminal_logout", "terminal_owner_drift", "terminal_expiry", "terminal_replay", "terminal_rollback", "terminal_commit_expiry", "terminal_success"} {
		t.Run(scenario, func(t *testing.T) { assertMCPASProofContext(t, scenario) })
	}
}

func assertMCPASProofContext(t *testing.T, scenario string) {
	t.Helper()
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	repo, err := repository.NewMCPASTransactionRepository(runtime, f.owner.principal.Issuer, f.owner.principal.Resource)
	require.NoError(t, err)
	_, err = repo.ReadContext(ctx, backchannel.ContextEnvelope{})
	require.ErrorIs(t, err, backchannel.ErrDenied)
	// Known opaque handle in this disposable synthetic fixture only; the
	// production start path generates its secret independently.
	startID := uuid.NewString()
	handle := "mcp-as1." + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("t", 32)))
	digest, ok := backchannel.DigestTransaction(f.owner.principal.Issuer, handle)
	require.True(t, ok)
	readbackOptions := pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}
	readback := func() (boundReadbackReceipt, error) {
		return syntheticBoundReadback(ctx, runtime, digest[:], f.owner.principal.Issuer, f.owner.principal.Resource, readbackOptions)
	}
	denyReadback := func() {
		t.Helper()
		_, readErr := readback()
		require.ErrorIs(t, readErr, pgx.ErrNoRows)
	}
	if strings.HasPrefix(scenario, "terminal_") {
		denyReadback() // no AS start exists
	}
	lifetime := "5 minutes"
	if scenario == "expired" || scenario == "terminal_expiry" {
		lifetime = "4 seconds"
	}
	_, err = pool.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
SELECT $1::uuid,$2,$3::uuid,$4::uuid,mcp_agent_principal_digest($5,$6,$7,$8),3,'mcp:read',ts.now+$9::interval-interval '5 minutes',ts.now+$9::interval FROM ts`, startID, digest[:], f.owner.owner, f.owner.link, f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource, lifetime)
	require.NoError(t, err)
	const peer = "spiffe://issuer.example.test/mcp-context"
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, pub, key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cp, ck, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	uri, err := url.Parse(peer)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
	der, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, cp, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	capture := boundExpectedContextCapture{repo: repo, envelopes: make(chan backchannel.ContextEnvelope, 8)}
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	handler, err := backchannel.NewContextHandler(backchannel.ContextConfig{Trust: backchannel.Config{Enabled: true, Endpoint: "https://" + server.Listener.Addr().String() + backchannel.ContextPath, Issuer: f.owner.principal.Issuer, PeerURI: peer, Roots: roots, ActiveClientSPKIPins: [][32]byte{pin}}, Resource: f.owner.principal.Resource}, capture)
	require.NoError(t, err)
	proofCapture := boundSyntheticProofCapture{envelopes: make(chan backchannel.ProofEnvelope, 8)}
	var resultHandler, wrongResultHandler *backchannel.ResultHandler
	var wrongResultResource atomic.Bool
	if strings.HasPrefix(scenario, "terminal_readback_") {
		config := backchannel.ResultConfig{Trust: backchannel.Config{Enabled: true, Endpoint: "https://" + server.Listener.Addr().String() + backchannel.ResultPath, Issuer: f.owner.principal.Issuer, PeerURI: peer, Roots: roots, ActiveClientSPKIPins: [][32]byte{pin}}, Resource: f.owner.principal.Resource}
		resultHandler, err = backchannel.NewResultHandler(config, repo)
		require.NoError(t, err)
		config.Resource = "https://foreign.example.test/mcp"
		wrongResultHandler, err = backchannel.NewResultHandler(config, repo)
		require.NoError(t, err)
	}
	if strings.HasPrefix(scenario, "terminal_") {
		proofHandler, err := backchannel.NewHandler(backchannel.Config{Enabled: true, Endpoint: "https://" + server.Listener.Addr().String() + backchannel.ProofPath, Issuer: f.owner.principal.Issuer, PeerURI: peer, Roots: roots, ActiveClientSPKIPins: [][32]byte{pin}}, proofCapture)
		require.NoError(t, err)
		server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == backchannel.ResultPath && resultHandler != nil {
				if wrongResultResource.Load() {
					wrongResultHandler.ServeHTTP(w, r)
				} else {
					resultHandler.ServeHTTP(w, r)
				}
				return
			}
			if r.URL.Path == backchannel.ProofPath {
				proofHandler.ServeHTTP(w, r)
				return
			}
			handler.ServeHTTP(w, r)
		})
	} else {
		server.Config.Handler = handler
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	hc := *server.Client()
	tr := hc.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.MinVersion = tls.VersionTLS13
	tr.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{der, ca.Raw}, PrivateKey: ck}}
	hc.Transport = tr
	hc.Timeout = 5 * time.Second
	defer tr.CloseIdleConnections()
	post := func(handle string, expected int) map[string]any {
		t.Helper()
		body, err := json.Marshal(map[string]string{"transaction_handle": handle})
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+backchannel.ContextPath, bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, expected, resp.StatusCode, string(raw))
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		require.NotContains(t, string(raw), handle)
		var out map[string]any
		require.NoError(t, json.Unmarshal(raw, &out))
		return out
	}
	postResult := func(handle string, expected int) map[string]any {
		t.Helper()
		body, err := json.Marshal(map[string]string{"transaction_handle": handle})
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+backchannel.ResultPath, bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, expected, resp.StatusCode, string(raw))
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		require.NotContains(t, string(raw), handle)
		var out map[string]any
		require.NoError(t, json.Unmarshal(raw, &out))
		if expected != http.StatusOK {
			require.Equal(t, map[string]any{"error": "backchannel_denied"}, out)
		}
		return out
	}
	post(handle, 403)
	if resultHandler != nil {
		_, err := repo.ReadResult(ctx, backchannel.ResultEnvelope{})
		require.ErrorIs(t, err, backchannel.ErrDenied)
		postResult(handle, http.StatusForbidden)
	}
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	users := repository.NewUserRepository(runtime)
	sessions := repository.NewSessionRepository(runtime)
	hasher := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	const password = "synthetic-as-context-password"
	hash, err := hasher.Hash(password)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
	require.NoError(t, err)
	u, err := users.GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(u.ID, u.Email, u.Username, f.session)
	require.NoError(t, err)
	store := newReviewStore(t, runtime)
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	request := domain.MCPBoundReviewRequest{TransactionID: startID, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt}
	wantGrants := 0
	if scenario == "renewal_logout" || scenario == "terminal_renewal" {
		grants := repository.NewMCPGrantRepository(runtime)
		old, err := grants.Create(ctx, f.owner.owner, f.owner.request)
		require.NoError(t, err)
		require.NoError(t, grants.Revoke(ctx, old.OwnerID, old.ID))
		renewal := renewalRequestForFixture(f, 2)
		request.Prior = renewal.Prior
		request.RoomIDs = renewal.Consent.RoomIDs
		wantGrants = 1
	}
	review, challenge, err := svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, request)
	require.NoError(t, err)
	post(handle, 403)
	if resultHandler != nil {
		postResult(handle, http.StatusForbidden)
	}
	if strings.HasPrefix(scenario, "terminal_") {
		denyReadback() // review only
	}
	result, err := svc.ConfirmMCPBoundReviewToPending(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.NoError(t, err)
	var grantID string
	var nonce []byte
	var created, expiry time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT proposed_grant_id::text,nonce_digest,created_at,expires_at FROM mcp_pending_consents WHERE id=$1::uuid", result.PendingID).Scan(&grantID, &nonce, &created, &expiry))
	out := post(handle, 200)
	if resultHandler != nil {
		postResult(handle, http.StatusForbidden) // pending is not a terminal result
	}
	envelope := <-capture.envelopes
	_, err = repo.ReadBoundExpected(ctx, backchannel.ContextEnvelope{})
	require.ErrorIs(t, err, backchannel.ErrDenied)
	snapshot, err := repo.ReadBoundExpected(ctx, envelope)
	require.NoError(t, err)
	require.NoError(t, repo.RecheckBoundExpected(ctx, envelope, snapshot))
	expected := snapshot.Expected()
	require.Equal(t, startID, expected.TransactionID)
	require.Equal(t, result.PendingID, expected.Expected.Pending.ID)
	require.Equal(t, grantID, expected.Expected.Pending.ProposedGrantID)
	require.Equal(t, f.owner.owner, expected.Expected.Pending.OwnerID)
	require.Equal(t, request.RoomIDs, expected.Expected.Pending.RoomIDs)
	require.Equal(t, request.Prior, expected.Expected.Pending.Renewal)
	require.Equal(t, nonce, expected.Expected.NonceDigest[:])
	require.Equal(t, domain.MCPCurrentPasswordConfirmation, expected.Expected.Pending.OwnerConfirmationMethod)
	require.False(t, expected.Expected.Pending.OwnerPasswordVerifiedAt.IsZero())
	require.True(t, expected.Expected.Pending.OwnerConfirmedAt.Equal(created))
	require.NotContains(t, fmt.Sprintf("%+v", snapshot), f.owner.owner)
	_, marshalErr := json.Marshal(snapshot)
	require.Error(t, marshalErr)
	expected.Expected.Pending.RoomIDs[0] = uuid.NewString()
	require.Equal(t, request.RoomIDs, snapshot.Expected().Expected.Pending.RoomIDs)
	if scenario == "renewal_logout" || scenario == "terminal_renewal" {
		require.Len(t, out, 18)
		require.Equal(t, request.Prior.PriorGrantID, out["prior_grant_id"])
		require.Equal(t, float64(request.Prior.PriorEpoch), out["prior_epoch"])
		require.Equal(t, float64(request.Prior.PriorVersion), out["prior_version"])
	} else {
		require.Len(t, out, 15)
	}
	require.Equal(t, startID, out["transaction_id"])
	require.Equal(t, result.PendingID, out["intent_id"])
	require.Equal(t, grantID, out["proposed_grant_id"])
	require.Equal(t, f.owner.owner, out["owner_id"])
	require.Equal(t, f.owner.agent, out["agent_id"])
	require.Equal(t, f.owner.principal.Issuer, out["issuer"])
	require.Equal(t, f.owner.principal.Subject, out["subject"])
	require.Equal(t, f.owner.principal.ClientID, out["client_id"])
	require.Equal(t, f.owner.principal.Resource, out["resource"])
	require.Equal(t, "mcp:read", out["scope"])
	require.Equal(t, base64.RawURLEncoding.EncodeToString(nonce), out["nonce_digest"])
	for _, field := range []string{"password", "owner_credential_version", "session_family_id", "transaction_handle", "raw_nonce", "access_token", "grant_id"} {
		require.NotContains(t, out, field)
	}
	rooms := make([]any, len(request.RoomIDs))
	for i, room := range request.RoomIDs {
		rooms[i] = room
	}
	require.Equal(t, rooms, out["room_ids"])
	for key, want := range map[string]time.Time{"grant_expires_at": review.Request.Consent.GrantExpiresAt, "pending_created_at": created, "pending_expires_at": expiry} {
		got, err := time.Parse(time.RFC3339Nano, out[key].(string))
		require.NoError(t, err)
		require.True(t, want.Equal(got))
	}
	// New provenance remains disabled; attempts never consume replay or
	// create a grant. Two independent runtime requests using current bound
	// pending identifiers must both fail, preserving the original state.
	if scenario == "initial" || scenario == "renewal_logout" {
		const insertReplay = `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at) VALUES($1,$2::uuid,$3::uuid,clock_timestamp(),clock_timestamp()+interval '1 minute')`
		replayDigest := sha256.Sum256([]byte(result.PendingID))
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				_, insertErr := runtime.Exec(ctx, insertReplay, replayDigest[:], result.PendingID, grantID)
				errs <- insertErr
			}()
		}
		for range 2 {
			expectMCPConstraint(t, <-errs)
		}
		_, privilegedErr := runtime.Exec(ctx, `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at,as_transaction_id,as_review_id) VALUES($1,$2::uuid,$3::uuid,clock_timestamp(),clock_timestamp()+interval '1 minute',$4::uuid,$5::uuid)`, replayDigest[:], result.PendingID, grantID, startID, review.ID)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, privilegedErr, &pgErr)
		require.Equal(t, "42501", pgErr.Code)
		// Even the synthetic migration owner cannot insert bound provenance
		// while disabled, independent of application DB privileges.
		_, disabledErr := pool.Exec(ctx, `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at,as_transaction_id,as_review_id) VALUES($1,$2::uuid,$3::uuid,clock_timestamp(),clock_timestamp()+interval '1 minute',$4::uuid,$5::uuid)`, replayDigest[:], uuid.NewString(), uuid.NewString(), startID, review.ID)
		expectMCPConstraint(t, disabledErr)
		if scenario == "renewal_logout" {
			var version int64
			renewalErr := runtime.QueryRow(ctx, `SELECT grant_version FROM public.mcp_insert_renewal_grant($1::uuid,$2::bytea,clock_timestamp())`, result.PendingID, replayDigest[:]).Scan(&version)
			expectMCPConstraint(t, renewalErr)
			// On this disposable DB only, roll back a simulated dirty downgrade
			// and reapply. Historical prior ID satisfies the existing epoch FK;
			// the bound intent mismatch must prevent silent provenance blessing.
			down, readErr := migrations.AuthFS.ReadFile("auth/0035_mcp_bound_replay_provenance.down.sql")
			require.NoError(t, readErr)
			up, readErr := migrations.AuthFS.ReadFile("auth/0035_mcp_bound_replay_provenance.up.sql")
			require.NoError(t, readErr)
			dirty, beginErr := pool.Begin(ctx)
			require.NoError(t, beginErr)
			defer func() { _ = dirty.Rollback(ctx) }()
			for _, name := range []string{"auth/0037_mcp_bound_initial_terminal.down.sql", "auth/0036_mcp_bound_storage_reciprocal.down.sql"} {
				sql, readErr := migrations.AuthFS.ReadFile(name)
				require.NoError(t, readErr)
				_, downErr := dirty.Exec(ctx, string(sql))
				require.NoError(t, downErr)
			}
			_, migrationErr := dirty.Exec(ctx, string(down))
			require.NoError(t, migrationErr)
			_, migrationErr = dirty.Exec(ctx, insertReplay, replayDigest[:], result.PendingID, request.Prior.PriorGrantID)
			require.NoError(t, migrationErr)
			_, migrationErr = dirty.Exec(ctx, "SET CONSTRAINTS ALL IMMEDIATE")
			require.NoError(t, migrationErr)
			_, migrationErr = dirty.Exec(ctx, string(up))
			expectMCPConstraint(t, migrationErr)
			require.NoError(t, dirty.Rollback(ctx))
		}
		var replayCount int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid OR digest=$2`, result.PendingID, replayDigest[:]).Scan(&replayCount))
		require.Zero(t, replayCount)
	}
	require.Equal(t, out, post(handle, 200))
	if strings.HasPrefix(scenario, "terminal_") {
		denyReadback() // pending only, never terminal
		as := newSyntheticConsentAS(t)
		redeemer, err := repository.NewMCPBoundInitialRedeemer(repo, as.verifier)
		require.NoError(t, err)
		_, err = redeemer.Redeem(ctx, backchannel.ProofEnvelope{})
		require.ErrorIs(t, err, backchannel.ErrDenied)
		jti := "synthetic-bound-terminal-" + uuid.NewString()
		captureProof := func(raw string) backchannel.ProofEnvelope {
			t.Helper()
			body, err := json.Marshal(map[string]string{"transaction_handle": handle, "assertion": raw})
			require.NoError(t, err)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+backchannel.ProofPath, bytes.NewReader(body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			resp, err := hc.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			response, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusNotImplemented, resp.StatusCode, string(response))
			require.NotContains(t, string(response), handle)
			require.NotContains(t, string(response), raw)
			return <-proofCapture.envelopes
		}
		boundExpected := snapshot.Expected()
		raw := signSyntheticBoundInitial(t, as, boundExpected, jti, "")
		envelope := captureProof(raw)
		replay := replayDigestForTest(jti)
		assertState := func(terminal bool) {
			t.Helper()
			var n int
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants WHERE id=$1::uuid`, grantID).Scan(&n))
			if terminal {
				require.Equal(t, 1, n)
			} else {
				require.Zero(t, n)
			}
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grant_epochs WHERE grant_id=$1::uuid`, grantID).Scan(&n))
			if terminal {
				require.Equal(t, 1, n)
			} else {
				require.Zero(t, n)
			}
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid AND digest=$2 AND as_transaction_id=$3::uuid AND as_review_id=$4::uuid AND proposed_grant_id=$5::uuid`, result.PendingID, replay[:], startID, review.ID, grantID).Scan(&n))
			if terminal {
				require.Equal(t, 1, n)
			} else {
				require.Zero(t, n)
			}
			var redeemed bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT redeemed_at IS NOT NULL AND assertion_replay_digest=$2 FROM mcp_pending_consents WHERE id=$1::uuid`, result.PendingID, replay[:]).Scan(&redeemed))
			require.Equal(t, terminal, redeemed)
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1::uuid`, f.owner.agent).Scan(&n))
			require.Zero(t, n)
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE agent_user_id=$1::uuid`, f.owner.agent).Scan(&n))
			require.Zero(t, n)
		}
		assertState(false) // actual TLS admission does not write.
		denyReadback()     // actual proof admission 501 is nonauthorizing
		if resultHandler != nil {
			postResult(handle, http.StatusForbidden) // admission-only proof
		}
		assertResultWire := func(read boundReadbackReceipt) {
			t.Helper()
			wire := postResult(handle, http.StatusOK)
			require.Len(t, wire, 9)
			require.Equal(t, read.transactionID, wire["transaction_id"])
			require.Equal(t, read.grantID, wire["grant_id"])
			require.Equal(t, read.agentID, wire["agent_id"])
			require.Equal(t, float64(1), wire["grant_version"])
			require.Equal(t, "mcp:read", wire["scope"])
			for key, want := range map[string]time.Time{"grant_created_at": read.createdAt, "grant_expires_at": read.expiresAt} {
				text, ok := wire[key].(string)
				require.True(t, ok)
				require.True(t, strings.HasSuffix(text, "Z"))
				got, err := time.Parse(time.RFC3339Nano, text)
				require.NoError(t, err)
				require.True(t, got.Equal(want))
			}
			observedText, ok := wire["observed_at"].(string)
			require.True(t, ok)
			validText, ok := wire["valid_until"].(string)
			require.True(t, ok)
			require.True(t, strings.HasSuffix(observedText, "Z") && strings.HasSuffix(validText, "Z"))
			observed, err := time.Parse(time.RFC3339Nano, observedText)
			require.NoError(t, err)
			valid, err := time.Parse(time.RFC3339Nano, validText)
			require.NoError(t, err)
			require.False(t, observed.Before(read.observedAt))
			require.True(t, valid.After(observed))
			require.False(t, valid.After(observed.Add(10*time.Second)))
			require.False(t, valid.After(read.expiresAt))
		}
		switch scenario {
		case "terminal_invalid":
			_, err = newConsentRedeemer(t, runtime, as).Redeem(ctx, result.PendingID, raw)
			require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
			for _, mode := range []string{"legacy", "foreign_transaction"} {
				_, err = redeemer.Redeem(ctx, captureProof(signSyntheticBoundInitial(t, as, boundExpected, jti, mode)))
				require.ErrorIs(t, err, backchannel.ErrDenied)
			}
		case "terminal_renewal":
			_, err = redeemer.Redeem(ctx, envelope)
			require.ErrorIs(t, err, backchannel.ErrDenied)
		case "terminal_logout":
			require.NoError(t, sessions.RevokeFamily(ctx, f.owner.owner, f.session))
			_, err = redeemer.Redeem(ctx, envelope)
			require.ErrorIs(t, err, backchannel.ErrDenied)
		case "terminal_expiry", "terminal_owner_drift":
			// The signed assertion is verified before the repository waits on
			// this existing owner advisory lock. Revoke current authority or
			// let the real finite pending expire while that wait is observed.
			lock, lockErr := pool.Begin(ctx)
			require.NoError(t, lockErr)
			defer func() { _ = lock.Rollback(ctx) }()
			_, lockErr = lock.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:'||($1::uuid)::text,0))`, f.owner.owner)
			require.NoError(t, lockErr)
			waitCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, e := redeemer.Redeem(waitCtx, envelope); done <- e }()
			require.Eventually(t, func() bool {
				var waiting bool
				return pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND wait_event='advisory' AND query LIKE '%mcp_as_bound_expected%')`).Scan(&waiting) == nil && waiting
			}, time.Second, 10*time.Millisecond)
			if scenario == "terminal_owner_drift" {
				_, lockErr = lock.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid`, f.owner.owner)
				require.NoError(t, lockErr)
			} else {
				require.Eventually(t, func() bool {
					var expired bool
					return pool.QueryRow(ctx, `SELECT expires_at<=clock_timestamp() FROM mcp_pending_consents WHERE id=$1::uuid`, result.PendingID).Scan(&expired) == nil && expired
				}, 5*time.Second, 25*time.Millisecond)
			}
			require.NoError(t, lock.Commit(ctx))
			require.ErrorIs(t, <-done, backchannel.ErrDenied)
		case "terminal_replay":
			ordinary := seedPendingConsent(t, pool)
			ordinaryIntent, ordinaryNonce := beginPendingConsent(t, repository.NewMCPConsentRepository(runtime), ordinary)
			_, err = newConsentRedeemer(t, runtime, as).Redeem(ctx, ordinaryIntent.ID, as.sign(t, ordinaryIntent, ordinaryNonce, jti, time.Minute, nil))
			require.NoError(t, err)
			_, err = redeemer.Redeem(ctx, envelope)
			require.ErrorIs(t, err, backchannel.ErrDenied)
		case "terminal_rollback":
			// A privileged synthetic partial replay transaction cannot commit.
			partial, e := pool.Begin(ctx)
			require.NoError(t, e)
			defer func() { _ = partial.Rollback(ctx) }()
			_, e = partial.Exec(ctx, `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at,as_transaction_id,as_review_id) VALUES($1,$2::uuid,$3::uuid,clock_timestamp(),clock_timestamp()+interval '20 seconds',$4::uuid,$5::uuid)`, replay[:], result.PendingID, grantID, startID, review.ID)
			require.NoError(t, e)
			expectMCPConstraint(t, partial.Commit(ctx))
			assertState(false)
			// Force a late terminal update failure in the disposable fixture only.
			_, e = pool.Exec(ctx, `CREATE FUNCTION synthetic_bound_terminal_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic terminal rollback' USING ERRCODE='23514'; END; $$; CREATE TRIGGER synthetic_bound_terminal_fail BEFORE UPDATE ON mcp_pending_consents FOR EACH ROW WHEN(NEW.as_transaction_id IS NOT NULL AND NEW.redeemed_at IS NOT NULL) EXECUTE FUNCTION synthetic_bound_terminal_fail()`)
			require.NoError(t, e)
			defer func() {
				_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS synthetic_bound_terminal_fail ON mcp_pending_consents; DROP FUNCTION IF EXISTS synthetic_bound_terminal_fail()`)
			}()
			_, err = redeemer.Redeem(ctx, envelope)
			require.ErrorIs(t, err, backchannel.ErrDenied)
			assertState(false)
		case "terminal_commit_expiry", "terminal_readback_commit":
			// Explicitly exercise the private storage transaction using the
			// verified synthetic signature and exact Auth-owned snapshot.
			// Its successful statement must not mean a committed grant.
			mode := "expire_at_commit"
			if scenario == "terminal_readback_commit" {
				mode = ""
			}
			short := signSyntheticBoundInitial(t, as, boundExpected, jti, mode)
			shortEnvelope := captureProof(short)
			require.True(t, shortEnvelope.Verified())
			require.Equal(t, digest, shortEnvelope.TransactionDigest())
			evidence, verifyErr := as.verifier.VerifyBound(ctx, shortEnvelope.Assertion(), boundExpected)
			require.NoError(t, verifyErr)
			require.Equal(t, replay, evidence.ReplayDigest())
			proofNonce, proofReplay := evidence.NonceDigest(), evidence.ReplayDigest()
			tx, beginErr := runtime.Begin(ctx)
			require.NoError(t, beginErr)
			defer func() { _ = tx.Rollback(ctx) }()
			var written string
			var writtenVersion int64
			var writtenAt, writtenExpiry time.Time
			require.NoError(t, tx.QueryRow(ctx, `SELECT grant_id::text,grant_version,grant_created_at,grant_expires_at FROM public.mcp_commit_bound_initial($1,$2,$3,$4::uuid,$5::uuid,$6::uuid,$7::uuid,$8,$9,$10,$11)`, digest[:], f.owner.principal.Issuer, f.owner.principal.Resource, evidence.TransactionID(), review.ID, result.PendingID, grantID, proofNonce[:], proofReplay[:], evidence.IssuedAt(), evidence.ExpiresAt()).Scan(&written, &writtenVersion, &writtenAt, &writtenExpiry))
			require.Equal(t, grantID, written)
			require.EqualValues(t, 1, writtenVersion)
			require.True(t, writtenExpiry.Equal(review.Request.Consent.GrantExpiresAt))
			var complete bool
			require.NoError(t, tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mcp_pending_consents p JOIN mcp_consent_assertion_replays r ON r.digest=p.assertion_replay_digest AND r.intent_id=p.id AND r.proposed_grant_id=p.proposed_grant_id AND r.as_transaction_id=p.as_transaction_id AND r.as_review_id=p.as_review_id JOIN mcp_grants g ON g.id=p.proposed_grant_id JOIN mcp_grant_epochs epochs ON epochs.grant_id=g.id WHERE p.id=$1::uuid AND g.id=$2::uuid AND r.digest=$3 AND p.redeemed_at=$4 AND g.created_at=$4 AND g.version=1 AND epochs.epoch=1)`, result.PendingID, grantID, proofReplay[:], writtenAt).Scan(&complete))
			require.True(t, complete)
			// Independent DB clock/connection, not application sleep guesses.
			// Confirm it was still live after the complete statement, then
			// wait only until the actual signed expiry while holding the tx.
			var live bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp()<$1::timestamptz`, evidence.ExpiresAt()).Scan(&live))
			require.True(t, live)
			// The complete but uncommitted terminal is not observable from
			// a different read-only transaction, or the writer's own tx.
			denyReadback()
			var n int
			require.NoError(t, tx.QueryRow(ctx, `SELECT count(*) FROM public.mcp_read_bound_initial_result($1,$2,$3)`, digest[:], f.owner.principal.Issuer, f.owner.principal.Resource).Scan(&n))
			require.Zero(t, n)
			if scenario == "terminal_readback_commit" {
				postResult(handle, http.StatusForbidden) // complete but uncommitted writer
				require.NoError(t, tx.Commit(ctx))
				assertState(true)
				first, err := readback()
				require.NoError(t, err)
				assertSyntheticReadbackReceipt(t, first, startID, grantID, f.owner.agent, writtenAt, writtenExpiry)
				for _, deadline := range []time.Time{evidence.ExpiresAt(), expiry} {
					require.False(t, first.validUntil.After(deadline))
				}
				second, err := readback()
				require.NoError(t, err)
				assertSyntheticReadbackReceipt(t, second, startID, grantID, f.owner.agent, writtenAt, writtenExpiry)
				assertResultWire(second)
				assertResultWire(second) // independent read only, no repeat write
				wrongResultResource.Store(true)
				postResult(handle, http.StatusForbidden)
				wrongResultResource.Store(false)
				postResult("mcp-as1."+base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("w", 32))), http.StatusForbidden)
				foreignDigest := sha256.Sum256([]byte(uuid.NewString()))
				for _, args := range []struct {
					digest           []byte
					issuer, resource string
				}{
					{[]byte{1}, f.owner.principal.Issuer, f.owner.principal.Resource},
					{make([]byte, 32), f.owner.principal.Issuer, f.owner.principal.Resource},
					{foreignDigest[:], f.owner.principal.Issuer, f.owner.principal.Resource},
					{digest[:], "https://foreign.example.test", f.owner.principal.Resource},
					{digest[:], f.owner.principal.Issuer, "https://foreign.example.test/mcp"},
				} {
					_, err := syntheticBoundReadback(ctx, runtime, args.digest, args.issuer, args.resource, readbackOptions)
					require.ErrorIs(t, err, pgx.ErrNoRows)
				}
				for _, options := range []pgx.TxOptions{{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite}, {IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}} {
					_, err := syntheticBoundReadback(ctx, runtime, digest[:], f.owner.principal.Issuer, f.owner.principal.Resource, options)
					require.ErrorIs(t, err, pgx.ErrNoRows)
				}
				assertSyntheticReadbackRoleAndDown(t, pool, proofReplay[:])
				assertState(true) // repeated readbacks make no new effects.
				require.NoError(t, repository.NewMCPGrantRepository(runtime).Revoke(ctx, f.owner.owner, grantID))
				denyReadback()
				postResult(handle, http.StatusForbidden)
				return
			}
			require.Eventually(t, func() bool {
				var expired bool
				return pool.QueryRow(ctx, `SELECT clock_timestamp()>=$1::timestamptz`, evidence.ExpiresAt()).Scan(&expired) == nil && expired
			}, 6*time.Second, 20*time.Millisecond)
			commitErr := tx.Commit(ctx)
			var constraintErr *pgconn.PgError
			require.ErrorAs(t, commitErr, &constraintErr)
			require.Equal(t, "23514", constraintErr.Code)
			require.Equal(t, "MCP bound initial terminal incomplete", constraintErr.Message)
			assertState(false)
		case "terminal_readback_logout", "terminal_readback_cv", "terminal_readback_link", "terminal_readback_device", "terminal_readback_expiry":
			proof := envelope
			if scenario == "terminal_readback_expiry" {
				proof = captureProof(signSyntheticBoundInitial(t, as, boundExpected, jti, "expire_at_commit"))
			}
			receipt, err := redeemer.Redeem(ctx, proof)
			require.NoError(t, err)
			assertState(true)
			read, err := readback()
			require.NoError(t, err)
			assertSyntheticReadbackReceipt(t, read, startID, grantID, f.owner.agent, receipt.CreatedAt, receipt.ExpiresAt)
			assertResultWire(read)
			switch scenario {
			case "terminal_readback_logout":
				require.NoError(t, sessions.RevokeFamily(ctx, f.owner.owner, f.session))
			case "terminal_readback_cv":
				_, err = pool.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid`, f.owner.owner)
			case "terminal_readback_link":
				_, err = pool.Exec(ctx, `UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid`, f.owner.link)
			case "terminal_readback_device":
				keyDigest := sha256.Sum256([]byte(uuid.NewString()))
				_, err = pool.Exec(ctx, `INSERT INTO devices(user_id,device_id,algorithm,public_key,enrolled_session_id,created_at,revoked_at) VALUES($1::uuid,$2::uuid,'ed25519',$3,$4::uuid,clock_timestamp()-interval '1 second',clock_timestamp())`, f.owner.owner, uuid.NewString(), keyDigest[:], f.session)
			case "terminal_readback_expiry":
				var proofExpiry time.Time
				require.NoError(t, pool.QueryRow(ctx, `SELECT assertion_expires_at FROM mcp_consent_assertion_replays WHERE digest=$1`, replay[:]).Scan(&proofExpiry))
				require.False(t, read.validUntil.After(proofExpiry))
				require.Eventually(t, func() bool {
					var expired bool
					return pool.QueryRow(ctx, `SELECT clock_timestamp()>=$1::timestamptz`, proofExpiry).Scan(&expired) == nil && expired
				}, 6*time.Second, 20*time.Millisecond)
			}
			require.NoError(t, err)
			denyReadback()
			postResult(handle, http.StatusForbidden)
			return
		case "terminal_success":
			type outcome struct {
				receipt *repository.BoundInitialReceipt
				err     error
			}
			results := make(chan outcome, 2)
			for range 2 {
				go func() { receipt, err := redeemer.Redeem(ctx, envelope); results <- outcome{receipt, err} }()
			}
			successes := 0
			for range 2 {
				v := <-results
				if v.err == nil {
					successes++
					require.Equal(t, grantID, v.receipt.GrantID)
					require.EqualValues(t, 1, v.receipt.Version)
					require.True(t, v.receipt.ExpiresAt.Equal(review.Request.Consent.GrantExpiresAt))
				} else {
					require.ErrorIs(t, v.err, backchannel.ErrDenied)
				}
			}
			require.Equal(t, 1, successes)
			assertState(true)
			post(handle, 403)
			var exactGrant bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT owner_user_id=$2::uuid AND agent_user_id=$3::uuid AND scope='mcp:read' AND room_ids=$4::uuid[] AND epoch=1 FROM mcp_grants WHERE id=$1::uuid`, grantID, f.owner.owner, f.owner.agent, request.RoomIDs).Scan(&exactGrant))
			require.True(t, exactGrant)
			_, err = runtime.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", f.owner.owner)
			require.NoError(t, err)
			denyReadback() // genuine deletion cannot resurrect a result
			var retained bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mcp_consent_assertion_replays WHERE digest=$1 AND as_transaction_id=$2::uuid AND as_review_id=$3::uuid)`, replay[:], startID, review.ID).Scan(&retained))
			require.True(t, retained)
			down, err := migrations.AuthFS.ReadFile("auth/0037_mcp_bound_initial_terminal.down.sql")
			require.NoError(t, err)
			_, err = pool.Exec(ctx, string(down))
			expectMCPConstraint(t, err)
			return
		}
		assertState(false)
		denyReadback() // invalid/rolled-back/renewal terminal never visible
		return
	}
	post("mcp-as1."+base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("w", 32))), 403)
	switch scenario {
	case "initial":
		_, err = pool.Exec(ctx, "UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid", f.owner.link)
	case "renewal_logout":
		err = sessions.RevokeFamily(ctx, f.owner.owner, f.session)
	case "owner_credential_changed":
		_, err = pool.Exec(ctx, "UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid", f.owner.owner)
	case "expired":
		// Prove the recheck crosses an actual owner-lock wait before the
		// authoritative pending/AS expiry, without changing any deadline.
		lock, lockErr := pool.Begin(ctx)
		require.NoError(t, lockErr)
		defer func() { _ = lock.Rollback(ctx) }()
		_, lockErr = lock.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:'||($1::uuid)::text,0))`, f.owner.owner)
		require.NoError(t, lockErr)
		recheckCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- repo.RecheckBoundExpected(recheckCtx, envelope, snapshot) }()
		require.Eventually(t, func() bool {
			var waiting bool
			return pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND wait_event='advisory' AND query LIKE '%mcp_as_bound_expected%')`).Scan(&waiting) == nil && waiting
		}, time.Second, 10*time.Millisecond)
		require.Eventually(t, func() bool {
			var expired bool
			return pool.QueryRow(ctx, "SELECT expires_at<=clock_timestamp() FROM mcp_pending_consents WHERE id=$1::uuid", result.PendingID).Scan(&expired) == nil && expired
		}, 5*time.Second, 25*time.Millisecond)
		require.NoError(t, lock.Commit(ctx))
		require.ErrorIs(t, <-done, backchannel.ErrDenied)
	}
	require.NoError(t, err)
	post(handle, 403)
	_, err = repo.ReadBoundExpected(ctx, envelope)
	require.ErrorIs(t, err, backchannel.ErrDenied)
	require.ErrorIs(t, repo.RecheckBoundExpected(ctx, envelope, snapshot), backchannel.ErrDenied)
	for _, table := range []string{"mcp_grants", "mcp_read_capabilities"} {
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n))
		if table == "mcp_grants" {
			require.Equal(t, wantGrants, n)
		} else {
			require.Zero(t, n)
		}
	}
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE id=$1::uuid AND redeemed_at IS NULL", result.PendingID).Scan(&n))
	require.Equal(t, 1, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE id=$1::uuid", grantID).Scan(&n))
	require.Zero(t, n)
}
