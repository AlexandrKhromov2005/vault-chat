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
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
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

func TestMCPASStartProofContextActualTLS(t *testing.T) {
	for _, scenario := range []string{"initial", "renewal_logout", "owner_credential_changed", "expired"} {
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
	lifetime := "5 minutes"
	if scenario == "expired" {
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
	server.Config.Handler = handler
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
	post(handle, 403)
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
	if scenario == "renewal_logout" {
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
	result, err := svc.ConfirmMCPBoundReviewToPending(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.NoError(t, err)
	var grantID string
	var nonce []byte
	var created, expiry time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT proposed_grant_id::text,nonce_digest,created_at,expires_at FROM mcp_pending_consents WHERE id=$1::uuid", result.PendingID).Scan(&grantID, &nonce, &created, &expiry))
	out := post(handle, 200)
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
	if scenario == "renewal_logout" {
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
