package integration

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/backchannel"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func TestMCPASStartActualTLSCurrentLink(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedMCPGrant(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	repo, err := repository.NewMCPASTransactionRepository(runtime, f.principal.Issuer, f.principal.Resource)
	require.NoError(t, err)
	_, err = repo.Start(ctx, backchannel.StartEnvelope{})
	require.ErrorIs(t, err, backchannel.ErrDenied)
	const peer = "spiffe://issuer.example.test/mcp-start"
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
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	h, err := backchannel.NewStartHandler(backchannel.StartConfig{Trust: backchannel.Config{Enabled: true, Endpoint: "https://" + server.Listener.Addr().String() + backchannel.StartPath, Issuer: f.principal.Issuer, PeerURI: peer, Roots: roots, ActiveClientSPKIPins: [][32]byte{pin}}, Resource: f.principal.Resource}, repo)
	require.NoError(t, err)
	server.Config.Handler = h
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
	requestBody := func(subject, client, resource, scope string) []byte {
		raw, err := json.Marshal(map[string]string{"subject": subject, "client_id": client, "resource": resource, "scope": scope})
		require.NoError(t, err)
		return raw
	}
	type result struct {
		code int
		body []byte
		err  error
	}
	post := func(body []byte) result {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+backchannel.StartPath, bytes.NewReader(body))
		if err != nil {
			return result{err: err}
		}
		r.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(r)
		if err != nil {
			return result{err: err}
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		return result{resp.StatusCode, raw, err}
	}
	for _, body := range [][]byte{requestBody("foreign-subject", f.principal.ClientID, f.principal.Resource, "mcp:read"), requestBody(f.principal.Subject, "foreign-client", f.principal.Resource, "mcp:read")} {
		out := post(body)
		require.NoError(t, out.err)
		require.Equal(t, 403, out.code)
	}
	body := requestBody(f.principal.Subject, f.principal.ClientID, f.principal.Resource, "mcp:read")
	// Stage P can represent this scope in storage, but the live private
	// start contract remains metadata-only until explicit consent is ready.
	preview := post(requestBody(f.principal.Subject, f.principal.ClientID, f.principal.Resource, "mcp:messages:read"))
	require.NoError(t, preview.err)
	require.Equal(t, http.StatusBadRequest, preview.code)
	var previewRows int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_as_transactions WHERE principal_link_id=$1::uuid`, f.link).Scan(&previewRows))
	require.Zero(t, previewRows)
	outcomes := make(chan result, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { outcomes <- post(body) })
	}
	wg.Wait()
	close(outcomes)
	var accepted []byte
	denied := 0
	for out := range outcomes {
		require.NoError(t, out.err)
		if out.code == 201 {
			require.Nil(t, accepted)
			accepted = out.body
		} else {
			require.Equal(t, 403, out.code)
			denied++
		}
	}
	require.Equal(t, 1, denied)
	require.NotEmpty(t, accepted)
	var wire struct {
		ID      string    `json:"transaction_id"`
		Handle  string    `json:"transaction_handle"`
		Expires time.Time `json:"expires_at"`
	}
	require.NoError(t, json.Unmarshal(accepted, &wire))
	digest, ok := backchannel.DigestTransaction(f.principal.Issuer, wire.Handle)
	require.True(t, ok)
	var owner, link string
	var stored []byte
	var cv int64
	var expiry time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT owner_user_id::text,principal_link_id::text,handle_digest,owner_credential_version,expires_at FROM mcp_as_transactions WHERE id=$1::uuid`, wire.ID).Scan(&owner, &link, &stored, &cv, &expiry))
	require.Equal(t, f.owner, owner)
	require.Equal(t, f.link, link)
	require.Equal(t, digest[:], stored)
	require.EqualValues(t, 3, cv)
	require.True(t, expiry.Equal(wire.Expires))
	require.NotContains(t, string(accepted), f.owner)
	require.NotContains(t, string(accepted), f.agent)
	require.NotContains(t, string(accepted), "nonce")
	for _, q := range []string{"SELECT count(*) FROM mcp_as_transactions", "UPDATE mcp_as_transactions SET expires_at=clock_timestamp()", "DELETE FROM mcp_as_transactions", "TRUNCATE mcp_as_transactions"} {
		_, err = runtime.Exec(ctx, q)
		require.Error(t, err)
	}
	var n int
	for _, table := range []string{"mcp_owner_reviews", "mcp_pending_consents", "mcp_grants", "sessions"} {
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n))
		require.Zero(t, n)
	}
	// Current-link revocation is rechecked under the same owner advisory lock.
	foreign := seedMCPGrant(t, pool)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:'||($1::uuid)::text,0))`, foreign.owner)
	require.NoError(t, err)
	waitBody := requestBody(foreign.principal.Subject, foreign.principal.ClientID, foreign.principal.Resource, "mcp:read")
	done := make(chan result, 1)
	go func() { done <- post(waitBody) }()
	time.Sleep(50 * time.Millisecond)
	_, err = tx.Exec(ctx, "UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid", foreign.link)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	blocked := <-done
	require.NoError(t, blocked.err)
	require.Equal(t, 403, blocked.code)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_as_transactions WHERE owner_user_id=$1::uuid", foreign.owner).Scan(&n))
	require.Zero(t, n)
	changed := seedMCPGrant(t, pool)
	_, err = pool.Exec(ctx, "UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid", changed.owner)
	require.NoError(t, err)
	stale := post(requestBody(changed.principal.Subject, changed.principal.ClientID, changed.principal.Resource, "mcp:read"))
	require.NoError(t, stale.err)
	require.Equal(t, 403, stale.code)
	// Synthetic DB receipt fault: the real definer still allocates a row,
	// but its returned expiry disagrees with Auth's clock. This test-only
	// return expression is restored before any other case. No application deadline is
	// changed, and the repository must roll back the real allocation.
	receiptFault := seedMCPGrant(t, pool)
	func() {
		var original string
		require.NoError(t, pool.QueryRow(ctx, `SELECT pg_get_functiondef('mcp_start_as_transaction(uuid,bytea,text,text,text,text)'::regprocedure)`).Scan(&original))
		const receipt = "RETURN QUERY SELECT p_id,ts+interval '5 minutes';"
		require.Equal(t, 1, strings.Count(original, receipt))
		fault := strings.Replace(original, receipt, "RETURN QUERY SELECT p_id,ts+interval '65 minutes';", 1)
		_, err := pool.Exec(ctx, fault)
		require.NoError(t, err)
		defer func() {
			_, restoreError := pool.Exec(ctx, original)
			require.NoError(t, restoreError)
		}()
		out := post(requestBody(receiptFault.principal.Subject, receiptFault.principal.ClientID, receiptFault.principal.Resource, "mcp:read"))
		require.NoError(t, out.err)
		require.Equal(t, 503, out.code)
		require.NotContains(t, string(out.body), "transaction_handle")
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_as_transactions WHERE owner_user_id=$1::uuid", receiptFault.owner).Scan(&n))
		require.Zero(t, n)
	}()
	// A separate explicit synthetic attempt after restoration is accepted;
	// no hidden attempt by the repository can have consumed the link slot.
	out := post(requestBody(receiptFault.principal.Subject, receiptFault.principal.ClientID, receiptFault.principal.Resource, "mcp:read"))
	require.NoError(t, out.err)
	require.Equal(t, 201, out.code)
	// The same human can have distinct verified links, but at most eight
	// finite open transactions, including the first accepted request.
	for i := 0; i < 8; i++ {
		clientID := uuid.NewString()
		_, err = pool.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, uuid.NewString(), f.owner, f.principal.Issuer, f.principal.Subject, clientID, f.principal.Resource)
		require.NoError(t, err)
		out := post(requestBody(f.principal.Subject, clientID, f.principal.Resource, "mcp:read"))
		require.NoError(t, out.err)
		if i < 7 {
			require.Equal(t, 201, out.code)
		} else {
			require.Equal(t, 403, out.code)
		}
	}
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_as_transactions WHERE owner_user_id=$1::uuid", f.owner).Scan(&n))
	require.Equal(t, 8, n)
	// A previously expired synthetic row is reclaimable, not an existing handle.
	expired := seedMCPGrant(t, pool)
	oldID := uuid.NewString()
	oldDigest := sha256.Sum256([]byte("synthetic-expired-start"))
	_, err = pool.Exec(ctx, `INSERT INTO mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
 SELECT $1::uuid,$2,$3::uuid,$4::uuid,mcp_agent_principal_digest($5,$6,$7,$8),3,'mcp:read',ts.now-interval '6 minutes',ts.now-interval '1 minute' FROM (SELECT clock_timestamp() AS now) ts`, oldID, oldDigest[:], expired.owner, expired.link, expired.principal.Issuer, expired.principal.Subject, expired.principal.ClientID, expired.principal.Resource)
	require.NoError(t, err)
	reclaimed := post(requestBody(expired.principal.Subject, expired.principal.ClientID, expired.principal.Resource, "mcp:read"))
	require.NoError(t, reclaimed.err)
	require.Equal(t, 201, reclaimed.code)
	require.NotContains(t, string(reclaimed.body), oldID)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_as_transactions WHERE id=$1::uuid", oldID).Scan(&n))
	require.Zero(t, n)
	down, err := migrations.AuthFS.ReadFile("auth/0025_mcp_as_transaction_start.down.sql")
	require.NoError(t, err)
	guard, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = guard.Exec(ctx, string(down))
	require.ErrorContains(t, err, "MCP AS transactions still active")
	require.NoError(t, guard.Rollback(ctx))
	require.False(t, strings.Contains(string(accepted), "password"))
}

func TestMCPASStartGlobalStoredCapacityAndBoundedCleanup(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	// Populate the disposable DB with 512 synthetic verified human owners,
	// each with eight distinct links. No agent, session, password hash work,
	// grant, or real credential is needed for the nonauthorizing start state.
	_, err := pool.Exec(ctx, `INSERT INTO users(id,email,username,password_hash,email_verified_at,credential_version)
SELECT md5('as-global-owner-'||i)::uuid,'as-global-'||i||'@example.invalid','asglobal'||i,'synthetic-human-hash',clock_timestamp(),3 FROM generate_series(1,512) i`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
SELECT md5('as-global-link-'||i)::uuid,md5('as-global-owner-'||((i-1)/8+1))::uuid,$1,'as-global-subject-'||i,'synthetic-client',$2,3 FROM generate_series(1,4096) i`, mcpTestIssuer, mcpTestResource)
	require.NoError(t, err)
	first := seedMCPGrant(t, pool)
	second := seedMCPGrant(t, pool)
	populate := func(expired int) {
		t.Helper()
		_, err := pool.Exec(ctx, `INSERT INTO mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
SELECT md5('as-global-tx-'||i)::uuid,decode(md5('as-global-digest-a-'||i)||md5('as-global-digest-b-'||i),'hex'),l.owner_user_id,l.id,mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri),3,'mcp:read',ts.created,ts.created+interval '5 minutes'
FROM generate_series(1,4095) i JOIN mcp_principal_links l ON l.id=md5('as-global-link-'||i)::uuid
CROSS JOIN LATERAL (SELECT statement_timestamp()-CASE WHEN i<=$1 THEN interval '6 minutes' ELSE interval '1 minute' END AS created) ts`, expired)
		require.NoError(t, err)
	}
	count := func() (int, int) {
		t.Helper()
		var stored, expired int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE expires_at<=clock_timestamp()) FROM mcp_as_transactions`).Scan(&stored, &expired))
		return stored, expired
	}
	admit := func(f mcpGrantFixture) int {
		t.Helper()
		id := uuid.NewString()
		digest := sha256.Sum256([]byte(id))
		var admitted int
		require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, id, digest[:], f.principal.Issuer, f.principal.Subject, f.principal.ClientID, f.principal.Resource).Scan(&admitted))
		return admitted
	}
	populate(0)
	require.Equal(t, 1, admit(first))
	stored, expired := count()
	require.Equal(t, 4096, stored)
	require.Zero(t, expired)
	require.Zero(t, admit(second))
	stored, expired = count()
	require.Equal(t, 4096, stored)
	require.Zero(t, expired)

	// Only the synthetic fixture administrator resets this ephemeral table;
	// runtime direct mutation was already proven denied. Recreate 129 expired
	// rows so the real runtime operation must clean exactly 128 per admission.
	_, err = pool.Exec(ctx, `TRUNCATE mcp_as_transactions`)
	require.NoError(t, err)
	populate(129)
	stored, expired = count()
	require.Equal(t, 4095, stored)
	require.Equal(t, 129, expired)
	require.Equal(t, 1, admit(first))
	stored, expired = count()
	require.Equal(t, 4095-128+1, stored)
	require.Equal(t, 1, expired)
	require.Equal(t, 1, admit(second))
	stored, expired = count()
	require.Equal(t, 4095-128+1, stored)
	require.Zero(t, expired)
}
