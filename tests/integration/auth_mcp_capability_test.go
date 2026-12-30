package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp/httpserver"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

type mcpSyntheticVerifier struct {
	claims httpserver.Claims
	calls  atomic.Int32
	fail   bool
}

func (v *mcpSyntheticVerifier) Verify(_ context.Context, bearer string) (httpserver.Claims, error) {
	v.calls.Add(1)
	if v.fail || bearer != "synthetic-oauth-only" {
		return httpserver.Claims{}, errors.New("synthetic external token never logged")
	}
	return v.claims, nil
}

func mcpCapabilityFixture(t *testing.T, pool *pgxpool.Pool, grantLifetime ...time.Duration) (mcpGrantFixture, *domain.MCPGrant, *mcpSyntheticVerifier, *mcpread.Broker) {
	t.Helper()
	ctx := t.Context()
	f := seedMCPGrant(t, pool)
	if len(grantLifetime) != 0 {
		f.request.ExpiresAt = time.Now().Add(grantLifetime[0])
	}
	grant, err := repository.NewMCPGrantRepository(pool).Create(ctx, f.owner, f.request)
	require.NoError(t, err)
	// The AS profile uses whole-second iat. Wait for the first unambiguous
	// whole second after the actual microsecond PostgreSQL creation timestamp.
	if delay := time.Until(grant.CreatedAt.Truncate(time.Second).Add(time.Second)); delay > 0 {
		time.Sleep(delay + 10*time.Millisecond)
	}
	iat := time.Now().Truncate(time.Second)
	v := &mcpSyntheticVerifier{claims: httpserver.Claims{Principal: httpserver.Principal{Issuer: f.principal.Issuer, Subject: f.principal.Subject, ClientID: f.principal.ClientID},
		GrantID: grant.ID, AgentID: grant.AgentID, Audience: f.principal.Resource, Resource: f.principal.Resource, IssuedAt: iat, ExpiresAt: iat.Add(time.Minute), Scopes: []string{httpserver.ReadScope}}}
	broker, err := mcpread.NewBroker(v, repository.NewMCPCapabilityRepository(pool), f.principal.Issuer, f.principal.Resource)
	require.NoError(t, err)
	return f, grant, v, broker
}

func mcpMint(t *testing.T, b *mcpread.Broker) (string, time.Time) {
	t.Helper()
	token, expiry, err := b.Issue(t.Context(), "synthetic-oauth-only", domain.MCPRoomsList)
	require.NoError(t, err)
	require.NotEmpty(t, token)
	return token, expiry
}

func mcpDigest(t *testing.T, token string) [32]byte {
	t.Helper()
	require.True(t, strings.HasPrefix(token, "mcp1."))
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(token, "mcp1."))
	require.NoError(t, err)
	require.Len(t, raw, 32)
	return sha256.Sum256(append([]byte("vault-chat:mcp-read-capability:v1\x00"), raw...))
}

func TestMCPReadCapabilityUsesDigestAndOneOperation(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	_, g, v, b := mcpCapabilityFixture(t, pool)
	token, expiry := mcpMint(t, b)
	digest := mcpDigest(t, token)
	var stored []byte
	var created, storedExpiry time.Time
	var audience, operation string
	require.NoError(t, pool.QueryRow(ctx, `SELECT digest,created_at,expires_at,audience,operation FROM mcp_read_capabilities WHERE grant_id=$1`, g.ID).Scan(&stored, &created, &storedExpiry, &audience, &operation))
	require.Equal(t, digest[:], stored)
	require.Equal(t, expiry, storedExpiry)
	require.Equal(t, domain.MCPReadAudience, audience)
	require.Equal(t, domain.MCPRoomsList, operation)
	require.LessOrEqual(t, storedExpiry.Sub(created), 10*time.Second)
	require.LessOrEqual(t, storedExpiry.UnixMicro(), v.claims.ExpiresAt.UnixMicro())
	require.LessOrEqual(t, storedExpiry.UnixMicro(), g.ExpiresAt.UnixMicro())
	// The only secret-related column is a fixed digest; no raw credential field.
	var columns []string
	require.NoError(t, pool.QueryRow(ctx, `SELECT array_agg(column_name::text ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='public' AND table_name='mcp_read_capabilities'`).Scan(&columns))
	require.Equal(t, []string{"digest", "grant_id", "agent_user_id", "owner_user_id", "grant_version", "audience", "operation", "created_at", "expires_at", "consumed_at"}, columns)
	for _, tc := range []struct{ token, op, aud string }{
		{"synthetic-oauth-only", domain.MCPRoomsList, domain.MCPReadAudience},
		{token + "=", domain.MCPRoomsList, domain.MCPReadAudience},
		{"mcp1." + strings.Repeat("A", 43), domain.MCPRoomsList, domain.MCPReadAudience},
		{token, "messages_read", domain.MCPReadAudience},
		{token, domain.MCPRoomsList, "ordinary-chat"},
	} {
		got, err := b.Consume(ctx, tc.token, tc.op, tc.aud)
		require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
		require.Nil(t, got)
	}
	var consumed bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT consumed_at IS NOT NULL FROM mcp_read_capabilities WHERE digest=$1`, digest[:]).Scan(&consumed))
	require.False(t, consumed)
	got, err := b.Consume(ctx, token, domain.MCPRoomsList, domain.MCPReadAudience)
	require.NoError(t, err)
	require.Equal(t, g.ID, got.GrantID)
	require.Equal(t, g.AgentID, got.AgentID)
	require.Equal(t, g.OwnerID, got.OwnerID)
	require.Equal(t, g.RoomIDs, got.RoomIDs)
	require.Equal(t, domain.MCPRoomsList, got.Operation)
	require.Equal(t, domain.MCPReadAudience, got.Audience)
	require.EqualValues(t, 1, got.GrantVersion)
	_, err = b.Consume(ctx, token, domain.MCPRoomsList, domain.MCPReadAudience)
	require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	for _, q := range []string{`UPDATE mcp_read_capabilities SET consumed_at=NULL WHERE digest=$1`, `UPDATE mcp_read_capabilities SET expires_at=expires_at+interval '1 second' WHERE digest=$1`, `DELETE FROM mcp_read_capabilities WHERE digest=$1`} {
		_, err = pool.Exec(ctx, q, digest[:])
		require.Error(t, err)
	}
	require.EqualValues(t, 1, v.calls.Load(), "consume never forwards or re-verifies external token")
	var sessions int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, g.AgentID).Scan(&sessions))
	require.Zero(t, sessions, "delegated capability never creates ordinary Auth session")
}

func TestMCPReadCapabilityRejectsForeignAndStaleEvidence(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	_, _, v, b := mcpCapabilityFixture(t, pool)
	original := v.claims
	for _, tc := range []struct {
		name   string
		change func(*httpserver.Claims)
	}{
		{"wrong agent", func(c *httpserver.Claims) { c.AgentID = "66666666-6666-4666-8666-666666666666" }},
		{"foreign principal", func(c *httpserver.Claims) { c.Principal.Subject = "other" }},
		{"foreign grant", func(c *httpserver.Claims) { c.GrantID = "55555555-5555-4555-8555-555555555555" }},
		{"wrong client", func(c *httpserver.Claims) { c.Principal.ClientID = "other" }},
		{"wrong issuer", func(c *httpserver.Claims) { c.Principal.Issuer = "https://other.example.test" }},
		{"wrong resource", func(c *httpserver.Claims) { c.Resource = "https://other.example.test/mcp" }},
		{"wrong audience", func(c *httpserver.Claims) { c.Audience = "https://other.example.test/mcp" }},
		{"extra scope", func(c *httpserver.Claims) { c.Scopes = []string{httpserver.ReadScope, "mcp:send"} }},
		{"pre-grant", func(c *httpserver.Claims) { c.IssuedAt = c.IssuedAt.Add(-time.Minute) }},
		{"expired", func(c *httpserver.Claims) { c.ExpiresAt = time.Now().Add(-time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v.claims = original
			tc.change(&v.claims)
			token, _, err := b.Issue(ctx, "synthetic-oauth-only", domain.MCPRoomsList)
			require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
			require.Empty(t, token)
		})
	}
	v.claims = original
	token, _, err := b.Issue(ctx, "synthetic-oauth-only", "message_send")
	require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	require.Empty(t, token)
	v.fail = true
	token, _, err = b.Issue(ctx, "synthetic-oauth-only", domain.MCPRoomsList)
	require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	require.Empty(t, token)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities`).Scan(&count))
	require.Zero(t, count)
}

func TestMCPReadCapabilityCurrentGrantRevocation(t *testing.T) {
	pool := newTestPool(t)
	for _, tc := range []struct {
		name, sql string
		arg       func(mcpGrantFixture) string
	}{
		{"grant", `UPDATE mcp_grants SET revoked_at=clock_timestamp(),version=2 WHERE id=$1`, func(f mcpGrantFixture) string { return f.request.ID }},
		{"link", `UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1`, func(f mcpGrantFixture) string { return f.link }},
		{"ownership", `UPDATE mcp_agent_accounts SET revoked_at=clock_timestamp() WHERE agent_user_id=$1`, func(f mcpGrantFixture) string { return f.agent }},
		{"owner version", `UPDATE users SET credential_version=credential_version+1 WHERE id=$1`, func(f mcpGrantFixture) string { return f.owner }},
		{"agent version", `UPDATE users SET credential_version=credential_version+1 WHERE id=$1`, func(f mcpGrantFixture) string { return f.agent }},
		{"owner verification", `UPDATE users SET email_verified_at=NULL WHERE id=$1`, func(f mcpGrantFixture) string { return f.owner }},
		{"owner deletion", `DELETE FROM users WHERE id=$1`, func(f mcpGrantFixture) string { return f.owner }},
		{"agent deletion", `DELETE FROM users WHERE id=$1`, func(f mcpGrantFixture) string { return f.agent }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, b := mcpCapabilityFixture(t, pool)
			token, _ := mcpMint(t, b)
			_, err := pool.Exec(t.Context(), tc.sql, tc.arg(f))
			require.NoError(t, err)
			got, err := b.Consume(t.Context(), token, domain.MCPRoomsList, domain.MCPReadAudience)
			require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
			require.Nil(t, got)
			replacement, _, err := b.Issue(t.Context(), "synthetic-oauth-only", domain.MCPRoomsList)
			require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
			require.Empty(t, replacement)
		})
	}
}

func TestMCPReadCapabilityConcurrentConsumeAndCapacity(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	_, g, _, b := mcpCapabilityFixture(t, pool)
	token, _ := mcpMint(t, b)
	var wg sync.WaitGroup
	results := make(chan error, 10)
	for range 10 {
		wg.Go(func() { _, err := b.Consume(ctx, token, domain.MCPRoomsList, domain.MCPReadAudience); results <- err })
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
		}
	}
	require.Equal(t, 1, successes)
	results = make(chan error, 10)
	for range 10 {
		wg.Go(func() { _, _, err := b.Issue(ctx, "synthetic-oauth-only", domain.MCPRoomsList); results <- err })
	}
	wg.Wait()
	close(results)
	successes = 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
		}
	}
	require.Equal(t, 7, successes, "consumed digest still counts against short-lived budget")
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE grant_id=$1`, g.ID).Scan(&count))
	require.Equal(t, 8, count)
}

func TestMCPReadCapabilityExpiryAndCleanup(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	_, g, v, b := mcpCapabilityFixture(t, pool)
	v.claims.ExpiresAt = time.Now().Add(2 * time.Second).Truncate(time.Second)
	token, expiry := mcpMint(t, b)
	require.Equal(t, v.claims.ExpiresAt.UnixMicro(), expiry.UnixMicro())
	time.Sleep(time.Until(expiry) + 20*time.Millisecond)
	_, err := b.Consume(ctx, token, domain.MCPRoomsList, domain.MCPReadAudience)
	require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	v.claims.ExpiresAt = time.Now().Add(time.Minute).Truncate(time.Second)
	replacement, _ := mcpMint(t, b)
	require.NotEqual(t, token, replacement)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE grant_id=$1`, g.ID).Scan(&count))
	require.Equal(t, 1, count)
	_, err = b.Consume(ctx, token, domain.MCPRoomsList, domain.MCPReadAudience)
	require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
}

func TestMCPReadCapabilityConsumeSerializesWithRevocation(t *testing.T) {
	pool := newTestPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	f, _, _, b := mcpCapabilityFixture(t, pool)
	token, _ := mcpMint(t, b)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1`, f.link)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { _, err := b.Consume(ctx, token, domain.MCPRoomsList, domain.MCPReadAudience); done <- err }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'SELECT g.id::text,g.owner_user_id::text%')`).Scan(&waiting)
		return err == nil && waiting
	}, 3*time.Second, 30*time.Millisecond)
	require.NoError(t, tx.Commit(ctx))
	select {
	case err := <-done:
		require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	case <-ctx.Done():
		t.Fatal("consume did not finish")
	}
}

func TestMCPReadCapabilityGrantAndRequestDeadlineBounds(t *testing.T) {
	pool := newTestPool(t)
	_, g, _, b := mcpCapabilityFixture(t, pool, 5*time.Second)
	_, expiry := mcpMint(t, b)
	require.Equal(t, g.ExpiresAt.UnixMicro(), expiry.UnixMicro())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	token, expiry, err := b.Issue(ctx, "synthetic-oauth-only", domain.MCPRoomsList)
	require.NoError(t, err)
	require.NotEmpty(t, token)
	require.Equal(t, deadline.UnixMicro(), expiry.UnixMicro())
}

func TestMCPReadCapabilityGlobalCapacityAndDBConstraints(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	_, g, _, _ := mcpCapabilityFixture(t, pool)
	_, _, _, foreign := mcpCapabilityFixture(t, pool)
	// Fill the global bounded capacity via synthetic test-only SQL. Foreign
	// grant has no issued capabilities, so its per-grant budget is not the reason.
	_, err := pool.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_read_capabilities(digest,grant_id,agent_user_id,owner_user_id,grant_version,audience,operation,created_at,expires_at)
SELECT decode(md5(n::text)||md5('test' || n::text),'hex'),$1,$2,$3,1,$4,$5,ts.now,ts.now+interval '10 seconds'
FROM generate_series(1,4096) n CROSS JOIN ts`, g.ID, g.AgentID, g.OwnerID, domain.MCPReadAudience, domain.MCPRoomsList)
	require.NoError(t, err)
	token, _, err := foreign.Issue(ctx, "synthetic-oauth-only", domain.MCPRoomsList)
	require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	require.Empty(t, token)
	const insert = `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_read_capabilities(digest,grant_id,agent_user_id,owner_user_id,grant_version,audience,operation,created_at,expires_at)
SELECT $1,$2,$3,$4,1,$5,$6,ts.now,ts.now+($7::integer*interval '1 second') FROM ts`
	digest := sha256.Sum256([]byte("synthetic-direct-constraint-check"))
	for _, tc := range []struct {
		digest  []byte
		aud, op string
		seconds int
	}{
		{digest[:31], domain.MCPReadAudience, domain.MCPRoomsList, 5},
		{digest[:], "ordinary", domain.MCPRoomsList, 5},
		{digest[:], domain.MCPReadAudience, "messages_read", 5},
		{digest[:], domain.MCPReadAudience, domain.MCPRoomsList, 11},
	} {
		_, err = pool.Exec(ctx, insert, tc.digest, g.ID, g.AgentID, g.OwnerID, tc.aud, tc.op, tc.seconds)
		expectMCPConstraint(t, err)
	}
}

func TestMCPReadCapabilityUsesRuntimeRole(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	_, g, v, _ := mcpCapabilityFixture(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	broker, err := mcpread.NewBroker(v, repository.NewMCPCapabilityRepository(runtime), g.Principal.Issuer, g.Principal.Resource)
	require.NoError(t, err)
	token, _ := mcpMint(t, broker)
	got, err := broker.Consume(ctx, token, domain.MCPRoomsList, domain.MCPReadAudience)
	require.NoError(t, err)
	require.Equal(t, g.AgentID, got.AgentID)
	digest := mcpDigest(t, token)
	_, err = runtime.Exec(ctx, `DELETE FROM mcp_read_capabilities WHERE digest=$1`, digest[:])
	expectMCPConstraint(t, err)
	_, err = runtime.Exec(ctx, `TRUNCATE mcp_read_capabilities`)
	require.Error(t, err)
}

func TestMCPReadCapabilityMintSerializesWithRevocation(t *testing.T) {
	pool := newTestPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	f, _, _, b := mcpCapabilityFixture(t, pool)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `UPDATE mcp_grants SET revoked_at=clock_timestamp(),version=2 WHERE id=$1`, f.request.ID)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { _, _, err := b.Issue(ctx, "synthetic-oauth-only", domain.MCPRoomsList); done <- err }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'SELECT g.id::text,g.owner_user_id::text%')`).Scan(&waiting)
		return err == nil && waiting
	}, 3*time.Second, 30*time.Millisecond)
	require.NoError(t, tx.Commit(ctx))
	select {
	case err := <-done:
		require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	case <-ctx.Done():
		t.Fatal("mint did not finish")
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE grant_id=$1`, f.request.ID).Scan(&count))
	require.Zero(t, count)
}

func TestMCPReadCapabilityExpiryAfterConsumeLockWait(t *testing.T) {
	pool := newTestPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	_, _, v, b := mcpCapabilityFixture(t, pool)
	v.claims.ExpiresAt = time.Now().Add(3 * time.Second).Truncate(time.Second)
	token, expiry := mcpMint(t, b)
	digest := mcpDigest(t, token)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	var locked []byte
	require.NoError(t, tx.QueryRow(ctx, `SELECT digest FROM mcp_read_capabilities WHERE digest=$1 FOR UPDATE`, digest[:]).Scan(&locked))
	done := make(chan error, 1)
	go func() { _, err := b.Consume(ctx, token, domain.MCPRoomsList, domain.MCPReadAudience); done <- err }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%UPDATE mcp_read_capabilities c SET consumed_at=ts.now%')`).Scan(&waiting)
		return err == nil && waiting
	}, time.Second, 20*time.Millisecond)
	time.Sleep(time.Until(expiry) + 20*time.Millisecond)
	require.NoError(t, tx.Commit(ctx))
	select {
	case err := <-done:
		require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	case <-ctx.Done():
		t.Fatal("consume did not finish")
	}
	var consumed bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT consumed_at IS NOT NULL FROM mcp_read_capabilities WHERE digest=$1`, digest[:]).Scan(&consumed))
	require.False(t, consumed, "expired authorization must not commit as consumed")
}
