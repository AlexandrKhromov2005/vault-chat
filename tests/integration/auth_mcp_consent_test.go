package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

type pendingConsentFixture struct {
	owner   mcpGrantFixture
	session string
	family  string
	request domain.MCPConsentRequest
}

func seedPendingConsent(t *testing.T, pool *pgxpool.Pool) pendingConsentFixture {
	t.Helper()
	f := seedMCPGrant(t, pool)
	session := uuid.NewString()
	require.NoError(t, repository.NewSessionRepository(pool).Create(t.Context(), &domain.Session{ID: session, UserID: f.owner, CredentialVersion: 3, ExpiresAt: time.Now().Add(time.Hour)}))
	return pendingConsentFixture{owner: f, session: session, family: session, request: domain.MCPConsentRequest{AgentID: f.agent, Principal: f.principal, RoomIDs: f.request.RoomIDs, Scope: "mcp:read", GrantExpiresAt: time.Now().Add(time.Hour)}}
}

// Synthetic trusted password confirmation for repository-only regressions.
// The actual password verifier is exercised separately through Auth Service.
func (f pendingConsentFixture) confirmation() domain.MCPConsentConfirmation {
	return domain.MCPConsentConfirmation{OwnerID: f.owner.owner, SessionID: f.session, SessionFamilyID: f.family, CredentialVersion: 3, PasswordVerifiedAt: time.Now(), AccessExpiresAt: time.Now().Add(time.Minute)}
}

func beginPendingConsent(t *testing.T, r *repository.MCPConsentRepository, f pendingConsentFixture) (*domain.MCPPendingConsent, string) {
	t.Helper()
	i, nonce, err := r.BeginConfirmed(t.Context(), f.confirmation(), f.request)
	require.NoError(t, err)
	require.NotNil(t, i)
	require.NotEmpty(t, nonce)
	return i, nonce
}

func TestMCPPendingConsentExactBindingDigestNoGrant(t *testing.T) {
	pool := newTestPool(t)
	f := seedPendingConsent(t, pool)
	ctx := t.Context()
	r := repository.NewMCPConsentRepository(pool)
	i, nonce := beginPendingConsent(t, r, f)
	require.Equal(t, f.owner.owner, i.OwnerID)
	require.Equal(t, f.owner.agent, i.AgentID)
	require.Equal(t, f.owner.principal, i.Principal)
	require.Equal(t, f.request.RoomIDs, i.RoomIDs)
	require.Equal(t, "mcp:read", i.Scope)
	require.Equal(t, domain.MCPCurrentPasswordConfirmation, i.OwnerConfirmationMethod)
	require.True(t, i.OwnerConfirmedAt.Equal(i.CreatedAt))
	require.Less(t, i.OwnerConfirmedAt.Sub(i.OwnerPasswordVerifiedAt), 30*time.Second)
	require.LessOrEqual(t, i.ExpiresAt.Sub(i.CreatedAt), 5*time.Minute)
	require.LessOrEqual(t, i.ExpiresAt.UnixMicro(), i.GrantExpiresAt.UnixMicro())
	require.NotEqual(t, i.ID, i.ProposedGrantID)
	require.True(t, strings.HasPrefix(nonce, "mcp-consent1."))
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(nonce, "mcp-consent1."))
	require.NoError(t, err)
	require.Len(t, raw, 32)
	digest := sha256.Sum256(append([]byte("vault-chat:mcp-pending-consent:v1\x00"), raw...))
	var stored []byte
	var family string
	require.NoError(t, pool.QueryRow(ctx, `SELECT nonce_digest,session_family_id::text FROM mcp_pending_consents WHERE id=$1`, i.ID).Scan(&stored, &family))
	require.Equal(t, digest[:], stored)
	require.Equal(t, f.session, family)
	var columns []string
	require.NoError(t, pool.QueryRow(ctx, `SELECT array_agg(column_name::text ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='public' AND table_name='mcp_pending_consents'`).Scan(&columns))
	require.Equal(t, []string{"id", "nonce_digest", "proposed_grant_id", "owner_user_id", "agent_user_id", "principal_link_id", "session_family_id", "owner_credential_version", "agent_credential_version", "scope", "room_ids", "grant_expires_at", "created_at", "expires_at", "cancelled_at", "owner_password_verified_at", "owner_confirmed_at", "owner_confirmation_method", "redeemed_at", "assertion_replay_digest", "prior_grant_id", "prior_epoch", "prior_grant_version", "as_transaction_id", "as_review_id"}, columns)
	var ordinaryUnbound bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT as_transaction_id IS NULL AND as_review_id IS NULL FROM mcp_pending_consents WHERE id=$1::uuid", i.ID).Scan(&ordinaryUnbound))
	require.True(t, ordinaryUnbound)
	got, err := r.InspectPending(ctx, f.owner.owner, f.session, i.ID, nonce)
	require.NoError(t, err)
	require.Equal(t, i, got)
	// Inspection is deliberately nonauthorizing, not a redemption endpoint.
	got, err = r.InspectPending(ctx, f.owner.owner, f.session, i.ID, nonce)
	require.NoError(t, err)
	require.Equal(t, i, got)
	var grants, capabilities, sessions int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1`, f.owner.agent).Scan(&grants))
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE agent_user_id=$1`, f.owner.agent).Scan(&capabilities))
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, f.owner.agent).Scan(&sessions))
	require.Zero(t, grants)
	require.Zero(t, capabilities)
	require.Zero(t, sessions)
	// Same agent pending slot cannot mint an additional challenge.
	duplicate, secret, err := r.BeginConfirmed(ctx, f.confirmation(), f.request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, duplicate)
	require.Empty(t, secret)
}

func TestMCPPendingConsentSessionBindingAndCancellationReplay(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	other := seedPendingConsent(t, pool)
	sess := repository.NewSessionRepository(pool)
	r := repository.NewMCPConsentRepository(pool)
	i, nonce := beginPendingConsent(t, r, f)
	anotherLogin := uuid.NewString()
	require.NoError(t, sess.Create(ctx, &domain.Session{ID: anotherLogin, UserID: f.owner.owner, CredentialVersion: 3, ExpiresAt: time.Now().Add(time.Hour)}))
	for _, tc := range []struct{ owner, session, id, token string }{
		{other.owner.owner, other.session, i.ID, nonce}, {f.owner.owner, anotherLogin, i.ID, nonce}, {f.owner.owner, other.session, i.ID, nonce},
		{f.owner.owner, f.session, uuid.NewString(), nonce}, {f.owner.owner, f.session, i.ID, nonce + "="}, {f.owner.owner, f.session, i.ID, "ordinary.jwt.token"},
	} {
		got, err := r.InspectPending(ctx, tc.owner, tc.session, tc.id, tc.token)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		require.Nil(t, got)
	}
	// Normal refresh rotation of the same family retains active consent intent.
	next := &domain.Session{ID: uuid.NewString(), UserID: f.owner.owner, CredentialVersion: 3, ExpiresAt: time.Now().Add(time.Hour)}
	_, err := sess.Rotate(ctx, f.session, next, time.Second)
	require.NoError(t, err)
	got, err := r.InspectPending(ctx, f.owner.owner, next.ID, i.ID, nonce)
	require.NoError(t, err)
	require.Equal(t, i, got)
	require.ErrorIs(t, r.Cancel(ctx, other.owner.owner, other.session, i.ID), repository.ErrMCPConsentDenied)
	// Current owner can cancel from another login; cannot inspect or redeem it.
	require.NoError(t, r.Cancel(ctx, f.owner.owner, anotherLogin, i.ID))
	require.NoError(t, r.Cancel(ctx, f.owner.owner, anotherLogin, i.ID))
	got, err = r.InspectPending(ctx, f.owner.owner, next.ID, i.ID, nonce)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	f.session = next.ID
	fresh, freshNonce := beginPendingConsent(t, r, f)
	require.NotEqual(t, i.ID, fresh.ID)
	require.NotEqual(t, nonce, freshNonce)
	got, err = r.InspectPending(ctx, f.owner.owner, next.ID, fresh.ID, nonce)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	require.NoError(t, sess.RevokeFamily(ctx, f.owner.owner, next.ID))
	got, err = r.InspectPending(ctx, f.owner.owner, next.ID, fresh.ID, freshNonce)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
}

func TestMCPPendingConsentRejectsUnauthorizedIntent(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	foreign := seedPendingConsent(t, pool)
	r := repository.NewMCPConsentRepository(pool)
	for _, tc := range []struct {
		name, owner, session string
		change               func(*domain.MCPConsentRequest)
	}{
		{"wrong owner", foreign.owner.owner, foreign.session, func(*domain.MCPConsentRequest) {}},
		{"wrong session", f.owner.owner, foreign.session, func(*domain.MCPConsentRequest) {}},
		{"other agent", f.owner.owner, f.session, func(q *domain.MCPConsentRequest) { q.AgentID = foreign.owner.agent }},
		{"other subject", f.owner.owner, f.session, func(q *domain.MCPConsentRequest) { q.Principal.Subject = "foreign" }},
		{"other client", f.owner.owner, f.session, func(q *domain.MCPConsentRequest) { q.Principal.ClientID = "foreign" }},
		{"other resource", f.owner.owner, f.session, func(q *domain.MCPConsentRequest) { q.Principal.Resource = "https://other.example.test/mcp" }},
		{"scope", f.owner.owner, f.session, func(q *domain.MCPConsentRequest) { q.Scope = "mcp:send" }},
		{"wildcard", f.owner.owner, f.session, func(q *domain.MCPConsentRequest) { q.RoomIDs = []string{"*"} }},
		{"duplicate rooms", f.owner.owner, f.session, func(q *domain.MCPConsentRequest) { q.RoomIDs = []string{q.RoomIDs[0], q.RoomIDs[0]} }},
		{"expired", f.owner.owner, f.session, func(q *domain.MCPConsentRequest) { q.GrantExpiresAt = time.Now().Add(-time.Second) }},
		{"too long", f.owner.owner, f.session, func(q *domain.MCPConsentRequest) { q.GrantExpiresAt = time.Now().Add(721 * time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := f.request
			tc.change(&q)
			got, nonce, err := r.BeginConfirmed(ctx, domain.MCPConsentConfirmation{OwnerID: tc.owner, SessionID: tc.session, SessionFamilyID: f.family, CredentialVersion: 3, PasswordVerifiedAt: time.Now(), AccessExpiresAt: time.Now().Add(time.Minute)}, q)
			require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
			require.Nil(t, got)
			require.Empty(t, nonce)
		})
	}
	// A human's legacy unverified session is never sufficient for consent.
	_, err := pool.Exec(ctx, `UPDATE users SET email_verified_at=NULL WHERE id=$1`, f.owner.owner)
	require.NoError(t, err)
	got, nonce, err := r.BeginConfirmed(ctx, f.confirmation(), f.request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	require.Empty(t, nonce)
	// Current schema intentionally forbids same-agent regrant/renewal, even if
	// the old grant was revoked. Do not prepare a misleading unusable intention.
	g, err := repository.NewMCPGrantRepository(pool).Create(ctx, foreign.owner.owner, foreign.owner.request)
	require.NoError(t, err)
	require.NoError(t, repository.NewMCPGrantRepository(pool).Revoke(ctx, foreign.owner.owner, g.ID))
	got, nonce, err = r.BeginConfirmed(ctx, foreign.confirmation(), foreign.request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	require.Empty(t, nonce)
}

func TestMCPPendingConsentCurrentStateRevokesInspection(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	r := repository.NewMCPConsentRepository(pool)
	for _, tc := range []struct {
		name   string
		change func(*testing.T, pendingConsentFixture)
	}{
		{"owner credential", func(t *testing.T, f pendingConsentFixture) {
			_, err := pool.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1`, f.owner.owner)
			require.NoError(t, err)
		}},
		{"agent credential", func(t *testing.T, f pendingConsentFixture) {
			_, err := pool.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1`, f.owner.agent)
			require.NoError(t, err)
		}},
		{"owner verification", func(t *testing.T, f pendingConsentFixture) {
			_, err := pool.Exec(ctx, `UPDATE users SET email_verified_at=NULL WHERE id=$1`, f.owner.owner)
			require.NoError(t, err)
		}},
		{"principal revoked", func(t *testing.T, f pendingConsentFixture) {
			_, err := pool.Exec(ctx, `UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1`, f.owner.link)
			require.NoError(t, err)
		}},
		{"ownership revoked", func(t *testing.T, f pendingConsentFixture) {
			_, err := pool.Exec(ctx, `UPDATE mcp_agent_accounts SET revoked_at=clock_timestamp() WHERE agent_user_id=$1`, f.owner.agent)
			require.NoError(t, err)
		}},
		{"grant appeared", func(t *testing.T, f pendingConsentFixture) {
			_, err := repository.NewMCPGrantRepository(pool).Create(ctx, f.owner.owner, f.owner.request)
			require.NoError(t, err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := seedPendingConsent(t, pool)
			i, nonce := beginPendingConsent(t, r, f)
			tc.change(t, f)
			got, err := r.InspectPending(ctx, f.owner.owner, f.session, i.ID, nonce)
			require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
			require.Nil(t, got)
		})
	}
}

func TestMCPPendingConsentExpiryAndRuntimeRole(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	r := repository.NewMCPConsentRepository(runtime)
	i, nonce := beginPendingConsent(t, r, f)
	got, err := r.InspectPending(ctx, f.owner.owner, f.session, i.ID, nonce)
	require.NoError(t, err)
	require.Equal(t, i, got)
	for _, q := range []string{`UPDATE mcp_pending_consents SET room_ids=ARRAY[gen_random_uuid()] WHERE id=$1`, `UPDATE mcp_pending_consents SET nonce_digest=decode(repeat('00',32),'hex') WHERE id=$1`, `DELETE FROM mcp_pending_consents WHERE id=$1`, `UPDATE mcp_pending_consents SET owner_confirmation_method=NULL WHERE id=$1`} {
		_, err = runtime.Exec(ctx, q, i.ID)
		expectMCPConstraint(t, err)
	}
	_, err = runtime.Exec(ctx, `TRUNCATE mcp_pending_consents`)
	require.Error(t, err)
	confirmationDown, err := migrations.AuthFS.ReadFile("auth/0017_mcp_pending_owner_confirmation.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(confirmationDown))
	expectMCPConstraint(t, err)
	down, err := migrations.AuthFS.ReadFile("auth/0016_mcp_pending_consent.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	expectMCPConstraint(t, err)
	require.NoError(t, r.Cancel(ctx, f.owner.owner, f.session, i.ID))
	_, err = runtime.Exec(ctx, `UPDATE mcp_pending_consents SET cancelled_at=NULL WHERE id=$1`, i.ID)
	expectMCPConstraint(t, err)
	// A fresh challenge cannot reuse the prior nonce digest (even cancelled).
	_, err = runtime.Exec(ctx, `INSERT INTO mcp_pending_consents(id,nonce_digest,proposed_grant_id,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,scope,room_ids,grant_expires_at,created_at,expires_at)
SELECT gen_random_uuid(),nonce_digest,gen_random_uuid(),owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,scope,room_ids,grant_expires_at,created_at,expires_at FROM mcp_pending_consents WHERE id=$1`, i.ID)
	expectMCPConstraint(t, err)
	// Short proposed grant bounds the pending expiry, independent of login.
	f.request.GrantExpiresAt = time.Now().Add(2 * time.Second)
	short, shortNonce := beginPendingConsent(t, r, f)
	time.Sleep(time.Until(short.ExpiresAt) + 20*time.Millisecond)
	got, err = r.InspectPending(ctx, f.owner.owner, f.session, short.ID, shortNonce)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	// Expired slot can be cleaned and a new random challenge issued.
	f.request.GrantExpiresAt = time.Now().Add(time.Hour)
	fresh, freshNonce := beginPendingConsent(t, r, f)
	require.NotEqual(t, short.ID, fresh.ID)
	require.NotEqual(t, shortNonce, freshNonce)
	// Genuine parent deletion cascades without reviving the pending challenge.
	_, err = pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, f.owner.owner)
	require.NoError(t, err)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_pending_consents WHERE owner_user_id=$1`, f.owner.owner).Scan(&count))
	require.Zero(t, count)
}

// Logout and consent creation share the exact Auth login-family advisory
// lock. Exercise the real blocked transaction rather than a timing guess.
func TestMCPPendingConsentBeginSerializesWithLogout(t *testing.T) {
	pool := newTestPool(t)
	f := seedPendingConsent(t, pool)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:' || ($1::uuid)::text,0))`, f.owner.owner)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.session)
	require.NoError(t, err)
	type result struct {
		intent *domain.MCPPendingConsent
		nonce  string
		err    error
	}
	finished := make(chan result, 1)
	r := repository.NewMCPConsentRepository(pool)
	go func() { i, n, err := r.BeginConfirmed(ctx, f.confirmation(), f.request); finished <- result{i, n, err} }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND wait_event='advisory' AND query LIKE '%pg_advisory_xact_lock(hashtextextended(''auth.sessions:%')`).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 30*time.Millisecond)
	require.NoError(t, tx.Commit(ctx))
	select {
	case got := <-finished:
		require.ErrorIs(t, got.err, repository.ErrMCPConsentDenied)
		require.Nil(t, got.intent)
		require.Empty(t, got.nonce)
	case <-ctx.Done():
		t.Fatal("pending consent did not finish")
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_pending_consents WHERE owner_user_id=$1`, f.owner.owner).Scan(&count))
	require.Zero(t, count)
}
