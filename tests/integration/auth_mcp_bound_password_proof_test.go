package integration

import (
	"crypto/sha256"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func TestMCPASStartBoundPasswordProofActual(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	users := repository.NewUserRepository(runtime)
	sessions := repository.NewSessionRepository(runtime)
	base := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	store := newReviewStore(t, runtime)
	const password = "synthetic-bound-current-password"
	svc, err := service.NewService(users, sessions, base, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	// Independent service and budget object, both using the same actual Auth
	// database authority. Neither operation creates a pending consent.
	svc2, err := service.NewService(users, sessions, base, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	prepare := func(f pendingConsentFixture, nearExpiry bool) (string, *domain.MCPConsentReview, string) {
		t.Helper()
		hash, err := base.Hash(password)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
		require.NoError(t, err)
		u, err := users.GetByID(ctx, f.owner.owner)
		require.NoError(t, err)
		access, _, err := tokens.IssueAccessToken(u.ID, u.Email, u.Username, f.session)
		require.NoError(t, err)
		id := uuid.NewString()
		digest := sha256.Sum256([]byte(id))
		if nearExpiry {
			// An actual finite, near-expiring synthetic row avoids a 5-minute
			// sleep without changing any production deadline or clock.
			_, err = pool.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
SELECT $1::uuid,$2,$3::uuid,$4::uuid,mcp_agent_principal_digest($5,$6,$7,$8),3,'mcp:read',ts.now-interval '4 minutes 58 seconds',ts.now+interval '2 seconds' FROM ts`, id, digest[:], f.owner.owner, f.owner.link, f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource)
			require.NoError(t, err)
		} else {
			var n int
			require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, id, digest[:], f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&n))
			require.Equal(t, 1, n)
		}
		review, challenge, err := svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: id, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt})
		require.NoError(t, err)
		return access, review, challenge
	}
	proof := func(review *domain.MCPConsentReview) (claimed, verified, confirmed *time.Time) {
		t.Helper()
		require.NoError(t, pool.QueryRow(ctx, "SELECT bound_claimed_at,bound_password_verified_at,bound_password_confirmed_at FROM mcp_as_transactions WHERE id=$1::uuid", review.ASTransactionID).Scan(&claimed, &verified, &confirmed))
		return
	}
	f := seedPendingConsent(t, pool)
	access, review, challenge := prepare(f, false)
	status, err := svc.MCPBoundReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, "ready", status.State)
	require.NoError(t, svc.VerifyMCPBoundReviewPassword(ctx, access, password, reviewTestOrigin, review.ID, challenge))
	status, err = svc2.MCPBoundReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, "password_verified", status.State)
	_, err = svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	claimed, verified, confirmed := proof(review)
	require.NotNil(t, claimed)
	require.NotNil(t, verified)
	require.NotNil(t, confirmed)
	require.False(t, verified.Before(*claimed))
	require.False(t, confirmed.Before(*verified))
	require.Less(t, confirmed.Sub(*verified), 30*time.Second)
	require.ErrorIs(t, svc2.VerifyMCPBoundReviewPassword(ctx, access, password, reviewTestOrigin, review.ID, challenge), repository.ErrMCPConsentDenied)
	_, _, err = svc.ConfirmMCPReviewedConsent(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = runtime.Exec(ctx, "UPDATE mcp_as_transactions SET bound_password_verified_at=NULL WHERE id=$1::uuid", review.ASTransactionID)
	require.Error(t, err)
	wrong := seedPendingConsent(t, pool)
	wrongAccess, wrongReview, wrongChallenge := prepare(wrong, false)
	require.ErrorIs(t, svc2.VerifyMCPBoundReviewPassword(ctx, wrongAccess, "wrong-synthetic-password", reviewTestOrigin, wrongReview.ID, wrongChallenge), service.ErrInvalidCredentials)
	claimed, verified, confirmed = proof(wrongReview)
	require.NotNil(t, claimed)
	require.Nil(t, verified)
	require.Nil(t, confirmed)
	require.ErrorIs(t, svc.VerifyMCPBoundReviewPassword(ctx, wrongAccess, password, reviewTestOrigin, wrongReview.ID, wrongChallenge), repository.ErrMCPConsentDenied)
	status, err = svc.MCPBoundReviewStatus(ctx, wrongAccess, reviewTestOrigin, wrongReview.ID)
	require.NoError(t, err)
	require.Equal(t, "claimed", status.State)
	require.NoError(t, svc.CancelMCPReview(ctx, wrongAccess, reviewTestOrigin, wrongReview.ID))
	status, err = svc2.MCPBoundReviewStatus(ctx, wrongAccess, reviewTestOrigin, wrongReview.ID)
	require.NoError(t, err)
	require.Equal(t, "cancelled", status.State)
	for _, cause := range []string{"logout", "link_revoke", "credential_version", "expiry_after_lock"} {
		t.Run(cause, func(t *testing.T) {
			x := seedPendingConsent(t, pool)
			xAccess, xReview, xChallenge := prepare(x, cause == "expiry_after_lock")
			h := &pausedConsentHasher{base: base, entered: make(chan struct{}), release: make(chan struct{})}
			paused, err := service.NewService(users, sessions, h, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() {
				done <- paused.VerifyMCPBoundReviewPassword(ctx, xAccess, password, reviewTestOrigin, xReview.ID, xChallenge)
			}()
			select {
			case <-h.entered:
			case <-time.After(5 * time.Second):
				close(h.release)
				t.Fatal("password verification did not start")
			}
			switch cause {
			case "logout":
				err = sessions.RevokeFamily(ctx, x.owner.owner, x.session)
			case "link_revoke":
				_, err = pool.Exec(ctx, "UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid", x.owner.link)
			case "credential_version":
				_, err = pool.Exec(ctx, "UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid", x.owner.owner)
			case "expiry_after_lock":
				lock, lockErr := pool.Begin(ctx)
				require.NoError(t, lockErr)
				defer func() { _ = lock.Rollback(ctx) }()
				_, lockErr = lock.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:'||($1::uuid)::text,0))`, x.owner.owner)
				require.NoError(t, lockErr)
				close(h.release)
				require.Eventually(t, func() bool {
					var waiting bool
					queryErr := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`).Scan(&waiting)
					return queryErr == nil && waiting
				}, time.Second, 20*time.Millisecond)
				if delay := time.Until(xReview.ExpiresAt.Add(30 * time.Millisecond)); delay > 0 {
					time.Sleep(delay)
				}
				err = lock.Commit(ctx)
			}
			if cause != "expiry_after_lock" {
				close(h.release)
			}
			require.NoError(t, err)
			require.ErrorIs(t, <-done, repository.ErrMCPConsentDenied)
			claimed, verified, confirmed := proof(xReview)
			require.NotNil(t, claimed)
			require.Nil(t, verified)
			require.Nil(t, confirmed)
			status, statusErr := svc.MCPBoundReviewStatus(ctx, xAccess, reviewTestOrigin, xReview.ID)
			if cause == "expiry_after_lock" {
				require.NoError(t, statusErr)
				require.Equal(t, "expired", status.State)
			} else {
				require.Error(t, statusErr)
			}
		})
	}
	quota := seedPendingConsent(t, pool)
	quotaAccess, quotaReview, quotaChallenge := prepare(quota, false)
	quotaOwner, err := users.GetByID(ctx, quota.owner.owner)
	require.NoError(t, err)
	account := sha256.Sum256([]byte(strings.ToLower(quotaOwner.Email)))
	budgets := []*repository.PasswordBudget{repository.NewPasswordBudget(runtime), repository.NewPasswordBudget(runtime)}
	for i := range 5 {
		allowed, err := budgets[i%len(budgets)].Consume(ctx, account)
		require.NoError(t, err)
		require.True(t, allowed)
	}
	require.ErrorIs(t, svc2.VerifyMCPBoundReviewPassword(ctx, quotaAccess, password, reviewTestOrigin, quotaReview.ID, quotaChallenge), service.ErrLoginRateLimited)
	claimed, verified, confirmed = proof(quotaReview)
	require.NotNil(t, claimed)
	require.Nil(t, verified)
	require.Nil(t, confirmed)
	require.ErrorIs(t, svc.VerifyMCPBoundReviewPassword(ctx, quotaAccess, password, reviewTestOrigin, quotaReview.ID, quotaChallenge), repository.ErrMCPConsentDenied)
	for _, table := range []string{"mcp_pending_consents", "mcp_grants"} {
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n))
		require.Zero(t, n)
	}
	var budgetRows int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM auth_password_budgets").Scan(&budgetRows))
	require.Equal(t, 7, budgetRows)
	down, err := migrations.AuthFS.ReadFile("auth/0029_mcp_as_bound_password_proof.down.sql")
	require.NoError(t, err)
	guard, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = guard.Exec(ctx, string(down))
	require.ErrorContains(t, err, "MCP AS bound password proofs still retained")
	require.NoError(t, guard.Rollback(ctx))
}
