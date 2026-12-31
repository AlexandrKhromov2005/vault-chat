package integration

import (
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func TestMCPASStartClaimBoundExactOneUse(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	foreign := seedPendingConsent(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	store := newReviewStore(t, runtime)
	prepare := func(f pendingConsentFixture) (*domain.MCPConsentReview, string) {
		t.Helper()
		id := uuid.NewString()
		digest := sha256.Sum256([]byte(id))
		var n int
		require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, id, digest[:], f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&n))
		require.Equal(t, 1, n)
		review, challenge, err := store.PrepareBound(ctx, reviewOwnerFixture(f), reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: id, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt})
		require.NoError(t, err)
		return review, challenge
	}
	review, challenge := prepare(f)
	owner := reviewOwnerFixture(f)
	_, err := store.Claim(ctx, owner, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = store.ClaimBound(ctx, owner, reviewTestOrigin, review.ID, "invalid")
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = store.ClaimBound(ctx, reviewOwnerFixture(foreign), reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = store.ClaimBound(ctx, owner, "https://foreign.example.test", review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	var claimed *time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT bound_claimed_at FROM mcp_as_transactions WHERE id=$1::uuid", review.ASTransactionID).Scan(&claimed))
	require.Nil(t, claimed)
	type outcome struct {
		claim *domain.MCPReviewClaim
		err   error
	}
	results := make(chan outcome, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			claim, err := store.ClaimBound(ctx, owner, reviewTestOrigin, review.ID, challenge)
			results <- outcome{claim, err}
		})
	}
	wg.Wait()
	close(results)
	var accepted *domain.MCPReviewClaim
	denied := 0
	for result := range results {
		if result.err != nil {
			require.ErrorIs(t, result.err, repository.ErrMCPConsentDenied)
			denied++
			continue
		}
		require.Nil(t, accepted)
		require.NotNil(t, result.claim)
		accepted = result.claim
	}
	require.Equal(t, 1, denied)
	require.NotNil(t, accepted)
	require.Equal(t, review.ASTransactionID, accepted.ASTransactionID)
	require.Equal(t, review.Request, accepted.Request)
	require.NoError(t, pool.QueryRow(ctx, "SELECT bound_claimed_at FROM mcp_as_transactions WHERE id=$1::uuid", review.ASTransactionID).Scan(&claimed))
	require.NotNil(t, claimed)
	require.True(t, claimed.Equal(accepted.BoundClaimedAt))
	// The ordinary review state remains unclaimed and no generic confirmation,
	// even with a synthetic trusted proof, can create a pending consent.
	var ordinaryClaimed *time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT claimed_at FROM mcp_owner_reviews WHERE id=$1::uuid", review.ID).Scan(&ordinaryClaimed))
	require.Nil(t, ordinaryClaimed)
	_, _, err = store.BeginReviewedConfirmed(ctx, f.confirmation(), *accepted)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	forged := *accepted
	forged.ASTransactionID = ""
	forged.BoundClaimedAt = time.Time{}
	_, _, err = store.BeginReviewedConfirmed(ctx, f.confirmation(), forged)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = runtime.Exec(ctx, "UPDATE mcp_as_transactions SET bound_claimed_at=NULL WHERE id=$1::uuid", review.ASTransactionID)
	require.Error(t, err)
	require.NoError(t, store.Cancel(ctx, owner, reviewTestOrigin, review.ID))
	_, err = store.ClaimBound(ctx, owner, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)

	stale, staleChallenge := prepare(foreign)
	_, err = repository.NewSessionRepository(runtime).RevokeAllForUser(ctx, foreign.owner.owner)
	require.NoError(t, err)
	_, err = store.ClaimBound(ctx, reviewOwnerFixture(foreign), reviewTestOrigin, stale.ID, staleChallenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.NoError(t, pool.QueryRow(ctx, "SELECT bound_claimed_at FROM mcp_as_transactions WHERE id=$1::uuid", stale.ASTransactionID).Scan(&claimed))
	require.Nil(t, claimed)
	for _, table := range []string{"mcp_pending_consents", "mcp_grants"} {
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n))
		require.Zero(t, n)
	}
	down, err := migrations.AuthFS.ReadFile("auth/0028_mcp_as_bound_claim.down.sql")
	require.NoError(t, err)
	guard, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = guard.Exec(ctx, string(down))
	require.ErrorContains(t, err, "MCP AS bound claims still retained")
	require.NoError(t, guard.Rollback(ctx))
}
