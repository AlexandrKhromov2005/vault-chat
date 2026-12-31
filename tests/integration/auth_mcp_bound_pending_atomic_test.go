package integration

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

func TestMCPASStartAtomicBoundPendingRepository(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	store := newReviewStore(t, runtime)
	prepare := func(t *testing.T, f pendingConsentFixture, prior domain.MCPConsentRenewal) (*domain.MCPReviewClaim, domain.MCPConsentConfirmation) {
		t.Helper()
		id := uuid.NewString()
		digest := sha256.Sum256([]byte(id))
		var n int
		require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, id, digest[:], f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&n))
		require.Equal(t, 1, n)
		rooms := f.request.RoomIDs
		if prior != (domain.MCPConsentRenewal{}) {
			rooms = rooms[:1]
		}
		review, challenge, err := store.PrepareBound(ctx, reviewOwnerFixture(f), reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: id, AgentID: f.owner.agent, RoomIDs: rooms, GrantExpiresAt: f.request.GrantExpiresAt, Prior: prior})
		require.NoError(t, err)
		claim, err := store.ClaimBound(ctx, reviewOwnerFixture(f), reviewTestOrigin, review.ID, challenge)
		require.NoError(t, err)
		// Repository-only synthetic trusted snapshot. Actual current-password
		// verification is exercised separately, not called from this new path.
		return claim, f.confirmation()
	}
	proof := func(t *testing.T, claim *domain.MCPReviewClaim) (verified *time.Time, marker *string) {
		t.Helper()
		require.NoError(t, pool.QueryRow(ctx, "SELECT bound_password_verified_at,bound_pending_intent_id::text FROM mcp_as_transactions WHERE id=$1::uuid", claim.ASTransactionID).Scan(&verified, &marker))
		return
	}
	assertPending := func(t *testing.T, f pendingConsentFixture, claim *domain.MCPReviewClaim, id string) {
		t.Helper()
		var n int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_pending_consents p JOIN mcp_as_transactions a ON a.id=p.as_transaction_id AND a.bound_pending_intent_id=p.id JOIN mcp_owner_reviews r ON r.id=p.as_review_id AND r.bound_pending_intent_id=p.id
WHERE p.id=$1::uuid AND p.owner_user_id=$2::uuid AND p.agent_user_id=$3::uuid AND p.room_ids=$4::uuid[] AND p.as_transaction_id=$5::uuid AND p.as_review_id=$6::uuid AND octet_length(p.nonce_digest)=32 AND p.owner_password_verified_at=a.bound_password_verified_at AND p.expires_at<=a.expires_at AND p.cancelled_at IS NULL AND p.redeemed_at IS NULL`, id, f.owner.owner, f.owner.agent, claim.Request.Consent.RoomIDs, claim.ASTransactionID, claim.ID).Scan(&n))
		require.Equal(t, 1, n)
		status, err := store.BoundStatus(ctx, reviewOwnerFixture(f), reviewTestOrigin, claim.ID)
		require.NoError(t, err)
		require.Equal(t, "pending", status.State)
	}
	t.Run("atomic_initial", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		claim, confirmation := prepare(t, f, domain.MCPConsentRenewal{})
		verified, marker := proof(t, claim)
		require.Nil(t, verified)
		require.Nil(t, marker)
		id, err := store.BeginBoundPendingConfirmed(ctx, confirmation, *claim)
		require.NoError(t, err)
		_, err = uuid.Parse(id)
		require.NoError(t, err)
		verified, marker = proof(t, claim)
		require.NotNil(t, verified)
		require.NotNil(t, marker)
		require.Equal(t, id, *marker)
		assertPending(t, f, claim, id)
		_, err = store.BeginBoundPendingConfirmed(ctx, confirmation, *claim)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
		require.Zero(t, n)
	})
	t.Run("standalone_proof_cannot_upgrade", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		claim, confirmation := prepare(t, f, domain.MCPConsentRenewal{})
		require.NoError(t, store.RecordBoundPasswordProof(ctx, confirmation, *claim))
		_, err := store.BeginBoundPendingConfirmed(ctx, confirmation, *claim)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		verified, marker := proof(t, claim)
		require.NotNil(t, verified)
		require.Nil(t, marker)
	})
	t.Run("insert_failure_rolls_back_proof", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		claim, confirmation := prepare(t, f, domain.MCPConsentRenewal{})
		other := seedPendingConsent(t, pool)
		existing, _ := beginPendingConsent(t, repository.NewMCPConsentRepository(runtime), other)
		digest := sha256.Sum256([]byte(uuid.NewString()))
		// Disposable direct definer call with a known duplicate pending ID
		// forces INSERT failure after the proof write, in the same transaction.
		var receipt *string
		err := runtime.QueryRow(ctx, `SELECT public.mcp_prepare_bound_pending($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6,$7,$8,$9,$10,$11,$12::uuid,$13::uuid,$14)::text`, claim.ID, claim.ASTransactionID, confirmation.OwnerID, confirmation.SessionID, confirmation.SessionFamilyID, confirmation.CredentialVersion, reviewTestOrigin, claim.Digest[:], claim.BoundClaimedAt, confirmation.PasswordVerifiedAt, confirmation.AccessExpiresAt, existing.ID, uuid.NewString(), digest[:]).Scan(&receipt)
		expectMCPConstraint(t, err)
		verified, marker := proof(t, claim)
		require.Nil(t, verified)
		require.Nil(t, marker)
		// Explicit synthetic retry after known rollback, not ambiguous commit.
		id, err := store.BeginBoundPendingConfirmed(ctx, confirmation, *claim)
		require.NoError(t, err)
		assertPending(t, f, claim, id)
	})
	t.Run("owner_drift_after_claim", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		claim, confirmation := prepare(t, f, domain.MCPConsentRenewal{})
		require.NoError(t, repository.NewSessionRepository(runtime).RevokeFamily(ctx, f.owner.owner, f.session))
		_, err := store.BeginBoundPendingConfirmed(ctx, confirmation, *claim)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		verified, marker := proof(t, claim)
		require.Nil(t, verified)
		require.Nil(t, marker)
	})
	t.Run("atomic_renewal", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		grants := repository.NewMCPGrantRepository(runtime)
		old, err := grants.Create(ctx, f.owner.owner, f.owner.request)
		require.NoError(t, err)
		require.NoError(t, grants.Revoke(ctx, old.OwnerID, old.ID))
		claim, confirmation := prepare(t, f, renewalRequestForFixture(f, 2).Prior)
		id, err := store.BeginBoundPendingConfirmed(ctx, confirmation, *claim)
		require.NoError(t, err)
		assertPending(t, f, claim, id)
		requireNoRenewalGrant(t, pool, f, 1)
		var exact bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT prior_grant_id=$2::uuid AND prior_epoch=1 AND prior_grant_version=2 FROM mcp_pending_consents WHERE id=$1::uuid`, id, old.ID).Scan(&exact))
		require.True(t, exact)
	})
}
