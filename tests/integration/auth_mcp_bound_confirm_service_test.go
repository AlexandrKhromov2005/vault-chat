package integration

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

func TestMCPASStartBoundConfirmActualService(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	users := repository.NewUserRepository(runtime)
	sessions := repository.NewSessionRepository(runtime)
	hasher := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	store := newReviewStore(t, runtime)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, err := service.NewService(users, sessions, hasher, tokens, log, service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	svc2, err := service.NewService(users, sessions, hasher, tokens, log, service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	local, err := service.NewService(users, sessions, hasher, tokens, log, service.WithMCPReviewStore(store))
	require.NoError(t, err)
	const password = "synthetic-bound-confirm-password"
	prepare := func(t *testing.T, f pendingConsentFixture, prior domain.MCPConsentRenewal) (string, *domain.MCPConsentReview, string) {
		t.Helper()
		hash, err := hasher.Hash(password)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
		require.NoError(t, err)
		u, err := users.GetByID(ctx, f.owner.owner)
		require.NoError(t, err)
		access, _, err := tokens.IssueAccessToken(u.ID, u.Email, u.Username, f.session)
		require.NoError(t, err)
		id := uuid.NewString()
		digest := sha256.Sum256([]byte(id))
		var n int
		require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, id, digest[:], f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&n))
		require.Equal(t, 1, n)
		rooms := f.request.RoomIDs
		if prior != (domain.MCPConsentRenewal{}) {
			rooms = rooms[:1]
		}
		review, challenge, err := svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: id, AgentID: f.owner.agent, RoomIDs: rooms, GrantExpiresAt: f.request.GrantExpiresAt, Prior: prior})
		require.NoError(t, err)
		return access, review, challenge
	}
	assertNoPending := func(t *testing.T, review *domain.MCPConsentReview) {
		t.Helper()
		var verified *time.Time
		var marker *string
		require.NoError(t, pool.QueryRow(ctx, "SELECT bound_password_verified_at,bound_pending_intent_id::text FROM mcp_as_transactions WHERE id=$1::uuid", review.ASTransactionID).Scan(&verified, &marker))
		require.Nil(t, verified)
		require.Nil(t, marker)
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE as_transaction_id=$1::uuid", review.ASTransactionID).Scan(&n))
		require.Zero(t, n)
	}
	assertReceipt := func(t *testing.T, f pendingConsentFixture, access string, review *domain.MCPConsentReview, receipt *domain.MCPBoundReviewStatus) {
		t.Helper()
		require.NotNil(t, receipt)
		require.Equal(t, "pending", receipt.State)
		_, err := uuid.Parse(receipt.PendingID)
		require.NoError(t, err)
		raw, err := json.Marshal(receipt)
		require.NoError(t, err)
		var projection map[string]string
		require.NoError(t, json.Unmarshal(raw, &projection))
		require.Equal(t, map[string]string{"State": "pending", "PendingID": receipt.PendingID}, projection)
		status, err := svc2.MCPBoundReviewStatus(ctx, access, reviewTestOrigin, review.ID)
		require.NoError(t, err)
		require.Equal(t, receipt, status)
		var exact bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT p.as_transaction_id=$2::uuid AND p.as_review_id=$3::uuid AND p.owner_user_id=$4::uuid AND p.agent_user_id=$5::uuid AND p.room_ids=$6::uuid[] AND octet_length(p.nonce_digest)=32 AND a.bound_password_verified_at=p.owner_password_verified_at AND a.bound_pending_intent_id=p.id AND p.redeemed_at IS NULL
FROM mcp_pending_consents p JOIN mcp_as_transactions a ON a.id=p.as_transaction_id WHERE p.id=$1::uuid`, receipt.PendingID, review.ASTransactionID, review.ID, f.owner.owner, f.owner.agent, review.Request.Consent.RoomIDs).Scan(&exact))
		require.True(t, exact)
	}
	t.Run("actual_initial_and_status_recovery", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		access, review, challenge := prepare(t, f, domain.MCPConsentRenewal{})
		foreign := seedPendingConsent(t, pool)
		foreignAccess, _, _ := prepare(t, foreign, domain.MCPConsentRenewal{})
		_, err := local.ConfirmMCPBoundReviewToPending(ctx, access, password, reviewTestOrigin, review.ID, challenge)
		require.ErrorIs(t, err, repository.ErrMCPConsentUnavailable)
		_, err = svc.ConfirmMCPBoundReviewToPending(ctx, foreignAccess, password, reviewTestOrigin, review.ID, challenge)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		_, err = svc.ConfirmMCPBoundReviewToPending(ctx, access, password, "https://foreign.example.test", review.ID, challenge)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		status, err := svc.MCPBoundReviewStatus(ctx, access, reviewTestOrigin, review.ID)
		require.NoError(t, err)
		require.Equal(t, domain.MCPBoundReviewStatus{State: "ready"}, *status)
		assertNoPending(t, review)
		receipt, err := svc.ConfirmMCPBoundReviewToPending(ctx, access, password, reviewTestOrigin, review.ID, challenge)
		require.NoError(t, err)
		assertReceipt(t, f, access, review, receipt)
		// Lost response is recovered via read-only status, not password retry.
		_, err = svc2.ConfirmMCPBoundReviewToPending(ctx, access, password, reviewTestOrigin, review.ID, challenge)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		_, err = svc2.MCPBoundReviewStatus(ctx, foreignAccess, reviewTestOrigin, review.ID)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		_, err = svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		_, _, err = svc.ConfirmMCPReviewedConsent(ctx, access, password, reviewTestOrigin, review.ID, challenge)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		require.ErrorIs(t, svc.CancelMCPReview(ctx, access, reviewTestOrigin, review.ID), repository.ErrMCPConsentDenied)
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
		require.Zero(t, n)
	})
	t.Run("wrong_password_burns_claim", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		access, review, challenge := prepare(t, f, domain.MCPConsentRenewal{})
		_, err := svc.ConfirmMCPBoundReviewToPending(ctx, access, "wrong-synthetic-password", reviewTestOrigin, review.ID, challenge)
		require.ErrorIs(t, err, service.ErrInvalidCredentials)
		assertNoPending(t, review)
		status, err := svc2.MCPBoundReviewStatus(ctx, access, reviewTestOrigin, review.ID)
		require.NoError(t, err)
		require.Equal(t, domain.MCPBoundReviewStatus{State: "claimed"}, *status)
		_, err = svc2.ConfirmMCPBoundReviewToPending(ctx, access, password, reviewTestOrigin, review.ID, challenge)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	})
	t.Run("logout_during_actual_hash", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		access, review, challenge := prepare(t, f, domain.MCPConsentRenewal{})
		h := &pausedConsentHasher{base: hasher, entered: make(chan struct{}), release: make(chan struct{})}
		paused, err := service.NewService(users, sessions, h, tokens, log, service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() {
			_, err := paused.ConfirmMCPBoundReviewToPending(ctx, access, password, reviewTestOrigin, review.ID, challenge)
			done <- err
		}()
		select {
		case <-h.entered:
		case <-time.After(5 * time.Second):
			close(h.release)
			t.Fatal("password verification did not start")
		}
		err = sessions.RevokeFamily(ctx, f.owner.owner, f.session)
		close(h.release)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, repository.ErrMCPConsentDenied)
		assertNoPending(t, review)
	})
	t.Run("actual_renewal", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		grants := repository.NewMCPGrantRepository(runtime)
		old, err := grants.Create(ctx, f.owner.owner, f.owner.request)
		require.NoError(t, err)
		require.NoError(t, grants.Revoke(ctx, old.OwnerID, old.ID))
		access, review, challenge := prepare(t, f, renewalRequestForFixture(f, 2).Prior)
		receipt, err := svc.ConfirmMCPBoundReviewToPending(ctx, access, password, reviewTestOrigin, review.ID, challenge)
		require.NoError(t, err)
		assertReceipt(t, f, access, review, receipt)
		requireNoRenewalGrant(t, pool, f, 1)
	})
}
