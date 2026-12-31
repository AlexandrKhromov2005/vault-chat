package integration

import (
	"crypto/sha256"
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

func TestMCPASStartPrepareBoundActualOwnerSession(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	foreign := seedPendingConsent(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	users := repository.NewUserRepository(runtime)
	sessions := repository.NewSessionRepository(runtime)
	hasher := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	store := newReviewStore(t, runtime)
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store))
	require.NoError(t, err)
	issue := func(f pendingConsentFixture) string {
		t.Helper()
		u, err := users.GetByID(ctx, f.owner.owner)
		require.NoError(t, err)
		access, _, err := tokens.IssueAccessToken(u.ID, u.Email, u.Username, f.session)
		require.NoError(t, err)
		return access
	}
	startID := uuid.NewString()
	digest := sha256.Sum256([]byte(startID))
	// Near-expiry synthetic start tests the actual bound deadline clamp. The
	// ordinary authenticated start allocation is exercised separately.
	var asExpiry time.Time
	require.NoError(t, pool.QueryRow(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
SELECT $1::uuid,$2,$3::uuid,$4::uuid,mcp_agent_principal_digest($5,$6,$7,$8),3,'mcp:read',ts.now-interval '4 minutes 30 seconds',ts.now+interval '30 seconds' FROM ts RETURNING expires_at`, startID, digest[:], f.owner.owner, f.owner.link, f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&asExpiry))
	request := domain.MCPBoundReviewRequest{TransactionID: startID, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt}
	access := issue(f)
	foreignAccess := issue(foreign)
	_, _, err = svc.PrepareMCPBoundReview(ctx, "invalid", reviewTestOrigin, request)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	_, _, err = svc.PrepareMCPBoundReview(ctx, access, "https://foreign.example.test", request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	wrongAgent := request
	wrongAgent.AgentID = foreign.owner.agent
	_, _, err = svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, wrongAgent)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, _, err = svc.PrepareMCPBoundReview(ctx, foreignAccess, reviewTestOrigin, request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	var reservation *string
	require.NoError(t, pool.QueryRow(ctx, "SELECT reserved_review_id::text FROM mcp_as_transactions WHERE id=$1::uuid", startID).Scan(&reservation))
	require.Nil(t, reservation)
	review, challenge, err := svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, request)
	require.NoError(t, err)
	require.NotEmpty(t, challenge)
	require.Equal(t, startID, review.ASTransactionID)
	require.Equal(t, f.owner.principal, review.Request.Consent.Principal)
	require.Equal(t, request.AgentID, review.Request.Consent.AgentID)
	require.Equal(t, request.RoomIDs, review.Request.Consent.RoomIDs)
	require.Equal(t, "mcp:read", review.Request.Consent.Scope)
	require.True(t, asExpiry.Equal(review.ExpiresAt))
	require.NoError(t, pool.QueryRow(ctx, "SELECT reserved_review_id::text FROM mcp_as_transactions WHERE id=$1::uuid", startID).Scan(&reservation))
	require.NotNil(t, reservation)
	require.Equal(t, review.ID, *reservation)
	_, _, err = svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, _, err = svc.ConfirmMCPReviewedConsent(ctx, access, "synthetic-not-verified", reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	status, err := svc.MCPBoundReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, "ready", status.State)
	_, err = svc.MCPBoundReviewStatus(ctx, foreignAccess, reviewTestOrigin, review.ID)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = svc.MCPBoundReviewStatus(ctx, access, "https://foreign.example.test", review.ID)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.NoError(t, svc.CancelMCPReview(ctx, access, reviewTestOrigin, review.ID))
	_, _, err = svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	for _, table := range []string{"mcp_pending_consents", "mcp_grants"} {
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n))
		require.Zero(t, n)
	}
	require.NoError(t, sessions.RevokeFamily(ctx, f.owner.owner, f.session))
	_, _, err = svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, request)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	_, _, err = svc.PrepareMCPBoundReview(ctx, foreignAccess, reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: uuid.NewString(), AgentID: foreign.owner.agent, RoomIDs: foreign.request.RoomIDs, GrantExpiresAt: foreign.request.GrantExpiresAt})
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
}
