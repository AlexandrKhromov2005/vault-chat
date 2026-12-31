package integration

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

func TestMCPASStartBoundStatusExpiredHistoricalProof(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	store := newReviewStore(t, runtime)
	owner := reviewOwnerFixture(f)
	startID, reviewID := uuid.NewString(), uuid.NewString()
	startDigest := sha256.Sum256([]byte(startID))
	challengeDigest := sha256.Sum256([]byte(reviewID))
	// Synthetic historical timestamps model an already consumed, previously
	// valid proof older than 30s while the start/review are still alive.
	// No runtime deadline or application clock is changed.
	_, err := pool.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
SELECT $1::uuid,$2,$3::uuid,$4::uuid,mcp_agent_principal_digest($5,$6,$7,$8),3,'mcp:read',ts.now-interval '2 minutes',ts.now+interval '3 minutes' FROM ts`, startID, startDigest[:], f.owner.owner, f.owner.link, f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource)
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_owner_reviews(id,as_transaction_id,challenge_digest,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,origin,scope,room_ids,grant_expires_at,created_at,expires_at,retain_until)
SELECT $1::uuid,$2::uuid,$3,$4::uuid,$5::uuid,$6::uuid,$7::uuid,3,7,$8,'mcp:read',$9::uuid[],ts.now+interval '1 hour',ts.now-interval '1 minute',ts.now+interval '1 minute',ts.now+interval '9 minutes' FROM ts`, reviewID, startID, challengeDigest[:], f.owner.owner, f.owner.agent, f.owner.link, f.family, reviewTestOrigin, f.request.RoomIDs)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE mcp_as_transactions SET bound_claimed_at=clock_timestamp()-interval '45 seconds' WHERE id=$1::uuid`, startID)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now) UPDATE mcp_as_transactions SET bound_password_verified_at=ts.now-interval '35 seconds',bound_password_confirmed_at=ts.now-interval '34 seconds' FROM ts WHERE id=$1::uuid`, startID)
	require.NoError(t, err)
	var active bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT a.expires_at>clock_timestamp() AND r.expires_at>clock_timestamp() FROM mcp_as_transactions a JOIN mcp_owner_reviews r ON a.reserved_review_id=r.id WHERE a.id=$1::uuid`, startID).Scan(&active))
	require.True(t, active)
	status, err := store.BoundStatus(ctx, owner, reviewTestOrigin, reviewID)
	require.NoError(t, err)
	require.Equal(t, "expired", status.State)
	_, err = store.Status(ctx, owner, reviewTestOrigin, reviewID)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	// A separate ordinary review is intentionally blocked by the unfinished
	// bound review's existing per-agent reservation. Bound status cannot
	// silently make it reusable or grant any authority.
	_, _, err = store.Prepare(ctx, owner, reviewTestOrigin, domain.MCPReviewRequest{Consent: f.request})
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents").Scan(&count))
	require.Zero(t, count)
}
