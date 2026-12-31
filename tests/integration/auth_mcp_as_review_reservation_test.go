package integration

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func TestMCPASStartBoundReviewReservationSchema(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	foreign := seedPendingConsent(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	startID := uuid.NewString()
	startDigest := sha256.Sum256([]byte(startID))
	var admitted int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, startID, startDigest[:], f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&admitted))
	require.Equal(t, 1, admitted)
	reviewID := uuid.NewString()
	secret := sha256.Sum256([]byte(reviewID))
	challenge := "mcp-review1." + base64.RawURLEncoding.EncodeToString(secret[:])
	digest := sha256.Sum256(append([]byte("vault-chat:mcp-owner-review:v1\x00"), secret[:]...))
	// Only this synthetic fixture submits the new association column. The
	// actual application has no PrepareBound adapter yet. All other fields
	// come from the already verified synthetic owner/session fixture.
	insert := func(f pendingConsentFixture, id, transaction, origin string, challengeDigest [32]byte) error {
		_, err := runtime.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_owner_reviews(id,as_transaction_id,challenge_digest,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,origin,scope,room_ids,grant_expires_at,created_at,expires_at,retain_until)
SELECT $1::uuid,$2::uuid,$3,$4::uuid,$5::uuid,$6::uuid,$7::uuid,3,7,$8,'mcp:read',$9::uuid[],ts.now+interval '1 hour',ts.now,ts.now+interval '1 minute',ts.now+interval '10 minutes' FROM ts`, id, transaction, challengeDigest[:], f.owner.owner, f.owner.agent, f.owner.link, f.family, origin, f.request.RoomIDs)
		return err
	}
	reservation := func() string {
		t.Helper()
		var id string
		require.NoError(t, pool.QueryRow(ctx, `SELECT coalesce(reserved_review_id::text,'') FROM mcp_as_transactions WHERE id=$1::uuid`, startID).Scan(&id))
		return id
	}
	// A foreign owner cannot consume the slot, and a later CHECK failure
	// must roll back the start reservation as well as the review INSERT.
	expectMCPConstraint(t, insert(foreign, reviewID, startID, reviewTestOrigin, digest))
	require.Empty(t, reservation())
	expectMCPConstraint(t, insert(f, reviewID, startID, "invalid-origin", digest))
	require.Empty(t, reservation())
	require.NoError(t, insert(f, reviewID, startID, reviewTestOrigin, digest))
	require.Equal(t, reviewID, reservation())
	_, err := runtime.Exec(ctx, `UPDATE mcp_as_transactions SET reserved_review_id=NULL WHERE id=$1::uuid`, startID)
	require.Error(t, err)
	_, err = runtime.Exec(ctx, `UPDATE mcp_owner_reviews SET as_transaction_id=NULL WHERE id=$1::uuid`, reviewID)
	expectMCPConstraint(t, err)
	_, err = runtime.Exec(ctx, `UPDATE mcp_owner_reviews SET claimed_at=clock_timestamp() WHERE id=$1::uuid`, reviewID)
	expectMCPConstraint(t, err)
	store := newReviewStore(t, runtime)
	_, err = store.Claim(ctx, reviewOwnerFixture(f), reviewTestOrigin, reviewID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.NoError(t, store.Cancel(ctx, reviewOwnerFixture(f), reviewTestOrigin, reviewID))
	secondID := uuid.NewString()
	secondDigest := sha256.Sum256([]byte(secondID))
	expectMCPConstraint(t, insert(f, secondID, startID, reviewTestOrigin, secondDigest))
	// The review disappears through genuine agent deletion, but the start
	// cannot become reusable by a different agent owned by the same human.
	_, err = pool.Exec(ctx, `DELETE FROM users WHERE id=$1::uuid`, f.owner.agent)
	require.NoError(t, err)
	var n int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_owner_reviews WHERE id=$1::uuid`, reviewID).Scan(&n))
	require.Zero(t, n)
	require.Equal(t, reviewID, reservation())
	f.owner.agent = uuid.NewString()
	_, err = pool.Exec(ctx, `INSERT INTO users(id,email,username,password_hash,email_verification_required,account_kind,credential_version)
VALUES($1::uuid,$2,$3,'!vault-mcp-no-password!',true,'mcp_agent',7)`, f.owner.agent, f.owner.agent+"@mcp-agent.invalid", "agent"+f.owner.agent[:8])
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)`, f.owner.agent, f.owner.owner)
	require.NoError(t, err)
	expectMCPConstraint(t, insert(f, secondID, startID, reviewTestOrigin, secondDigest))
	require.Equal(t, reviewID, reservation())
	for _, table := range []string{"mcp_pending_consents", "mcp_grants"} {
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n))
		require.Zero(t, n)
	}
	down, err := migrations.AuthFS.ReadFile("auth/0026_mcp_as_review_reservation.down.sql")
	require.NoError(t, err)
	guard, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = guard.Exec(ctx, string(down))
	require.ErrorContains(t, err, "MCP AS review reservations still retained")
	require.NoError(t, guard.Rollback(ctx))
}
