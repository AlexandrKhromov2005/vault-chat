package integration

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func TestMCPMessagesPreviewStorageOnly(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	current := newReviewStore(t, runtime)
	const scope = "mcp:messages:read"
	// Only the disposable migration owner can seed this nonauthorizing start.
	// The existing Auth allocator still has no new-scope entry point.
	start := uuid.NewString()
	startDigest := sha256.Sum256([]byte(start))
	const seed = `INSERT INTO mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
SELECT $1::uuid,$2,l.owner_user_id,l.id,mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri),l.owner_credential_version,$4,ts.now,ts.now+interval '5 minutes'
FROM mcp_principal_links l CROSS JOIN (SELECT clock_timestamp() AS now) ts WHERE l.id=$3::uuid`
	_, err := runtime.Exec(ctx, seed, start, startDigest[:], f.owner.link, scope)
	require.Error(t, err)
	_, err = pool.Exec(ctx, seed, start, startDigest[:], f.owner.link, scope)
	require.NoError(t, err)
	var count int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_resolve_as_review_start($1::uuid,$2::uuid,3)`, start, f.owner.owner).Scan(&count))
	require.Zero(t, count)
	_, _, err = current.PrepareBound(ctx, reviewOwnerFixture(f), reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: start, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt})
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	review := uuid.NewString()
	secret := sha256.Sum256([]byte(review))
	challenge := "mcp-review1." + base64.RawURLEncoding.EncodeToString(secret[:])
	digest := sha256.Sum256(append([]byte("vault-chat:mcp-owner-review:v1\x00"), secret[:]...))
	const insert = `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_owner_reviews(id,as_transaction_id,challenge_digest,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,origin,scope,room_ids,grant_expires_at,created_at,expires_at,retain_until)
SELECT $1::uuid,$2::uuid,$3,$4::uuid,$5::uuid,$6::uuid,$7::uuid,3,7,$8,$9,$10::uuid[],ts.now+interval '1 hour',ts.now,ts.now+interval '1 minute',ts.now+interval '10 minutes' FROM ts`
	_, err = runtime.Exec(ctx, insert, review, start, digest[:], f.owner.owner, f.owner.agent, f.owner.link, f.family, reviewTestOrigin, "mcp:read", f.request.RoomIDs)
	expectMCPConstraint(t, err)
	_, err = runtime.Exec(ctx, insert, review, nil, digest[:], f.owner.owner, f.owner.agent, f.owner.link, f.family, reviewTestOrigin, scope, f.request.RoomIDs)
	expectMCPConstraint(t, err)
	_, err = runtime.Exec(ctx, insert, review, start, digest[:], f.owner.owner, f.owner.agent, f.owner.link, f.family, reviewTestOrigin, scope, f.request.RoomIDs)
	require.NoError(t, err)
	var exact bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT a.scope=r.scope AND a.reserved_review_id=r.id AND r.scope=$2 FROM mcp_as_transactions a JOIN mcp_owner_reviews r ON a.id=r.as_transaction_id WHERE r.id=$1::uuid`, review, scope).Scan(&exact))
	require.True(t, exact)
	_, err = current.Claim(ctx, reviewOwnerFixture(f), reviewTestOrigin, review, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = current.ClaimBound(ctx, reviewOwnerFixture(f), reviewTestOrigin, review, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = runtime.Exec(ctx, `SELECT mcp_claim_as_bound_review($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,$5,$6,clock_timestamp()+interval '1 minute')`, review, f.owner.owner, f.session, f.family, reviewTestOrigin, digest[:])
	expectMCPConstraint(t, err)
	_, err = runtime.Exec(ctx, `UPDATE mcp_owner_reviews SET scope='mcp:read' WHERE id=$1::uuid`, review)
	expectMCPConstraint(t, err)
	_, err = pool.Exec(ctx, `UPDATE mcp_as_transactions SET scope='mcp:read' WHERE id=$1::uuid`, start)
	expectMCPConstraint(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT bound_claimed_at IS NULL AND bound_password_verified_at IS NULL AND bound_password_confirmed_at IS NULL AND bound_pending_intent_id IS NULL FROM mcp_as_transactions WHERE id=$1::uuid`, start).Scan(&exact))
	require.True(t, exact)
	require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_as_bound_review_status($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,$5) AS status WHERE status IS NOT NULL`, review, f.owner.owner, f.session, f.family, reviewTestOrigin).Scan(&count))
	require.Zero(t, count)
	require.NoError(t, current.Cancel(ctx, reviewOwnerFixture(f), reviewTestOrigin, review))
	for _, table := range []string{"mcp_pending_consents", "mcp_grants", "mcp_read_capabilities"} {
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&count))
		require.Zero(t, count)
	}
	// Existing metadata consent/agent history must not be upgraded, even after revoke.
	old := seedPendingConsent(t, pool)
	grants := repository.NewMCPGrantRepository(runtime)
	oldGrant, err := grants.Create(ctx, old.owner.owner, old.owner.request)
	require.NoError(t, err)
	require.Equal(t, "mcp:read", oldGrant.Scope)
	require.NoError(t, grants.Revoke(ctx, old.owner.owner, oldGrant.ID))
	newRequest := old.owner.request
	newRequest.Scope = scope
	newRequest.ID = uuid.NewString()
	_, err = grants.Create(ctx, old.owner.owner, newRequest)
	require.Error(t, err)
	oldStart := uuid.NewString()
	oldDigest := sha256.Sum256([]byte(oldStart))
	_, err = pool.Exec(ctx, seed, oldStart, oldDigest[:], old.owner.link, scope)
	require.NoError(t, err)
	oldReview := uuid.NewString()
	oldChallenge := sha256.Sum256([]byte(oldReview))
	_, err = runtime.Exec(ctx, insert, oldReview, oldStart, oldChallenge[:], old.owner.owner, old.owner.agent, old.owner.link, old.family, reviewTestOrigin, scope, old.request.RoomIDs)
	expectMCPConstraint(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT reserved_review_id IS NULL FROM mcp_as_transactions WHERE id=$1::uuid`, oldStart).Scan(&exact))
	require.True(t, exact)
	rollback, err := migrations.AuthFS.ReadFile("auth/0039_mcp_messages_preview.down.sql")
	require.NoError(t, err)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, string(rollback))
	require.ErrorContains(t, err, "MCP message preview rows still retained")
	require.NoError(t, tx.Rollback(ctx))
}

// A storage-only new scope must not regress already-confirmed metadata
// reviews. Check the actual latest pending-aware observer before and after
// a disposable down/up migration, with no grant or external token issuance.
func TestMCPMessagesPreviewPreservesMetadataPendingStatus(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	store := newReviewStore(t, runtime)
	start := uuid.NewString()
	digest := sha256.Sum256([]byte(start))
	var admitted int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, start, digest[:], f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&admitted))
	require.Equal(t, 1, admitted)
	owner := reviewOwnerFixture(f)
	review, challenge, err := store.PrepareBound(ctx, owner, reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: start, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt})
	require.NoError(t, err)
	require.Equal(t, "mcp:read", review.Request.Consent.Scope)
	claim, err := store.ClaimBound(ctx, owner, reviewTestOrigin, review.ID, challenge)
	require.NoError(t, err)
	pending, err := store.BeginBoundPendingConfirmed(ctx, f.confirmation(), *claim)
	require.NoError(t, err)
	require.NotEmpty(t, pending)
	status, err := store.BoundStatus(ctx, owner, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, &domain.MCPBoundReviewStatus{State: "pending", PendingID: pending}, status)
	down, err := migrations.AuthFS.ReadFile("auth/0039_mcp_messages_preview.down.sql")
	require.NoError(t, err)
	up, err := migrations.AuthFS.ReadFile("auth/0039_mcp_messages_preview.up.sql")
	require.NoError(t, err)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	// DDL is confined to this uncommitted synthetic transaction; the test
	// database migration inventory is not modified and cleanup rolls back.
	for _, sql := range []string{string(down), string(up)} {
		_, err = tx.Exec(ctx, sql)
		require.NoError(t, err)
		var state string
		require.NoError(t, tx.QueryRow(ctx, `SELECT mcp_as_bound_review_status($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,$5)`, review.ID, f.owner.owner, f.session, f.family, reviewTestOrigin).Scan(&state))
		require.Equal(t, "pending", state)
	}
	require.NoError(t, tx.Rollback(ctx))
	status, err = store.BoundStatus(ctx, owner, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, &domain.MCPBoundReviewStatus{State: "pending", PendingID: pending}, status)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid`, f.owner.agent).Scan(&count))
	require.Zero(t, count)
}
