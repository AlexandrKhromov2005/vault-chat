package integration

import (
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func TestMCPASStartBoundPendingSchemaAtomic(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	// Replay tombstones intentionally survive newTestPool's user cascade.
	// Compare the global count before/after rather than assuming an empty
	// history when this test follows ordinary renewal/redemption fixtures.
	var replayBefore int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays").Scan(&replayBefore))
	f := seedPendingConsent(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	users := repository.NewUserRepository(runtime)
	sessions := repository.NewSessionRepository(runtime)
	hasher := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	const password = "synthetic-schema-only-bound-password"
	hash, err := hasher.Hash(password)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
	require.NoError(t, err)
	u, err := users.GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(u.ID, u.Email, u.Username, f.session)
	require.NoError(t, err)
	store := newReviewStore(t, runtime)
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	startID := uuid.NewString()
	startDigest := sha256.Sum256([]byte(startID))
	var count int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, startID, startDigest[:], f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&count))
	require.Equal(t, 1, count)
	review, challenge, err := svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: startID, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt})
	require.NoError(t, err)
	require.NoError(t, svc.VerifyMCPBoundReviewPassword(ctx, access, password, reviewTestOrigin, review.ID, challenge))
	var verified time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT bound_password_verified_at FROM mcp_as_transactions WHERE id=$1::uuid", startID).Scan(&verified))
	// Only this disposable synthetic fixture performs a bound pending INSERT;
	// no actual service/user operation can make one in this slice.
	const insert = `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_pending_consents(id,nonce_digest,proposed_grant_id,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,scope,room_ids,grant_expires_at,created_at,expires_at,owner_password_verified_at,owner_confirmed_at,owner_confirmation_method,as_transaction_id,as_review_id)
SELECT $1::uuid,$2,$3::uuid,$4::uuid,$5::uuid,$6::uuid,$7::uuid,3,7,'mcp:read',$8::uuid[],$9,ts.now,ts.now+interval '5 seconds',$10,ts.now,'vault-current-password-v1',$11::uuid,$12::uuid FROM ts`
	id, grantID := uuid.NewString(), uuid.NewString()
	secret := sha256.Sum256([]byte(id))
	nonce := "mcp-consent1." + base64.RawURLEncoding.EncodeToString(secret[:])
	digest := sha256.Sum256(append([]byte("vault-chat:mcp-pending-consent:v1\x00"), secret[:]...))
	args := []any{id, digest[:], grantID, f.owner.owner, f.owner.agent, f.owner.link, f.family, review.Request.Consent.RoomIDs, review.Request.Consent.GrantExpiresAt, verified, startID, review.ID}
	marker := func() string {
		t.Helper()
		var v string
		require.NoError(t, pool.QueryRow(ctx, "SELECT coalesce(bound_pending_intent_id::text,'') FROM mcp_as_transactions WHERE id=$1::uuid", startID).Scan(&v))
		return v
	}
	wrong := append([]any(nil), args...)
	wrong[7] = []string{uuid.NewString()}
	_, err = runtime.Exec(ctx, insert, wrong...)
	expectMCPConstraint(t, err)
	require.Empty(t, marker())
	partial := append([]any(nil), args...)
	partial[11] = nil
	_, err = runtime.Exec(ctx, insert, partial...)
	expectMCPConstraint(t, err)
	require.Empty(t, marker())
	// BEFORE INSERT reserves the start, but explicit transaction rollback or
	// a skipped INSERT must never leave a durable orphan marker.
	tx, err := runtime.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, insert, args...)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback(ctx))
	require.Empty(t, marker())
	other := seedPendingConsent(t, pool)
	otherPending, _ := beginPendingConsent(t, repository.NewMCPConsentRepository(runtime), other)
	collision := append([]any(nil), args...)
	collision[0] = otherPending.ID
	_, err = runtime.Exec(ctx, insert+" ON CONFLICT(id) DO NOTHING", collision...)
	expectMCPConstraint(t, err)
	require.Empty(t, marker())
	_, err = runtime.Exec(ctx, insert, args...)
	require.NoError(t, err)
	require.Equal(t, id, marker())
	var reviewMarker string
	require.NoError(t, pool.QueryRow(ctx, "SELECT bound_pending_intent_id::text FROM mcp_owner_reviews WHERE id=$1::uuid", review.ID).Scan(&reviewMarker))
	require.Equal(t, id, reviewMarker)
	status, err := svc.MCPBoundReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, "pending", status.State)
	require.ErrorIs(t, svc.CancelMCPReview(ctx, access, reviewTestOrigin, review.ID), repository.ErrMCPConsentDenied)
	repo := repository.NewMCPConsentRepository(runtime)
	_, err = repo.InspectPending(ctx, f.owner.owner, f.session, id, nonce)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.ErrorIs(t, repo.Cancel(ctx, f.owner.owner, f.session, id), repository.ErrMCPConsentDenied)
	var created, expires time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT created_at,expires_at FROM mcp_pending_consents WHERE id=$1::uuid", id).Scan(&created, &expires))
	intent := domain.MCPPendingConsent{ID: id, ProposedGrantID: grantID, OwnerID: f.owner.owner, AgentID: f.owner.agent, Principal: f.owner.principal, RoomIDs: review.Request.Consent.RoomIDs, Scope: "mcp:read", GrantExpiresAt: review.Request.Consent.GrantExpiresAt, CreatedAt: created, ExpiresAt: expires}
	as := newSyntheticConsentAS(t)
	jti := "synthetic-bound-denied-" + uuid.NewString()
	assertion := as.sign(t, &intent, nonce, jti, 10*time.Second, nil)
	redeemer := newConsentRedeemer(t, runtime, as)
	_, err = redeemer.Redeem(ctx, id, assertion)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = redeemer.RedeemRenewal(ctx, id, assertion)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	for _, q := range []string{"UPDATE mcp_pending_consents SET as_transaction_id=NULL,as_review_id=NULL WHERE id=$1::uuid", "UPDATE mcp_pending_consents SET redeemed_at=clock_timestamp() WHERE id=$1::uuid", "UPDATE mcp_pending_consents SET cancelled_at=clock_timestamp() WHERE id=$1::uuid"} {
		_, err = runtime.Exec(ctx, q, id)
		expectMCPConstraint(t, err)
	}
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants").Scan(&count))
	require.Zero(t, count)
	replayDigest := replayDigestForTest(jti)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid OR digest=$2", id, replayDigest[:]).Scan(&count))
	require.Zero(t, count)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays").Scan(&count))
	require.Equal(t, replayBefore, count)
	// The exact pending expires independently of the already consumed
	// password proof. Its retained association cannot make it redeemable.
	if delay := time.Until(expires.Add(20 * time.Millisecond)); delay > 0 {
		time.Sleep(delay)
	}
	status, err = svc.MCPBoundReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, "expired", status.State)
	require.Equal(t, id, marker())
	_, err = redeemer.Redeem(ctx, id, assertion)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.ErrorIs(t, repo.Cancel(ctx, f.owner.owner, f.session, id), repository.ErrMCPConsentDenied)
	// Synthetic administrator-only malformed/future proof fixture. The
	// immutable 0029 pair constraint denies inversion; an ordered pair in
	// the future can model DB clock disagreement, but it cannot authorize
	// even a nonauthorizing bound pending insertion before confirmed_at.
	future := seedPendingConsent(t, pool)
	futureID := uuid.NewString()
	futureDigest := sha256.Sum256([]byte(futureID))
	require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, futureID, futureDigest[:], future.owner.principal.Issuer, future.owner.principal.Subject, future.owner.principal.ClientID, future.owner.principal.Resource).Scan(&count))
	require.Equal(t, 1, count)
	futureReview, futureChallenge, err := store.PrepareBound(ctx, reviewOwnerFixture(future), reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: futureID, AgentID: future.owner.agent, RoomIDs: future.request.RoomIDs, GrantExpiresAt: future.request.GrantExpiresAt})
	require.NoError(t, err)
	_, err = store.ClaimBound(ctx, reviewOwnerFixture(future), reviewTestOrigin, futureReview.ID, futureChallenge)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now) UPDATE mcp_as_transactions SET bound_password_verified_at=ts.now+interval '6 seconds',bound_password_confirmed_at=ts.now+interval '5 seconds' FROM ts WHERE id=$1::uuid`, futureID)
	expectMCPConstraint(t, err)
	var futureVerified time.Time
	require.NoError(t, pool.QueryRow(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now) UPDATE mcp_as_transactions SET bound_password_verified_at=ts.now+interval '5 seconds',bound_password_confirmed_at=ts.now+interval '6 seconds' FROM ts WHERE id=$1::uuid RETURNING bound_password_verified_at`, futureID).Scan(&futureVerified))
	futurePendingID := uuid.NewString()
	futureNonceDigest := sha256.Sum256([]byte(futurePendingID))
	_, err = runtime.Exec(ctx, insert, futurePendingID, futureNonceDigest[:], uuid.NewString(), future.owner.owner, future.owner.agent, future.owner.link, future.family, futureReview.Request.Consent.RoomIDs, futureReview.Request.Consent.GrantExpiresAt, futureVerified, futureID, futureReview.ID)
	expectMCPConstraint(t, err)
	var futureMarker *string
	require.NoError(t, pool.QueryRow(ctx, "SELECT bound_pending_intent_id::text FROM mcp_as_transactions WHERE id=$1::uuid", futureID).Scan(&futureMarker))
	require.Nil(t, futureMarker)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE id=$1::uuid", futurePendingID).Scan(&count))
	require.Zero(t, count)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants").Scan(&count))
	require.Zero(t, count)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays").Scan(&count))
	require.Equal(t, replayBefore, count)
	down, err := migrations.AuthFS.ReadFile("auth/0031_mcp_as_bound_pending.down.sql")
	require.NoError(t, err)
	guard, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = guard.Exec(ctx, string(down))
	require.ErrorContains(t, err, "MCP AS bound pending states still retained")
	require.NoError(t, guard.Rollback(ctx))
}
