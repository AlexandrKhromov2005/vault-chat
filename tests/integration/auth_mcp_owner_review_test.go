package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

const reviewTestOrigin = "https://vault.example.test"

func reviewOwnerFixture(f pendingConsentFixture) domain.MCPReviewOwner {
	return domain.MCPReviewOwner{OwnerID: f.owner.owner, SessionID: f.session, SessionFamilyID: f.family, CredentialVersion: 3, AccessExpiresAt: time.Now().Add(time.Minute)}
}

func newReviewStore(t *testing.T, pool *pgxpool.Pool) *repository.MCPReviewRepository {
	t.Helper()
	r, err := repository.NewMCPReviewRepository(pool, reviewTestOrigin)
	require.NoError(t, err)
	return r
}

func TestMCPReviewedConsentActualOwnerToInitialAndRenewal(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	password := "synthetic-reviewed-owner1"
	hasher := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	hash, err := hasher.Hash(password)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
	require.NoError(t, err)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	users := repository.NewUserRepository(runtime)
	sessions := repository.NewSessionRepository(runtime)
	owner, err := users.GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
	require.NoError(t, err)
	store := newReviewStore(t, runtime)
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store))
	require.NoError(t, err)

	req := domain.MCPReviewRequest{Consent: f.request}
	review, challenge, err := svc.PrepareMCPReview(ctx, access, reviewTestOrigin, req)
	require.NoError(t, err)
	require.NotEmpty(t, challenge)
	require.Equal(t, req.Consent.RoomIDs, review.Request.Consent.RoomIDs)
	require.Equal(t, req.Consent.AgentID, review.Request.Consent.AgentID)
	require.Equal(t, req.Consent.Principal, review.Request.Consent.Principal)
	require.True(t, req.Consent.GrantExpiresAt.Truncate(time.Microsecond).Equal(review.Request.Consent.GrantExpiresAt))
	require.LessOrEqual(t, review.ExpiresAt.Sub(review.CreatedAt), 2*time.Minute)
	status, err := svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "ready"}, *status)
	var stored []byte
	require.NoError(t, runtime.QueryRow(ctx, "SELECT challenge_digest FROM mcp_owner_reviews WHERE id=$1::uuid", review.ID).Scan(&stored))
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(challenge, "mcp-review1."))
	require.NoError(t, err)
	require.Len(t, raw, 32)
	expected := sha256.Sum256(append([]byte("vault-chat:mcp-owner-review:v1\x00"), raw...))
	require.Equal(t, expected[:], stored)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Zero(t, n)

	// A foreign Origin cannot claim the reviewed request.
	_, _, err = svc.ConfirmMCPReviewedConsent(ctx, access, password, "https://foreign.example.test", review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	// Wrong password consumes the one-use claim but never creates pending.
	_, _, err = svc.ConfirmMCPReviewedConsent(ctx, access, "wrong-synthetic-password", reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, service.ErrInvalidCredentials)
	status, err = svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "claimed"}, *status)
	_, _, err = svc.ConfirmMCPReviewedConsent(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.NoError(t, svc.CancelMCPReview(ctx, access, reviewTestOrigin, review.ID))
	status, err = svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "cancelled"}, *status)

	review, challenge, err = svc.PrepareMCPReview(ctx, access, reviewTestOrigin, req)
	require.NoError(t, err)
	approved := append([]string(nil), review.Request.Consent.RoomIDs...)
	req.Consent.RoomIDs[0] = uuid.NewString() // a changed client-side object is irrelevant
	i, nonce, err := svc.ConfirmMCPReviewedConsent(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.NoError(t, err)
	require.NotEmpty(t, nonce)
	require.Equal(t, approved, i.RoomIDs)
	require.Equal(t, domain.MCPConsentRenewal{}, i.Renewal)
	status, err = svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "pending", PendingID: i.ID}, *status)
	require.ErrorIs(t, svc.CancelMCPReview(ctx, access, reviewTestOrigin, review.ID), repository.ErrMCPConsentDenied)
	_, _, err = svc.ConfirmMCPReviewedConsent(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, runtime, a)
	g, err := r.Redeem(ctx, i.ID, a.sign(t, i, nonce, uuid.NewString(), time.Minute, nil))
	require.NoError(t, err)
	require.Equal(t, approved, g.RoomIDs)
	requireExactGrantEpoch(t, pool, g, 1)
	grants := repository.NewMCPGrantRepository(runtime)
	require.NoError(t, grants.Revoke(ctx, g.OwnerID, g.ID))

	// Same reviewed flow for a separate explicitly chosen renewal.
	renewal := domain.MCPReviewRequest{Consent: domain.MCPConsentRequest{AgentID: g.AgentID, Principal: g.Principal, RoomIDs: approved[:1],
		Scope: "mcp:read", GrantExpiresAt: time.Now().Add(time.Hour)},
		Prior: domain.MCPConsentRenewal{PriorGrantID: g.ID, PriorEpoch: 1, PriorVersion: 2}}
	review, challenge, err = svc.PrepareMCPReview(ctx, access, reviewTestOrigin, renewal)
	require.NoError(t, err)
	require.Equal(t, renewal.Prior, review.Request.Prior)
	i, nonce, err = svc.ConfirmMCPReviewedConsent(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.NoError(t, err)
	require.Equal(t, renewal.Prior, i.Renewal)
	require.Equal(t, renewal.Consent.RoomIDs, i.RoomIDs)
	status, err = svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "pending", PendingID: i.ID}, *status)
	second, err := r.RedeemRenewal(ctx, i.ID, a.sign(t, i, nonce, uuid.NewString(), time.Minute, nil))
	require.NoError(t, err)
	requireExactGrantEpoch(t, pool, second, 2)
	require.Equal(t, approved[:1], second.RoomIDs)
	_, err = grants.ResolveCurrent(ctx, g.Principal, g.ID, "mcp:read")
	require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id=$1::uuid", f.owner.owner).Scan(&n))
	require.Equal(t, 1, n)
}

func TestMCPOwnerReviewClaimConcurrentAndExactPendingRollback(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	owner := reviewOwnerFixture(f)
	store := newReviewStore(t, pool)
	req := domain.MCPReviewRequest{Consent: f.request}
	review, challenge, err := store.Prepare(ctx, owner, reviewTestOrigin, req)
	require.NoError(t, err)
	_, _, err = store.Prepare(ctx, owner, reviewTestOrigin, req)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	wrongChallenge := "mcp-review1." + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	_, err = store.Claim(ctx, owner, reviewTestOrigin, review.ID, wrongChallenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	foreign := reviewOwnerFixture(seedPendingConsent(t, pool))
	_, err = store.Claim(ctx, foreign, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	otherFamily := uuid.NewString()
	require.NoError(t, repository.NewSessionRepository(pool).Create(ctx, &domain.Session{ID: otherFamily, UserID: owner.OwnerID, CredentialVersion: owner.CredentialVersion, ExpiresAt: time.Now().Add(time.Minute)}))
	other := owner
	other.SessionID, other.SessionFamilyID = otherFamily, otherFamily
	_, err = store.Claim(ctx, other, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = store.Status(ctx, other, reviewTestOrigin, review.ID)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	// Changing the stored approved room or marking a result arbitrarily is
	// denied even via the synthetic migration-owner test connection.
	_, err = pool.Exec(ctx, "UPDATE mcp_owner_reviews SET room_ids=ARRAY[$2::uuid] WHERE id=$1::uuid", review.ID, uuid.NewString())
	expectMCPConstraint(t, err)
	_, err = pool.Exec(ctx, "UPDATE mcp_owner_reviews SET pending_intent_id=$2::uuid WHERE id=$1::uuid", review.ID, uuid.NewString())
	expectMCPConstraint(t, err)

	type result struct {
		claim *domain.MCPReviewClaim
		err   error
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			claim, err := store.Claim(ctx, owner, reviewTestOrigin, review.ID, challenge)
			done <- result{claim, err}
		}()
	}
	close(start)
	var claimed *domain.MCPReviewClaim
	var successes int
	for range 2 {
		select {
		case got := <-done:
			if got.err == nil {
				claimed = got.claim
				successes++
			} else {
				require.ErrorIs(t, got.err, repository.ErrMCPConsentDenied)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("review claim did not finish")
		}
	}
	require.Equal(t, 1, successes)
	require.NotNil(t, claimed)
	forged := *claimed
	forged.Request.Consent.RoomIDs = []string{uuid.NewString()}
	_, _, err = store.BeginReviewedConfirmed(ctx, f.confirmation(), forged)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Zero(t, n)
	// A change after review (agent credential version) makes the final
	// terminal linkage fail and rolls back any tentative pending insertion.
	_, err = pool.Exec(ctx, "UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid", f.owner.agent)
	require.NoError(t, err)
	_, _, err = store.BeginReviewedConfirmed(ctx, f.confirmation(), *claimed)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Zero(t, n)
	status, err := store.Status(ctx, owner, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "claimed"}, *status)
	require.NoError(t, store.Cancel(ctx, owner, reviewTestOrigin, review.ID))
	// The next explicit review is allowed; raw challenge cannot reactivate
	// the previous cancelled row.
	next, nextChallenge, err := store.Prepare(ctx, owner, reviewTestOrigin, req)
	require.NoError(t, err)
	require.NotEqual(t, review.ID, next.ID)
	_, err = store.Claim(ctx, owner, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	claim, err := store.Claim(ctx, owner, reviewTestOrigin, next.ID, nextChallenge)
	require.NoError(t, err)
	i, _, err := store.BeginReviewedConfirmed(ctx, f.confirmation(), *claim)
	require.NoError(t, err)
	status, err = store.Status(ctx, owner, reviewTestOrigin, next.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "pending", PendingID: i.ID}, *status)
	_, _, err = store.BeginReviewedConfirmed(ctx, f.confirmation(), *claim)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	down, err := migrations.AuthFS.ReadFile("auth/0023_mcp_owner_review.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	expectMCPConstraint(t, err)
}

func TestMCPOwnerReviewExpiryAndSameFamilyRotation(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	owner := reviewOwnerFixture(f)
	store := newReviewStore(t, pool)
	req := domain.MCPReviewRequest{Consent: f.request}
	short := owner
	short.AccessExpiresAt = time.Now().Add(2 * time.Second)
	review, challenge, err := store.Prepare(ctx, short, reviewTestOrigin, req)
	require.NoError(t, err)
	require.False(t, review.ExpiresAt.After(short.AccessExpiresAt))
	require.Eventually(t, func() bool {
		status, err := store.Status(ctx, owner, reviewTestOrigin, review.ID)
		return err == nil && status.State == "expired"
	}, 4*time.Second, 50*time.Millisecond)
	_, err = store.Claim(ctx, owner, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	review, challenge, err = store.Prepare(ctx, owner, reviewTestOrigin, req)
	require.NoError(t, err)
	next := &domain.Session{ID: uuid.NewString(), UserID: owner.OwnerID, CredentialVersion: owner.CredentialVersion, ExpiresAt: time.Now().Add(time.Hour)}
	_, err = repository.NewSessionRepository(pool).Rotate(ctx, owner.SessionID, next, time.Second)
	require.NoError(t, err)
	owner.SessionID, f.session = next.ID, next.ID
	claim, err := store.Claim(ctx, owner, reviewTestOrigin, review.ID, challenge)
	require.NoError(t, err)
	i, _, err := store.BeginReviewedConfirmed(ctx, f.confirmation(), *claim)
	require.NoError(t, err)
	status, err := store.Status(ctx, owner, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "pending", PendingID: i.ID}, *status)
}

func TestMCPReviewedConsentCancelDuringActualPassword(t *testing.T) {
	pool := newTestPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	f := seedPendingConsent(t, pool)
	base := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	password := "synthetic-review-cancel1"
	hash, err := base.Hash(password)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
	require.NoError(t, err)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	users := repository.NewUserRepository(pool)
	sessions := repository.NewSessionRepository(pool)
	owner, err := users.GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
	require.NoError(t, err)
	h := &pausedConsentHasher{base: base, entered: make(chan struct{}), release: make(chan struct{})}
	defer close(h.release)
	store := newReviewStore(t, pool)
	svc, err := service.NewService(users, sessions, h, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store))
	require.NoError(t, err)
	review, challenge, err := svc.PrepareMCPReview(ctx, access, reviewTestOrigin, domain.MCPReviewRequest{Consent: f.request})
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		_, _, err := svc.ConfirmMCPReviewedConsent(ctx, access, password, reviewTestOrigin, review.ID, challenge)
		done <- err
	}()
	select {
	case <-h.entered:
	case <-ctx.Done():
		t.Fatal("actual password verification not reached")
	}
	status, err := svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "claimed"}, *status)
	require.NoError(t, svc.CancelMCPReview(ctx, access, reviewTestOrigin, review.ID))
	select {
	case h.release <- struct{}{}:
	case <-ctx.Done():
		t.Fatal("actual password verification not released")
	}
	select {
	case err = <-done:
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	case <-ctx.Done():
		t.Fatal("review confirmation did not finish")
	}
	status, err = svc.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "cancelled"}, *status)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Zero(t, n)
}
