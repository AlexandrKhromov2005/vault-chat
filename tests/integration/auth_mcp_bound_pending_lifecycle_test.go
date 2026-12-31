package integration

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

func TestMCPASStartBoundPendingLifecycle(t *testing.T) {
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
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store), service.WithPasswordBudget(repository.NewPasswordBudget(runtime)))
	require.NoError(t, err)
	const password = "synthetic-bound-lifecycle-password"
	type fixture struct {
		f                  pendingConsentFixture
		review             *domain.MCPConsentReview
		access             string
		verified, asExpiry time.Time
	}
	prepare := func(t *testing.T, f pendingConsentFixture, prior domain.MCPConsentRenewal, nearExpiry bool) fixture {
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
		var expiry time.Time
		if nearExpiry {
			// Test-only near-expiry fixture; no production clock/deadline change.
			require.NoError(t, pool.QueryRow(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
SELECT $1::uuid,$2,$3::uuid,$4::uuid,mcp_agent_principal_digest($5,$6,$7,$8),3,'mcp:read',ts.now-interval '4 minutes 56 seconds',ts.now+interval '4 seconds' FROM ts RETURNING expires_at`, id, digest[:], f.owner.owner, f.owner.link, f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&expiry))
		} else {
			require.NoError(t, runtime.QueryRow(ctx, `SELECT transaction_expires_at FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, id, digest[:], f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&expiry))
		}
		rooms := f.request.RoomIDs
		if prior != (domain.MCPConsentRenewal{}) {
			rooms = rooms[:1]
		}
		review, challenge, err := svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, domain.MCPBoundReviewRequest{TransactionID: id, AgentID: f.owner.agent, RoomIDs: rooms, GrantExpiresAt: f.request.GrantExpiresAt, Prior: prior})
		require.NoError(t, err)
		require.NoError(t, svc.VerifyMCPBoundReviewPassword(ctx, access, password, reviewTestOrigin, review.ID, challenge))
		var verified time.Time
		require.NoError(t, pool.QueryRow(ctx, "SELECT bound_password_verified_at FROM mcp_as_transactions WHERE id=$1::uuid", id).Scan(&verified))
		return fixture{f: f, review: review, access: access, verified: verified, asExpiry: expiry}
	}
	type syntheticPending struct {
		id, grant, nonce string
		digest           [32]byte
	}
	newPending := func() syntheticPending {
		id := uuid.NewString()
		secret := sha256.Sum256([]byte(id))
		return syntheticPending{id: id, grant: uuid.NewString(), nonce: "mcp-consent1." + base64.RawURLEncoding.EncodeToString(secret[:]), digest: sha256.Sum256(append([]byte("vault-chat:mcp-pending-consent:v1\x00"), secret[:]...))}
	}
	// The B1 contract is exercised by a synthetic SQL INSERT only. There is
	// intentionally no actual service/user operation to create bound pending.
	insertWith := func(q mcpGrantSeeder, x fixture, p syntheticPending, seconds int) error {
		var priorID, priorEpoch, priorVersion any
		if v := x.review.Request.Prior; v != (domain.MCPConsentRenewal{}) {
			priorID, priorEpoch, priorVersion = v.PriorGrantID, v.PriorEpoch, v.PriorVersion
		}
		_, err := q.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_pending_consents(id,nonce_digest,proposed_grant_id,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,scope,room_ids,grant_expires_at,created_at,expires_at,owner_password_verified_at,owner_confirmed_at,owner_confirmation_method,as_transaction_id,as_review_id,prior_grant_id,prior_epoch,prior_grant_version)
SELECT $1::uuid,$2,$3::uuid,$4::uuid,$5::uuid,$6::uuid,$7::uuid,3,7,'mcp:read',$8::uuid[],$9,ts.now,least(ts.now+$13::bigint*interval '1 second',$14::timestamptz),$10,ts.now,'vault-current-password-v1',$11::uuid,$12::uuid,$15::uuid,$16::bigint,$17::bigint FROM ts`, p.id, p.digest[:], p.grant, x.f.owner.owner, x.f.owner.agent, x.f.owner.link, x.f.family, x.review.Request.Consent.RoomIDs, x.review.Request.Consent.GrantExpiresAt, x.verified, x.review.ASTransactionID, x.review.ID, seconds, x.asExpiry, priorID, priorEpoch, priorVersion)
		return err
	}
	insert := func(x fixture, p syntheticPending, seconds int) error { return insertWith(runtime, x, p, seconds) }
	assertMarkers := func(t *testing.T, x fixture, p syntheticPending) {
		t.Helper()
		var n int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_pending_consents WHERE id=$1::uuid AND as_transaction_id=$2::uuid AND as_review_id=$3::uuid`, p.id, x.review.ASTransactionID, x.review.ID).Scan(&n))
		require.Equal(t, 1, n)
		var marker string
		require.NoError(t, pool.QueryRow(ctx, `SELECT bound_pending_intent_id::text FROM mcp_owner_reviews WHERE id=$1::uuid`, x.review.ID).Scan(&marker))
		require.Equal(t, p.id, marker)
	}
	t.Run("renewal_exact_prior", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		grants := repository.NewMCPGrantRepository(runtime)
		old, err := grants.Create(ctx, f.owner.owner, f.owner.request)
		require.NoError(t, err)
		require.NoError(t, grants.Revoke(ctx, old.OwnerID, old.ID))
		x := prepare(t, f, renewalRequestForFixture(f, 2).Prior, false)
		p := newPending()
		require.NoError(t, insert(x, p, 15))
		assertMarkers(t, x, p)
		var created, expires time.Time
		require.NoError(t, pool.QueryRow(ctx, `SELECT created_at,expires_at FROM mcp_pending_consents WHERE id=$1::uuid`, p.id).Scan(&created, &expires))
		intent := domain.MCPPendingConsent{ID: p.id, ProposedGrantID: p.grant, OwnerID: f.owner.owner, AgentID: f.owner.agent, Principal: f.owner.principal, RoomIDs: x.review.Request.Consent.RoomIDs, Scope: "mcp:read", GrantExpiresAt: x.review.Request.Consent.GrantExpiresAt, CreatedAt: created, ExpiresAt: expires, Renewal: x.review.Request.Prior}
		as := newSyntheticConsentAS(t)
		jti := "synthetic-bound-renew-denied-" + uuid.NewString()
		assertion := as.sign(t, &intent, p.nonce, jti, 8*time.Second, nil)
		redeemer := newConsentRedeemer(t, runtime, as)
		_, err = redeemer.RedeemRenewal(ctx, p.id, assertion)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		_, err = redeemer.Redeem(ctx, p.id, assertion)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		requireNoRenewalGrant(t, pool, f, 1)
		digest := replayDigestForTest(jti)
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid OR digest=$2", p.id, digest[:]).Scan(&n))
		require.Zero(t, n)
	})
	t.Run("renewal_prior_changes_after_proof", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		seedExpiredRenewalGrant(ctx, t, pool, f)
		x := prepare(t, f, renewalRequestForFixture(f, 1).Prior, false)
		require.NoError(t, repository.NewMCPGrantRepository(runtime).Revoke(ctx, f.owner.owner, f.owner.request.ID))
		p := newPending()
		expectMCPConstraint(t, insert(x, p, 15))
		requireNoRenewalGrant(t, pool, f, 0)
		var marker *string
		require.NoError(t, pool.QueryRow(ctx, "SELECT bound_pending_intent_id::text FROM mcp_as_transactions WHERE id=$1::uuid", x.review.ASTransactionID).Scan(&marker))
		require.Nil(t, marker)
	})
	t.Run("same_start_concurrent_insert", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		x := prepare(t, f, domain.MCPConsentRenewal{}, false)
		type outcome struct {
			p   syntheticPending
			err error
		}
		results := make(chan outcome, 2)
		var wg sync.WaitGroup
		for range 2 {
			p := newPending()
			wg.Go(func() { results <- outcome{p: p, err: insert(x, p, 15)} })
		}
		wg.Wait()
		close(results)
		var accepted *syntheticPending
		denied := 0
		for result := range results {
			if result.err != nil {
				expectMCPConstraint(t, result.err)
				denied++
				continue
			}
			require.Nil(t, accepted)
			accepted = &result.p
		}
		require.Equal(t, 1, denied)
		require.NotNil(t, accepted)
		assertMarkers(t, x, *accepted)
		var marker string
		require.NoError(t, pool.QueryRow(ctx, "SELECT bound_pending_intent_id::text FROM mcp_as_transactions WHERE id=$1::uuid", x.review.ASTransactionID).Scan(&marker))
		require.Equal(t, accepted.id, marker)
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE as_transaction_id=$1::uuid", x.review.ASTransactionID).Scan(&n))
		require.Equal(t, 1, n)
	})
	t.Run("reciprocal_exact_id_storage", func(t *testing.T) {
		t.Helper()
		assertConstraint := func(t *testing.T, err error, message string) {
			t.Helper()
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "23514", pgErr.Code)
			require.Equal(t, message, pgErr.Message)
		}
		grantInsert := func(q mcpGrantSeeder, f mcpGrantFixture, id string) error {
			_, err := q.Exec(ctx, mcpPrincipalHistoryInsertGrant, id, f.owner, f.agent, f.link, "mcp:read", f.request.RoomIDs)
			return err
		}
		replayInsert := func(q mcpGrantSeeder, intent, grant string) error {
			digest := sha256.Sum256([]byte(intent))
			_, err := q.Exec(ctx, `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at) VALUES($1,$2::uuid,$3::uuid,clock_timestamp(),clock_timestamp()+interval '1 minute')`, digest[:], intent, grant)
			return err
		}
		assertNoMarker := func(t *testing.T, x fixture, p syntheticPending) {
			t.Helper()
			var n int
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_pending_consents WHERE id=$1::uuid`, p.id).Scan(&n))
			require.Zero(t, n)
			var markersClear bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT a.bound_pending_intent_id IS NULL AND r.bound_pending_intent_id IS NULL FROM mcp_as_transactions a JOIN mcp_owner_reviews r ON r.id=a.reserved_review_id WHERE a.id=$1::uuid`, x.review.ASTransactionID).Scan(&markersClear))
			require.True(t, markersClear)
		}
		t.Run("bound_first_uncommitted_and_committed", func(t *testing.T) {
			f := seedPendingConsent(t, pool)
			foreign := seedMCPGrant(t, pool)
			x := prepare(t, f, domain.MCPConsentRenewal{}, false)
			p := newPending()
			tx, err := runtime.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			require.NoError(t, insertWith(tx, x, p, 15))
			assertConstraint(t, grantInsert(runtime, foreign, p.grant), "MCP storage ID busy")
			assertConstraint(t, replayInsert(runtime, p.id, uuid.NewString()), "MCP storage ID busy")
			assertConstraint(t, replayInsert(runtime, uuid.NewString(), p.grant), "MCP storage ID busy")
			require.NoError(t, tx.Commit(ctx))
			assertMarkers(t, x, p)
			assertConstraint(t, grantInsert(runtime, foreign, p.grant), "MCP bound grant storage disabled")
			assertConstraint(t, replayInsert(runtime, p.id, uuid.NewString()), "MCP bound replay storage disabled")
			assertConstraint(t, replayInsert(runtime, uuid.NewString(), p.grant), "MCP bound replay storage disabled")
			var n int
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grant_epochs WHERE grant_id=$1::uuid`, p.grant).Scan(&n))
			require.Zero(t, n)
		})
		for _, kind := range []string{"grant", "replay"} {
			t.Run(kind+"_first_rollback", func(t *testing.T) {
				f := seedPendingConsent(t, pool)
				foreign := seedMCPGrant(t, pool)
				x := prepare(t, f, domain.MCPConsentRenewal{}, false)
				p := newPending()
				tx, err := runtime.Begin(ctx)
				require.NoError(t, err)
				defer func() { _ = tx.Rollback(ctx) }()
				if kind == "grant" {
					require.NoError(t, grantInsert(tx, foreign, p.grant))
				} else {
					require.NoError(t, replayInsert(tx, p.id, uuid.NewString()))
				}
				assertConstraint(t, insert(x, p, 15), "MCP storage ID busy")
				assertNoMarker(t, x, p)
				require.NoError(t, tx.Rollback(ctx))
				require.NoError(t, insert(x, p, 15))
				assertMarkers(t, x, p)
			})
			t.Run(kind+"_first_commit_visible", func(t *testing.T) {
				f := seedPendingConsent(t, pool)
				foreign := seedMCPGrant(t, pool)
				x := prepare(t, f, domain.MCPConsentRenewal{}, false)
				p := newPending()
				// The ordinary synthetic writer reserves its own approved grant ID;
				// the bound preparation must independently see the committed clash.
				tx, err := runtime.Begin(ctx)
				require.NoError(t, err)
				defer func() { _ = tx.Rollback(ctx) }()
				if kind == "grant" {
					require.NoError(t, grantInsert(tx, foreign, p.grant))
				} else {
					require.NoError(t, replayInsert(tx, p.id, foreign.request.ID))
					require.NoError(t, grantInsert(tx, foreign, foreign.request.ID))
				}
				require.NoError(t, tx.Commit(ctx))
				assertConstraint(t, insert(x, p, 15), "MCP bound pending storage conflict")
				assertNoMarker(t, x, p)
			})
		}
		t.Run("statement_snapshot_refresh_after_bound_commit", func(t *testing.T) {
			f := seedPendingConsent(t, pool)
			foreign := seedMCPGrant(t, pool)
			x := prepare(t, f, domain.MCPConsentRenewal{}, false)
			p := newPending()
			bound, err := runtime.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = bound.Rollback(ctx) }()
			require.NoError(t, insertWith(bound, x, p, 15))
			gate, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = gate.Rollback(ctx) }()
			// Test-only latch stalls both ordinary statements before their
			// INSERT triggers. They start while the bound row is uncommitted,
			// then must re-read after the bound transaction commits.
			_, err = gate.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('test.mcp.storage.visibility:'||$1::text,0))`, p.id)
			require.NoError(t, err)
			grantDone, replayDone := make(chan error, 1), make(chan error, 1)
			go func() {
				_, e := runtime.Exec(ctx, `WITH gate AS MATERIALIZED(SELECT pg_advisory_xact_lock(hashtextextended('test.mcp.storage.visibility:'||$7::text,0)))
INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,scope,room_ids,expires_at)
SELECT $1::uuid,$2::uuid,$3::uuid,$4::uuid,3,7,$5,$6::uuid[],clock_timestamp()+interval '1 hour' FROM gate`, p.grant, foreign.owner, foreign.agent, foreign.link, "mcp:read", foreign.request.RoomIDs, p.id)
				grantDone <- e
			}()
			go func() {
				digest := sha256.Sum256([]byte(p.id))
				_, e := runtime.Exec(ctx, `WITH gate AS MATERIALIZED(SELECT pg_advisory_xact_lock(hashtextextended('test.mcp.storage.visibility:'||($2::uuid)::text,0)))
INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at)
SELECT $1,$2::uuid,$3::uuid,clock_timestamp(),clock_timestamp()+interval '1 minute' FROM gate`, digest[:], p.id, uuid.NewString())
				replayDone <- e
			}()
			require.Eventually(t, func() bool {
				var n int
				return pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND wait_event='advisory' AND query LIKE '%test.mcp.storage.visibility:%'`).Scan(&n) == nil && n == 2
			}, time.Second, 10*time.Millisecond)
			require.NoError(t, bound.Commit(ctx))
			require.NoError(t, gate.Commit(ctx))
			assertConstraint(t, <-grantDone, "MCP bound grant storage disabled")
			assertConstraint(t, <-replayDone, "MCP bound replay storage disabled")
			assertMarkers(t, x, p)
		})
		t.Run("statement_snapshot_refresh_after_ordinary_commit", func(t *testing.T) {
			f := seedPendingConsent(t, pool)
			foreign := seedMCPGrant(t, pool)
			x := prepare(t, f, domain.MCPConsentRenewal{}, false)
			p := newPending()
			ordinary, err := runtime.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = ordinary.Rollback(ctx) }()
			require.NoError(t, grantInsert(ordinary, foreign, p.grant))
			gate, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = gate.Rollback(ctx) }()
			_, err = gate.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:'||($1::uuid)::text,0))`, f.owner.owner)
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() { done <- insert(x, p, 15) }()
			require.Eventually(t, func() bool {
				var waiting bool
				return pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND wait_event='advisory' AND query LIKE '%INSERT INTO mcp_pending_consents%')`).Scan(&waiting) == nil && waiting
			}, time.Second, 10*time.Millisecond)
			require.NoError(t, ordinary.Commit(ctx))
			require.NoError(t, gate.Commit(ctx))
			assertConstraint(t, <-done, "MCP bound pending storage conflict")
			assertNoMarker(t, x, p)
		})
		t.Run("alternate_isolation_denied", func(t *testing.T) {
			f := seedPendingConsent(t, pool)
			foreign := seedMCPGrant(t, pool)
			x := prepare(t, f, domain.MCPConsentRenewal{}, false)
			p := newPending()
			for _, iso := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
				for _, kind := range []string{"pending", "replay", "grant"} {
					tx, err := runtime.BeginTx(ctx, pgx.TxOptions{IsoLevel: iso})
					require.NoError(t, err)
					switch kind {
					case "pending":
						err = insertWith(tx, x, p, 15)
					case "replay":
						err = replayInsert(tx, p.id, p.grant)
					case "grant":
						err = grantInsert(tx, foreign, p.grant)
					}
					assertConstraint(t, err, "MCP storage isolation or identity denied")
					require.NoError(t, tx.Rollback(ctx))
				}
			}
			assertNoMarker(t, x, p)
			require.NoError(t, insert(x, p, 15))
			assertMarkers(t, x, p)
		})
	})
	t.Run("as_cleanup_retains_pending_fence", func(t *testing.T) {
		f := seedPendingConsent(t, pool)
		x := prepare(t, f, domain.MCPConsentRenewal{}, true)
		p := newPending()
		require.NoError(t, insert(x, p, 2))
		assertMarkers(t, x, p)
		if delay := time.Until(x.asExpiry.Add(30 * time.Millisecond)); delay > 0 {
			time.Sleep(delay)
		}
		// Actual bounded expired-AS cleanup on a new unrelated synthetic start.
		fresh := seedPendingConsent(t, pool)
		id := uuid.NewString()
		digest := sha256.Sum256([]byte(id))
		var n int
		require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, id, digest[:], fresh.owner.principal.Issuer, fresh.owner.principal.Subject, fresh.owner.principal.ClientID, fresh.owner.principal.Resource).Scan(&n))
		require.Equal(t, 1, n)
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_as_transactions WHERE id=$1::uuid", x.review.ASTransactionID).Scan(&n))
		require.Zero(t, n)
		assertMarkers(t, x, p)
		status, err := svc.MCPBoundReviewStatus(ctx, x.access, reviewTestOrigin, x.review.ID)
		require.NoError(t, err)
		require.Equal(t, "expired", status.State)
		repo := repository.NewMCPConsentRepository(runtime)
		_, err = repo.InspectPending(ctx, f.owner.owner, f.session, p.id, p.nonce)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		require.ErrorIs(t, repo.Cancel(ctx, f.owner.owner, f.session, p.id), repository.ErrMCPConsentDenied)
		_, err = runtime.Exec(ctx, `UPDATE mcp_pending_consents SET as_transaction_id=NULL,as_review_id=NULL WHERE id=$1::uuid`, p.id)
		expectMCPConstraint(t, err)
		_, err = runtime.Exec(ctx, `UPDATE mcp_pending_consents SET redeemed_at=clock_timestamp() WHERE id=$1::uuid`, p.id)
		expectMCPConstraint(t, err)
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
		require.Zero(t, n)
	})
}
