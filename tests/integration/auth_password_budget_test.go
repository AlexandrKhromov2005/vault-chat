package integration

import (
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func budgetRuntime(t *testing.T, pool *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	cfg.MaxConns = 4
	runtime, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(runtime.Close)
	// Connection establishment is a different cost from steady-state quota
	// admission. Warm both pools explicitly; product deadlines stay unchanged.
	warmCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	connections := make([]*pgxpool.Conn, 0, cfg.MaxConns)
	defer func() {
		for _, conn := range connections {
			conn.Release()
		}
	}()
	for range cfg.MaxConns {
		conn, err := runtime.Acquire(warmCtx)
		require.NoError(t, err)
		connections = append(connections, conn)
		require.NoError(t, conn.Ping(warmCtx))
	}
	return runtime
}

func TestAuthSharedPasswordBudgetConcurrencyAndCapacity(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	a, b := budgetRuntime(t, pool), budgetRuntime(t, pool)
	budgets := []*repository.PasswordBudget{repository.NewPasswordBudget(a), repository.NewPasswordBudget(b)}
	for _, budget := range budgets {
		require.NoError(t, budget.Check(ctx))
	}
	key := sha256.Sum256([]byte("synthetic-shared@example.invalid"))
	var accepted atomic.Int32
	errs := make(chan error, 12)
	var wg sync.WaitGroup
	// Two independent replicas issue simultaneous attempts, with one active
	// admitted request per replica. Require the exact steady-state burst.
	start := make(chan struct{})
	for _, budget := range budgets {
		wg.Go(func() {
			<-start
			for range 6 {
				allowed, err := budget.Consume(ctx, key)
				if allowed {
					accepted.Add(1)
				}
				errs <- err
			}
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.EqualValues(t, 5, accepted.Load())
	allowed, err := budgets[1].Consume(ctx, key)
	require.NoError(t, err)
	require.False(t, allowed)

	// High contention on this resource-limited test primary may exceed the
	// fixed storage deadline. Such availability loss must never turn into
	// a successful password attempt or reset an already committed debit.
	overloadKey := sha256.Sum256([]byte("synthetic-overload@example.invalid"))
	allowed, err = budgets[0].Consume(ctx, overloadKey)
	require.NoError(t, err)
	require.True(t, allowed)
	var initialDebt time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT next_refill_at FROM auth_password_budgets WHERE account_digest=$1", overloadKey[:]).Scan(&initialDebt))
	type outcome struct {
		allowed bool
		err     error
	}
	outcomes := make(chan outcome, 12)
	start = make(chan struct{})
	for i := range 12 {
		wg.Go(func() {
			<-start
			allowed, err := budgets[i%2].Consume(ctx, overloadKey)
			outcomes <- outcome{allowed, err}
		})
	}
	close(start)
	wg.Wait()
	close(outcomes)
	admitted, unavailable, denied := 0, 0, 0
	for result := range outcomes {
		switch {
		case result.err != nil:
			require.ErrorIs(t, result.err, repository.ErrPasswordBudgetUnavailable)
			require.False(t, result.allowed)
			unavailable++
		case result.allowed:
			admitted++
		default:
			denied++
		}
	}
	var finalDebt time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT next_refill_at FROM auth_password_budgets WHERE account_digest=$1", overloadKey[:]).Scan(&finalDebt))
	delta := finalDebt.Sub(initialDebt)
	require.GreaterOrEqual(t, delta, time.Duration(admitted)*time.Minute)
	require.LessOrEqual(t, delta, 4*time.Minute)
	require.Zero(t, delta%time.Minute)
	debits := int(delta / time.Minute)
	t.Logf("overload admitted=%d denied=%d unavailable=%d committed_debits=%d (after initial debit)", admitted, denied, unavailable, debits)
	for range 4 - debits {
		allowed, err = budgets[1].Consume(ctx, overloadKey)
		require.NoError(t, err)
		require.True(t, allowed)
	}
	allowed, err = budgets[0].Consume(ctx, overloadKey)
	require.NoError(t, err)
	require.False(t, allowed, "unknown results and overload never reset quota")

	// Runtime may consume but cannot read/reset/evict debt directly.
	for _, query := range []string{
		"SELECT count(*) FROM auth_password_budgets",
		"UPDATE auth_password_budgets SET next_refill_at=clock_timestamp()",
		"DELETE FROM auth_password_budgets",
		"TRUNCATE auth_password_budgets",
		"INSERT INTO auth_password_budgets VALUES(sha256('forbidden'::bytea),clock_timestamp())",
	} {
		_, err := a.Exec(ctx, query)
		require.Error(t, err)
	}
	require.NoError(t, a.QueryRow(ctx, "SELECT public.auth_consume_password_budget('short'::bytea)").Scan(&allowed))
	require.False(t, allowed)
	// Use synthetic migration-owner time fixtures rather than waiting minutes.
	_, err = pool.Exec(ctx, "UPDATE auth_password_budgets SET next_refill_at=clock_timestamp()+interval '4 minutes' WHERE account_digest=$1", key[:])
	require.NoError(t, err)
	allowed, err = budgets[0].Consume(ctx, key)
	require.NoError(t, err)
	require.True(t, allowed, "one token refills after a minute")
	allowed, err = budgets[1].Consume(ctx, key)
	require.NoError(t, err)
	require.False(t, allowed)

	// Fill the exact bounded capacity with distinct synthetic active keys.
	_, err = pool.Exec(ctx, `INSERT INTO auth_password_budgets(account_digest,next_refill_at)
SELECT sha256(convert_to('synthetic-fill-'||i::text,'UTF8')),clock_timestamp()+interval '2 minutes' FROM generate_series(1,4094) AS i`)
	require.NoError(t, err)
	newKey := sha256.Sum256([]byte("synthetic-new@example.invalid"))
	allowed, err = budgets[0].Consume(ctx, newKey)
	require.NoError(t, err)
	require.False(t, allowed, "new-key flooding never evicts live debt")
	present := sha256.Sum256([]byte("synthetic-fill-1"))
	allowed, err = budgets[1].Consume(ctx, present)
	require.NoError(t, err)
	require.True(t, allowed, "existing keys do not need a capacity slot")
	// A blocked first-key allocation must not block already-known keys. The
	// dedicated lock is controlled here only by the synthetic migration owner.
	gate, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = gate.Rollback(ctx) }()
	_, err = gate.Exec(ctx, "SELECT pg_advisory_xact_lock(1635018850,1885434740)")
	require.NoError(t, err)
	allowed, err = budgets[1].Consume(ctx, present)
	require.NoError(t, err)
	require.True(t, allowed)
	allowed, err = budgets[0].Consume(ctx, newKey)
	require.ErrorIs(t, err, repository.ErrPasswordBudgetUnavailable)
	require.False(t, allowed)
	require.NoError(t, gate.Rollback(ctx))
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM auth_password_budgets").Scan(&count))
	require.Equal(t, 4096, count)
	_, err = pool.Exec(ctx, "UPDATE auth_password_budgets SET next_refill_at=clock_timestamp()-interval '1 second' WHERE account_digest=sha256('synthetic-fill-2'::bytea)")
	require.NoError(t, err)
	allowed, err = budgets[0].Consume(ctx, newKey)
	require.NoError(t, err)
	require.True(t, allowed, "only fully refilled entries may be cleaned")
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM auth_password_budgets").Scan(&count))
	require.Equal(t, 4096, count)
	allowed, err = budgets[1].Consume(ctx, key)
	require.NoError(t, err)
	require.False(t, allowed, "full-table cleanup cannot restore another active quota")

	down, err := migrations.AuthFS.ReadFile("auth/0024_shared_password_budget.down.sql")
	require.NoError(t, err)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, string(down))
	require.ErrorContains(t, err, "shared password budgets still active")
	require.NoError(t, tx.Rollback(ctx))
	// Subsequent test cases start a fresh disposable quota state only.
}

type budgetCountingHasher struct {
	base          service.Hasher
	verifications atomic.Int32
}

func (h *budgetCountingHasher) Hash(password string) (string, error) { return h.base.Hash(password) }
func (h *budgetCountingHasher) Verify(password, encoded string) (bool, error) {
	h.verifications.Add(1)
	return h.base.Verify(password, encoded)
}

func budgetService(t *testing.T, pool *pgxpool.Pool, hasher service.Hasher, tokens service.TokenManager, budget service.PasswordBudget) *service.Service {
	t.Helper()
	svc, err := service.NewService(repository.NewUserRepository(pool), repository.NewSessionRepository(pool), hasher, tokens,
		slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithPasswordBudget(budget), service.WithMCPReviewStore(newReviewStore(t, pool)))
	require.NoError(t, err)
	return svc
}

func TestAuthSharedPasswordBudgetLoginAndReviewedConsent(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	password := "synthetic-budget-owner1"
	base := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	hash, err := base.Hash(password)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
	require.NoError(t, err)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	a, b := budgetRuntime(t, pool), budgetRuntime(t, pool)
	owner, err := repository.NewUserRepository(a).GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
	require.NoError(t, err)
	ha, hb := &budgetCountingHasher{base: base}, &budgetCountingHasher{base: base}
	sa, sb := budgetService(t, a, ha, tokens, repository.NewPasswordBudget(a)), budgetService(t, b, hb, tokens, repository.NewPasswordBudget(b))
	for i := range 4 {
		svc, email := sa, owner.Email
		if i%2 == 1 {
			svc, email = sb, strings.ToUpper(email)
		}
		_, err := svc.Login(ctx, email, "wrong-synthetic-password")
		require.ErrorIs(t, err, service.ErrInvalidCredentials)
	}
	review, challenge, err := sb.PrepareMCPReview(ctx, access, reviewTestOrigin, domain.MCPReviewRequest{Consent: f.request})
	require.NoError(t, err)
	_, _, err = sb.ConfirmMCPReviewedConsent(ctx, access, "wrong-synthetic-password", reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, service.ErrInvalidCredentials)
	require.EqualValues(t, 5, ha.verifications.Load()+hb.verifications.Load())
	_, err = sa.Login(ctx, owner.Email, password)
	require.ErrorIs(t, err, service.ErrLoginRateLimited)
	require.NoError(t, sb.CancelMCPReview(ctx, access, reviewTestOrigin, review.ID))
	review, challenge, err = sa.PrepareMCPReview(ctx, access, reviewTestOrigin, domain.MCPReviewRequest{Consent: f.request})
	require.NoError(t, err)
	_, _, err = sa.ConfirmMCPReviewedConsent(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.ErrorIs(t, err, service.ErrLoginRateLimited)
	require.EqualValues(t, 5, ha.verifications.Load()+hb.verifications.Load(), "quota rejection precedes actual Argon2 verification")
	status, err := sb.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, domain.MCPReviewStatus{State: "claimed"}, *status)
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&count))
	require.Zero(t, count)

	// Unknown accounts retain the case-normalized policy across instances too.
	for i := range 6 {
		svc, email := sa, "unknown-budget@example.invalid"
		if i%2 == 1 {
			svc, email = sb, strings.ToUpper(email)
		}
		_, err := svc.Login(ctx, email, "wrong-synthetic-password")
		if i == 5 {
			require.ErrorIs(t, err, service.ErrLoginRateLimited)
		} else {
			require.ErrorIs(t, err, service.ErrInvalidCredentials)
		}
	}

	// Simulate failure only in a distinct budget connection pool. A healthy
	// users/session repository cannot cause fallback to process-local admission.
	dead, err := pgxpool.NewWithConfig(ctx, b.Config())
	require.NoError(t, err)
	dead.Close()
	require.ErrorIs(t, repository.NewPasswordBudget(dead).Check(ctx), repository.ErrPasswordBudgetUnavailable)
	hc := &budgetCountingHasher{base: base}
	sc := budgetService(t, a, hc, tokens, repository.NewPasswordBudget(dead))
	_, err = sc.Login(ctx, owner.Email, password)
	require.ErrorIs(t, err, repository.ErrPasswordBudgetUnavailable)
	require.Zero(t, hc.verifications.Load())
	_, err = service.NewService(repository.NewUserRepository(a), repository.NewSessionRepository(a), hc, tokens, slog.Default(), service.WithPasswordBudget(nil))
	require.ErrorIs(t, err, repository.ErrPasswordBudgetUnavailable)

	// A caller cancellation or locked database cannot queue unbounded work.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	allowed, err := repository.NewPasswordBudget(a).Consume(cancelled, sha256.Sum256([]byte("cancelled")))
	require.ErrorIs(t, err, repository.ErrPasswordBudgetUnavailable)
	require.False(t, allowed)
}
