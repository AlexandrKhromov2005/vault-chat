package integration

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

func TestMCPGrantEpochPermanentAndRuntimeRole(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedMCPGrant(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()

	// First failed grant rolls back both lookup binding and epoch insert.
	_, err = runtime.Exec(ctx, mcpPrincipalHistoryInsertGrant, f.request.ID, f.owner, f.agent, f.link, "mcp:send", f.request.RoomIDs)
	expectMCPConstraint(t, err)
	var n int
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM mcp_grant_epochs WHERE grant_id=$1::uuid", f.request.ID).Scan(&n))
	require.Zero(t, n)
	repo := repository.NewMCPGrantRepository(runtime)
	_, err = repo.Create(ctx, f.owner, f.request)
	require.NoError(t, err)
	require.NoError(t, repo.Revoke(ctx, f.owner, f.request.ID))
	_, err = runtime.Exec(ctx, mcpPrincipalHistoryInsertGrant, uuid.NewString(), f.owner, f.agent, f.link, "mcp:read", f.request.RoomIDs)
	expectMCPConstraint(t, err)

	for _, query := range []string{
		"UPDATE mcp_grant_epochs SET epoch=epoch",
		"DELETE FROM mcp_grant_epochs",
		"INSERT INTO mcp_grant_epochs SELECT * FROM mcp_grant_epochs LIMIT 1",
		"TRUNCATE mcp_grant_epochs",
	} {
		_, err := runtime.Exec(ctx, query)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "42501", pgErr.Code)
	}
	for _, query := range []string{
		"UPDATE mcp_grant_epochs SET epoch=epoch",
		"DELETE FROM mcp_grant_epochs",
		"TRUNCATE mcp_grant_epochs CASCADE",
	} {
		_, err := pool.Exec(ctx, query)
		expectMCPConstraint(t, err)
	}

	// New replay-only IDs cannot commit without an epoch; C6d's actual
	// replay-before-grant transaction remains valid via the deferred FK.
	orphan := uuid.NewString()
	tx, err := runtime.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at)
VALUES(sha256(convert_to($1,'UTF8')),$2::uuid,$1::uuid,clock_timestamp(),clock_timestamp()+interval '1 minute')`, orphan, uuid.NewString())
	require.NoError(t, err)
	expectMCPConstraint(t, tx.Commit(ctx))
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE proposed_grant_id=$1::uuid", orphan).Scan(&n))
	require.Zero(t, n)

	_, err = runtime.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", f.owner)
	require.NoError(t, err)
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE id=$1::uuid", f.request.ID).Scan(&n))
	require.Zero(t, n)
	other := seedMCPGrant(t, pool)
	other.request.ID = f.request.ID
	_, err = repo.Create(ctx, other.owner, other.request)
	require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	var exact bool
	require.NoError(t, runtime.QueryRow(ctx, "SELECT agent_user_id=$2::uuid AND owner_user_id=$3::uuid AND epoch=1 FROM mcp_grant_epochs WHERE grant_id=$1::uuid", f.request.ID, f.agent, f.owner).Scan(&exact))
	require.True(t, exact)
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM mcp_agent_principal_history WHERE agent_user_id=$1::uuid", other.agent).Scan(&n))
	require.Zero(t, n, "failed reused ID must not bind a new agent")
	other.request.ID = uuid.NewString()
	_, err = repo.Create(ctx, other.owner, other.request)
	require.NoError(t, err)
}

func TestMCPGrantEpochConcurrentGlobalID(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	a, b := seedMCPGrant(t, pool), seedMCPGrant(t, pool)
	id := uuid.NewString()
	a.request.ID, b.request.ID = id, id
	repo := repository.NewMCPGrantRepository(pool)
	type attempt struct {
		f   mcpGrantFixture
		err error
	}
	start := make(chan struct{})
	results := make(chan attempt, 2)
	for _, f := range []mcpGrantFixture{a, b} {
		go func(f mcpGrantFixture) {
			<-start
			_, err := repo.Create(ctx, f.owner, f.request)
			results <- attempt{f: f, err: err}
		}(f)
	}
	close(start)
	var winner mcpGrantFixture
	successes := 0
	for range 2 {
		res := <-results
		if res.err == nil {
			winner = res.f
			successes++
		} else {
			require.ErrorIs(t, res.err, repository.ErrMCPGrantDenied)
		}
	}
	require.Equal(t, 1, successes)
	var matches bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT e.agent_user_id=$2::uuid AND e.owner_user_id=$3::uuid AND e.epoch=1
AND e.agent_user_id=g.agent_user_id AND e.owner_user_id=g.owner_user_id
FROM mcp_grant_epochs e JOIN mcp_grants g ON g.id=e.grant_id WHERE e.grant_id=$1::uuid`, id, winner.agent, winner.owner).Scan(&matches))
	require.True(t, matches)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_agent_principal_history WHERE agent_user_id IN ($1::uuid,$2::uuid)", a.agent, b.agent).Scan(&n))
	require.Equal(t, 1, n)
}
