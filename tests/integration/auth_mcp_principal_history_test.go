package integration

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

const mcpPrincipalHistoryInsertGrant = `INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,
owner_credential_version,agent_credential_version,scope,room_ids,expires_at)
VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,7,$5,$6::uuid[],clock_timestamp()+interval '1 hour')`

func insertMCPBindingGrant(ctx context.Context, t *testing.T, q mcpGrantSeeder, f mcpGrantFixture, id, link string) {
	t.Helper()
	_, err := q.Exec(ctx, mcpPrincipalHistoryInsertGrant, id, f.owner, f.agent, link, "mcp:read", f.request.RoomIDs)
	require.NoError(t, err)
}

func TestMCPAgentPrincipalHistoryPermanentAndRole(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	f := seedMCPGrant(t, pool)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()

	// Rejected first insert must roll back any principal-history reservation.
	_, err = runtime.Exec(ctx, mcpPrincipalHistoryInsertGrant, f.request.ID, f.owner, f.agent, f.link, "mcp:send", f.request.RoomIDs)
	expectMCPConstraint(t, err)
	var n int
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM mcp_agent_principal_history WHERE agent_user_id=$1::uuid", f.agent).Scan(&n))
	require.Zero(t, n)
	// A direct new insert through the real runtime role must not bind an
	// agent permanently to an already revoked external principal link.
	// Historical revoked-link backfill is a separate migration behavior.
	revokedLink := uuid.NewString()
	_, err = runtime.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, revokedLink, f.owner, f.principal.Issuer, "revoked-"+f.principal.Subject, f.principal.ClientID, f.principal.Resource)
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, "UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid", revokedLink)
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, mcpPrincipalHistoryInsertGrant, f.request.ID, f.owner, f.agent, revokedLink, "mcp:read", f.request.RoomIDs)
	expectMCPConstraint(t, err)
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM mcp_agent_principal_history WHERE agent_user_id=$1::uuid", f.agent).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid", f.agent).Scan(&n))
	require.Zero(t, n)
	repo := repository.NewMCPGrantRepository(runtime)
	_, err = repo.Create(ctx, f.owner, f.request)
	require.NoError(t, err)
	require.NoError(t, repo.Revoke(ctx, f.owner, f.request.ID))

	var digest []byte
	require.NoError(t, runtime.QueryRow(ctx, "SELECT principal_digest FROM mcp_agent_principal_history WHERE agent_user_id=$1::uuid AND owner_user_id=$2::uuid AND first_grant_id=$3::uuid", f.agent, f.owner, f.request.ID).Scan(&digest))
	require.Len(t, digest, 32)
	for _, change := range []struct {
		name, issuer, subject, client, resource string
	}{
		{"issuer", "https://other.example.test", f.principal.Subject, f.principal.ClientID, f.principal.Resource},
		{"subject", f.principal.Issuer, "other-subject", f.principal.ClientID, f.principal.Resource},
		{"client", f.principal.Issuer, f.principal.Subject, "other-client", f.principal.Resource},
		{"resource", f.principal.Issuer, f.principal.Subject, f.principal.ClientID, "https://other.example.test/mcp"},
	} {
		t.Run(change.name, func(t *testing.T) {
			link := uuid.NewString()
			_, err := runtime.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, link, f.owner, change.issuer, change.subject, change.client, change.resource)
			require.NoError(t, err)
			_, err = runtime.Exec(ctx, mcpPrincipalHistoryInsertGrant, uuid.NewString(), f.owner, f.agent, link, "mcp:read", f.request.RoomIDs)
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "23514", pgErr.Code)
			require.Equal(t, "MCP agent principal is immutable", pgErr.Message)
		})
	}
	// Replacement link with exact same tuple is recognized, but generic
	// initial INSERT still cannot create a later epoch.
	_, err = runtime.Exec(ctx, "UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid", f.link)
	require.NoError(t, err)
	replacement := uuid.NewString()
	_, err = runtime.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, replacement, f.owner, f.principal.Issuer, f.principal.Subject, f.principal.ClientID, f.principal.Resource)
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, mcpPrincipalHistoryInsertGrant, uuid.NewString(), f.owner, f.agent, replacement, "mcp:read", f.request.RoomIDs)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "23505", pgErr.Code)
	require.Equal(t, "mcp_grant_epochs_agent_user_id_epoch_key", pgErr.ConstraintName)
	var singleUnrevoked bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
	WHERE c.relname='mcp_grants_one_unrevoked_agent_idx' AND i.indisunique AND i.indisvalid
	AND pg_get_expr(i.indpred,i.indrelid)='(revoked_at IS NULL)')`).Scan(&singleUnrevoked))
	require.True(t, singleUnrevoked)

	for _, query := range []string{
		"UPDATE mcp_agent_principal_history SET principal_digest=decode(repeat('00',32),'hex')",
		"DELETE FROM mcp_agent_principal_history",
		"INSERT INTO mcp_agent_principal_history SELECT * FROM mcp_agent_principal_history LIMIT 1",
		"TRUNCATE mcp_agent_principal_history",
	} {
		_, err := runtime.Exec(ctx, query)
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "42501", pgErr.Code)
	}
	for _, query := range []string{
		"UPDATE mcp_agent_principal_history SET principal_digest=principal_digest",
		"DELETE FROM mcp_agent_principal_history",
		"TRUNCATE mcp_agent_principal_history CASCADE",
	} {
		_, err := pool.Exec(ctx, query)
		expectMCPConstraint(t, err)
	}
	_, err = runtime.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", f.owner)
	require.NoError(t, err)
	var after []byte
	require.NoError(t, runtime.QueryRow(ctx, "SELECT principal_digest FROM mcp_agent_principal_history WHERE agent_user_id=$1::uuid AND owner_user_id=$2::uuid AND first_grant_id=$3::uuid", f.agent, f.owner, f.request.ID).Scan(&after))
	require.Equal(t, digest, after)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE id=$1::uuid", f.request.ID).Scan(&n))
	require.Zero(t, n)
	_, err = runtime.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", f.agent)
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, `INSERT INTO users(id,email,username,password_hash) VALUES($1::uuid,$2,$3,'not-the-old-agent')`, f.agent, f.agent+"@example.invalid", "new"+f.agent[:8])
	expectMCPConstraint(t, err)
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM mcp_agent_principal_history WHERE agent_user_id=$1::uuid", f.agent).Scan(&n))
	require.Equal(t, 1, n)
}

func TestMCPAgentPrincipalHistorySerializesFirstBind(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	f := seedMCPGrant(t, pool)
	otherLink := uuid.NewString()
	_, err := pool.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, otherLink, f.owner, f.principal.Issuer, "another-"+f.principal.Subject, f.principal.ClientID, f.principal.Resource)
	require.NoError(t, err)
	var framed bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT mcp_agent_principal_digest('ab','c','d','e')<>mcp_agent_principal_digest('a','bc','d','e')").Scan(&framed))
	require.True(t, framed)
	type attempt struct {
		id, link string
		err      error
	}
	start := make(chan struct{})
	results := make(chan attempt, 2)
	for _, link := range []string{f.link, otherLink} {
		go func(link string) {
			<-start
			id := uuid.NewString()
			_, err := pool.Exec(ctx, mcpPrincipalHistoryInsertGrant, id, f.owner, f.agent, link, "mcp:read", f.request.RoomIDs)
			results <- attempt{id: id, link: link, err: err}
		}(link)
	}
	close(start)
	var winner attempt
	successes := 0
	for range 2 {
		result := <-results
		if result.err == nil {
			winner = result
			successes++
		} else {
			expectMCPConstraint(t, result.err)
		}
	}
	require.Equal(t, 1, successes)
	var matches bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT h.first_grant_id=$2::uuid AND g.principal_link_id=$3::uuid
AND h.owner_user_id=g.owner_user_id AND h.principal_digest=mcp_agent_principal_digest(l.issuer,l.subject,l.oauth_client_id,l.resource_uri)
FROM mcp_agent_principal_history h JOIN mcp_grants g ON g.agent_user_id=h.agent_user_id
JOIN mcp_principal_links l ON l.id=g.principal_link_id WHERE h.agent_user_id=$1::uuid`, f.agent, winner.id, winner.link).Scan(&matches))
	require.True(t, matches)
}
