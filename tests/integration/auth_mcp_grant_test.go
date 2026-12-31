package integration

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

const (
	mcpTestIssuer   = "https://issuer.example.test"
	mcpTestResource = "https://mcp.example.test/mcp"
)

type mcpGrantFixture struct {
	owner, agent, link string
	principal          domain.MCPPrincipal
	request            domain.MCPGrantRequest
}

// Test-only seed of pre-verified owner/link/credentialless agent. The grant
// repository intentionally does not expose provisioning or account linking.
type mcpGrantSeeder interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func seedMCPGrant(t *testing.T, pool mcpGrantSeeder) mcpGrantFixture {
	t.Helper()
	ctx := context.Background()
	owner, agent, link := uuid.NewString(), uuid.NewString(), uuid.NewString()
	principal := domain.MCPPrincipal{Issuer: mcpTestIssuer, Subject: "synthetic-" + uuid.NewString(), ClientID: "synthetic-client", Resource: mcpTestResource}
	_, err := pool.Exec(ctx, `INSERT INTO users(id,email,username,password_hash,email_verified_at,credential_version)
VALUES($1::uuid,$2,$3,'synthetic-human-hash',clock_timestamp(),3)`, owner, owner+"@example.invalid", "owner"+owner[:8])
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO users(id,email,username,password_hash,email_verification_required,account_kind,credential_version)
VALUES($1::uuid,$2,$3,'!vault-mcp-no-password!',true,'mcp_agent',7)`, agent, agent+"@mcp-agent.invalid", "agent"+agent[:8])
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)`, agent, owner)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, link, owner, principal.Issuer, principal.Subject, principal.ClientID, principal.Resource)
	require.NoError(t, err)
	return mcpGrantFixture{owner: owner, agent: agent, link: link, principal: principal, request: domain.MCPGrantRequest{
		ID: uuid.NewString(), AgentID: agent, Principal: principal, RoomIDs: []string{uuid.NewString(), uuid.NewString()}, Scope: "mcp:read", ExpiresAt: time.Now().Add(time.Hour)}}
}

func TestMCPGrantCreateResolveIdentityAndFiniteRooms(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	repo := repository.NewMCPGrantRepository(pool)
	f := seedMCPGrant(t, pool)
	foreign := seedMCPGrant(t, pool)
	for _, tc := range []struct {
		name   string
		owner  string
		mutate func(*domain.MCPGrantRequest)
	}{
		{"foreign owner", foreign.owner, func(*domain.MCPGrantRequest) {}},
		{"foreign agent", f.owner, func(r *domain.MCPGrantRequest) { r.AgentID = foreign.agent }},
		{"foreign external principal", f.owner, func(r *domain.MCPGrantRequest) { r.Principal = foreign.principal }},
		{"wrong client", f.owner, func(r *domain.MCPGrantRequest) { r.Principal.ClientID = "other" }},
		{"wrong resource", f.owner, func(r *domain.MCPGrantRequest) { r.Principal.Resource = "https://other.example.test/mcp" }},
		{"missing scope", f.owner, func(r *domain.MCPGrantRequest) { r.Scope = "" }},
		{"wrong scope", f.owner, func(r *domain.MCPGrantRequest) { r.Scope = "mcp:send" }},
		{"wildcard", f.owner, func(r *domain.MCPGrantRequest) { r.RoomIDs = []string{"*"} }},
		{"duplicate", f.owner, func(r *domain.MCPGrantRequest) { r.RoomIDs = []string{r.RoomIDs[0], r.RoomIDs[0]} }},
		{"zero", f.owner, func(r *domain.MCPGrantRequest) { r.RoomIDs = []string{uuid.Nil.String()} }},
		{"empty", f.owner, func(r *domain.MCPGrantRequest) { r.RoomIDs = nil }},
		{"too many", f.owner, func(r *domain.MCPGrantRequest) {
			r.RoomIDs = make([]string, 33)
			for i := range r.RoomIDs {
				r.RoomIDs[i] = uuid.NewString()
			}
		}},
		{"expired", f.owner, func(r *domain.MCPGrantRequest) { r.ExpiresAt = time.Now().Add(-time.Second) }},
		{"too long", f.owner, func(r *domain.MCPGrantRequest) { r.ExpiresAt = time.Now().Add(31 * 24 * time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := f.request
			tc.mutate(&r)
			_, err := repo.Create(ctx, tc.owner, r)
			require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
		})
	}
	created, err := repo.Create(ctx, f.owner, f.request)
	require.NoError(t, err)
	require.Equal(t, f.owner, created.OwnerID)
	require.Equal(t, f.agent, created.AgentID)
	require.Equal(t, f.principal, created.Principal)
	require.Equal(t, f.request.RoomIDs, created.RoomIDs)
	require.Equal(t, "mcp:read", created.Scope)
	require.EqualValues(t, 1, created.Version)
	resolved, err := repo.ResolveCurrent(ctx, f.principal, f.request.ID, "mcp:read")
	require.NoError(t, err)
	require.Equal(t, created, resolved)
	for _, scope := range []string{"", "mcp:send", "mcp:read mcp:send"} {
		_, err = repo.ResolveCurrent(ctx, f.principal, f.request.ID, scope)
		require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	}
	for _, principal := range []domain.MCPPrincipal{
		foreign.principal, {Issuer: mcpTestIssuer, Subject: f.principal.Subject, ClientID: "other", Resource: mcpTestResource},
		{Issuer: "https://other.example.test", Subject: f.principal.Subject, ClientID: f.principal.ClientID, Resource: mcpTestResource},
		{Issuer: mcpTestIssuer, Subject: f.principal.Subject, ClientID: f.principal.ClientID, Resource: "https://other.example.test/mcp"},
	} {
		_, err = repo.ResolveCurrent(ctx, principal, f.request.ID, "mcp:read")
		require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	}
	_, err = repo.ResolveCurrent(ctx, f.principal, uuid.NewString(), "mcp:read")
	require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	r := f.request
	r.ID = uuid.NewString()
	_, err = repo.Create(ctx, f.owner, r)
	require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants`).Scan(&count))
	require.Equal(t, 1, count)
}

func TestMCPGrantCurrentStateRevokesAccess(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	repo := repository.NewMCPGrantRepository(pool)
	for _, tc := range []struct {
		name   string
		change func(*testing.T, mcpGrantFixture)
	}{
		{"owner credential change", func(t *testing.T, f mcpGrantFixture) {
			_, err := pool.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid`, f.owner)
			require.NoError(t, err)
		}},
		{"agent credential change", func(t *testing.T, f mcpGrantFixture) {
			_, err := pool.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid`, f.agent)
			require.NoError(t, err)
		}},
		{"owner loses verification", func(t *testing.T, f mcpGrantFixture) {
			_, err := pool.Exec(ctx, `UPDATE users SET email_verified_at=NULL WHERE id=$1::uuid`, f.owner)
			require.NoError(t, err)
		}},
		{"principal link revoked", func(t *testing.T, f mcpGrantFixture) {
			_, err := pool.Exec(ctx, `UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid`, f.link)
			require.NoError(t, err)
		}},
		{"agent ownership revoked", func(t *testing.T, f mcpGrantFixture) {
			_, err := pool.Exec(ctx, `UPDATE mcp_agent_accounts SET revoked_at=clock_timestamp() WHERE agent_user_id=$1::uuid`, f.agent)
			require.NoError(t, err)
		}},
		{"agent deleted", func(t *testing.T, f mcpGrantFixture) {
			_, err := pool.Exec(ctx, `DELETE FROM users WHERE id=$1::uuid`, f.agent)
			require.NoError(t, err)
		}},
		{"owner deleted", func(t *testing.T, f mcpGrantFixture) {
			_, err := pool.Exec(ctx, `DELETE FROM users WHERE id=$1::uuid`, f.owner)
			require.NoError(t, err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := seedMCPGrant(t, pool)
			_, err := repo.Create(ctx, f.owner, f.request)
			require.NoError(t, err)
			_, err = repo.ResolveCurrent(ctx, f.principal, f.request.ID, "mcp:read")
			require.NoError(t, err)
			tc.change(t, f)
			_, err = repo.ResolveCurrent(ctx, f.principal, f.request.ID, "mcp:read")
			require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
		})
	}
	f := seedMCPGrant(t, pool)
	f.request.ExpiresAt = time.Now().Add(2 * time.Second)
	_, err := repo.Create(ctx, f.owner, f.request)
	require.NoError(t, err)
	_, err = repo.ResolveCurrent(ctx, f.principal, f.request.ID, "mcp:read")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, err := repo.ResolveCurrent(ctx, f.principal, f.request.ID, "mcp:read")
		return err == repository.ErrMCPGrantDenied
	}, 4*time.Second, 50*time.Millisecond)
}

func TestMCPGrantConcurrentOwnerRevokeIsOneWay(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	repo := repository.NewMCPGrantRepository(pool)
	f := seedMCPGrant(t, pool)
	foreign := seedMCPGrant(t, pool)
	_, err := repo.Create(ctx, f.owner, f.request)
	require.NoError(t, err)
	require.ErrorIs(t, repo.Revoke(ctx, foreign.owner, f.request.ID), repository.ErrMCPGrantDenied)
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Go(func() { results <- repo.Revoke(ctx, f.owner, f.request.ID) })
	}
	wg.Wait()
	close(results)
	for err := range results {
		require.NoError(t, err)
	}
	var version int64
	var revokedAt *time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT version,revoked_at FROM mcp_grants WHERE id=$1::uuid`, f.request.ID).Scan(&version, &revokedAt))
	require.EqualValues(t, 2, version)
	require.NotNil(t, revokedAt)
	_, err = repo.ResolveCurrent(ctx, f.principal, f.request.ID, "mcp:read")
	require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	require.NoError(t, repo.Revoke(ctx, f.owner, f.request.ID))
	require.ErrorIs(t, repo.Revoke(ctx, foreign.owner, f.request.ID), repository.ErrMCPGrantDenied)
}

func expectMCPConstraint(t *testing.T, err error) {
	t.Helper()
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Contains(t, []string{"23514", "23503", "23505"}, pgErr.Code)
}

func TestMCPGrantDatabaseConstraintsAndImmutableBinding(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	repo := repository.NewMCPGrantRepository(pool)
	f := seedMCPGrant(t, pool)
	foreign := seedMCPGrant(t, pool)
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE users SET account_kind='mcp_agent' WHERE id=$1::uuid`, []any{f.owner}},
		{`UPDATE users SET account_kind='human' WHERE id=$1::uuid`, []any{f.agent}},
		{`UPDATE users SET password_hash='normal-password-hash' WHERE id=$1::uuid`, []any{f.agent}},
		{`UPDATE users SET email_verified_at=clock_timestamp() WHERE id=$1::uuid`, []any{f.agent}},
		{`UPDATE users SET email='human@example.invalid' WHERE id=$1::uuid`, []any{f.agent}},
		{`INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)`, []any{foreign.owner, f.owner}},
		{`UPDATE mcp_agent_accounts SET owner_user_id=$1::uuid WHERE agent_user_id=$2::uuid`, []any{foreign.owner, f.agent}},
		{`UPDATE mcp_principal_links SET oauth_client_id='other' WHERE id=$1::uuid`, []any{f.link}},
	} {
		_, err := pool.Exec(ctx, query.sql, query.args...)
		expectMCPConstraint(t, err)
	}
	// Exercise DB checks directly, bypassing Go input validation. The unused
	// agent is unique and no failing INSERT may leave a partial row.
	insert := `INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,room_ids,expires_at,scope,version)
VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,7,%s,clock_timestamp()+interval '1 hour',%s,%s)`
	for _, tc := range []struct{ rooms, scope, version string }{
		{"ARRAY[]::uuid[]", "'mcp:read'", "1"},
		{"ARRAY['00000000-0000-0000-0000-000000000000'::uuid]", "'mcp:read'", "1"},
		{"ARRAY[NULL::uuid]", "'mcp:read'", "1"},
		{"ARRAY['11111111-1111-4111-8111-111111111111'::uuid,'11111111-1111-4111-8111-111111111111'::uuid]", "'mcp:read'", "1"},
		{"ARRAY[[ '11111111-1111-4111-8111-111111111111'::uuid]]", "'mcp:read'", "1"},
		{"'[0:0]={11111111-1111-4111-8111-111111111111}'::uuid[]", "'mcp:read'", "1"},
		{"ARRAY(SELECT gen_random_uuid() FROM generate_series(1,33))", "'mcp:read'", "1"},
		{"ARRAY['11111111-1111-4111-8111-111111111111'::uuid]", "'mcp:send'", "1"},
		{"ARRAY['11111111-1111-4111-8111-111111111111'::uuid]", "'mcp:read'", "2"},
	} {
		sql := strings.Replace(insert, "%s", tc.rooms, 1)
		sql = strings.Replace(sql, "%s", tc.scope, 1)
		sql = strings.Replace(sql, "%s", tc.version, 1)
		_, err := pool.Exec(ctx, sql, f.request.ID, f.owner, f.agent, f.link)
		expectMCPConstraint(t, err)
	}
	_, err := pool.Exec(ctx, `INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,room_ids,expires_at)
VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,7,$5::uuid[],clock_timestamp()+interval '1 hour')`, f.request.ID, f.owner, f.agent, foreign.link, f.request.RoomIDs)
	expectMCPConstraint(t, err)
	_, err = repo.Create(ctx, f.owner, f.request)
	require.NoError(t, err)
	for _, query := range []string{
		`UPDATE mcp_grants SET scope='mcp:send' WHERE id=$1::uuid`,
		`UPDATE mcp_grants SET room_ids=array_append(room_ids,gen_random_uuid()) WHERE id=$1::uuid`,
		`UPDATE mcp_grants SET expires_at=expires_at+interval '1 hour' WHERE id=$1::uuid`,
		`UPDATE mcp_grants SET version=2 WHERE id=$1::uuid`,
	} {
		_, err = pool.Exec(ctx, query, f.request.ID)
		expectMCPConstraint(t, err)
	}
	require.NoError(t, repo.Revoke(ctx, f.owner, f.request.ID))
	_, err = pool.Exec(ctx, `UPDATE mcp_grants SET revoked_at=NULL,version=1 WHERE id=$1::uuid`, f.request.ID)
	expectMCPConstraint(t, err)
	for _, query := range []struct{ sql, id string }{
		{`DELETE FROM mcp_grants WHERE id=$1::uuid`, f.request.ID},
		{`DELETE FROM mcp_principal_links WHERE id=$1::uuid`, f.link},
		{`DELETE FROM mcp_agent_accounts WHERE agent_user_id=$1::uuid`, f.agent},
	} {
		_, err = pool.Exec(ctx, query.sql, query.id)
		expectMCPConstraint(t, err)
	}
	// Down migration must not turn a dedicated credentialless user into a
	// normal account. The SQL rejects before dropping any table.
	down, err := migrations.AuthFS.ReadFile("auth/0014_mcp_delegated_grants.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	require.Error(t, err)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants`).Scan(&count))
	require.Equal(t, 1, count)
}

// This dedicated-db migration test starts from all old migrations, with a
// pre-existing ordinary account/session, then upgrades. It must not be run
// against the shared integration database which other tests may have upgraded.
func TestMCPGrantMigrationPreservesOrdinaryUser(t *testing.T) {
	dsn := os.Getenv("VAULT_CHAT_TEST_MCP_MIGRATION_DATABASE_URL")
	if dsn == "" {
		t.Skip("dedicated MCP migration test database not set")
	}
	ctx := context.Background()
	config, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	name := config.ConnConfig.Database
	require.True(t, name == "mcp_migration_test" || strings.HasSuffix(name, "_mcp_migration_test"), "migration test requires a dedicated disposable database")
	if authDSN := os.Getenv("VAULT_CHAT_TEST_DATABASE_URL"); authDSN != "" {
		authConfig, err := pgxpool.ParseConfig(authDSN)
		require.NoError(t, err)
		require.NotEqual(t, authConfig.ConnConfig.Database, name, "migration database must not be the Auth test database")
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var actualName, schema string
	var freshSchema bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT current_database(),current_schema(),to_regclass('public.schema_migrations') IS NULL AND to_regclass('public.users') IS NULL`).Scan(&actualName, &schema, &freshSchema))
	require.Equal(t, name, actualName)
	require.Equal(t, "public", schema)
	require.True(t, freshSchema, "migration test requires a fresh database")
	old := fstest.MapFS{}
	entries, err := migrations.AuthFS.ReadDir("auth")
	require.NoError(t, err)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".up.sql") && entry.Name() < "0014_mcp_delegated_grants.up.sql" {
			b, err := migrations.AuthFS.ReadFile("auth/" + entry.Name())
			require.NoError(t, err)
			old["auth/"+entry.Name()] = &fstest.MapFile{Data: b}
		}
	}
	require.NoError(t, migration.Apply(ctx, pool, old, "auth"))
	user, session := uuid.NewString(), uuid.NewString()
	email := user + "@example.invalid"
	_, err = pool.Exec(ctx, `INSERT INTO users(id,email,username,password_hash,email_verified_at,credential_version) VALUES($1::uuid,$2,$3,'synthetic-before',clock_timestamp(),3)`, user, email, "old"+user[:8])
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO sessions(id,user_id,family_id,expires_at,credential_version) VALUES($1::uuid,$2::uuid,$1::uuid,clock_timestamp()+interval '1 hour',3)`, session, user)
	require.NoError(t, err)
	// Exercise 0019 against actual 0018 rows, without retaining any synthetic
	// grant/history in the dedicated migration DB's ordinary-user down test.
	beforeBinding := fstest.MapFS{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".up.sql") && entry.Name() < "0019_mcp_agent_principal_history.up.sql" {
			b, readErr := migrations.AuthFS.ReadFile("auth/" + entry.Name())
			require.NoError(t, readErr)
			beforeBinding["auth/"+entry.Name()] = &fstest.MapFile{Data: b}
		}
	}
	require.NoError(t, migration.Apply(ctx, pool, beforeBinding, "auth"))
	up, err := migrations.AuthFS.ReadFile("auth/0019_mcp_agent_principal_history.up.sql")
	require.NoError(t, err)
	bindingDown, err := migrations.AuthFS.ReadFile("auth/0019_mcp_agent_principal_history.down.sql")
	require.NoError(t, err)
	t.Run("revoked_grant_backfill_is_permanent", func(t *testing.T) {
		tx, beginErr := pool.Begin(ctx)
		require.NoError(t, beginErr)
		defer func() { _ = tx.Rollback(ctx) }()
		f := seedMCPGrant(t, tx)
		insertMCPBindingGrant(ctx, t, tx, f, f.request.ID, f.link)
		_, err := tx.Exec(ctx, "UPDATE mcp_grants SET revoked_at=clock_timestamp(),version=2 WHERE id=$1::uuid", f.request.ID)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, "UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid", f.link)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, string(up))
		require.NoError(t, err)
		var matches bool
		require.NoError(t, tx.QueryRow(ctx, `SELECT owner_user_id=$2::uuid AND first_grant_id=$3::uuid
AND principal_digest=mcp_agent_principal_digest($4,$5,$6,$7)
FROM mcp_agent_principal_history WHERE agent_user_id=$1::uuid`, f.agent, f.owner, f.request.ID, f.principal.Issuer, f.principal.Subject, f.principal.ClientID, f.principal.Resource).Scan(&matches))
		require.True(t, matches)
		_, err = tx.Exec(ctx, string(bindingDown))
		expectMCPConstraint(t, err)
	})
	t.Run("dirty_grant_link_backfill_fails_closed", func(t *testing.T) {
		tx, beginErr := pool.Begin(ctx)
		require.NoError(t, beginErr)
		defer func() { _ = tx.Rollback(ctx) }()
		f := seedMCPGrant(t, tx)
		// Isolated migration-owner transaction only: simulate a corrupt
		// pre-existing row that violates the prior schema's foreign key.
		_, err := tx.Exec(ctx, "ALTER TABLE mcp_grants DISABLE TRIGGER ALL")
		require.NoError(t, err)
		insertMCPBindingGrant(ctx, t, tx, f, f.request.ID, uuid.NewString())
		_, err = tx.Exec(ctx, string(up))
		expectMCPConstraint(t, err)
	})
	beforeEpoch := fstest.MapFS{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".up.sql") && entry.Name() < "0020_mcp_grant_epochs.up.sql" {
			b, readErr := migrations.AuthFS.ReadFile("auth/" + entry.Name())
			require.NoError(t, readErr)
			beforeEpoch["auth/"+entry.Name()] = &fstest.MapFile{Data: b}
		}
	}
	require.NoError(t, migration.Apply(ctx, pool, beforeEpoch, "auth"))
	epochUp, err := migrations.AuthFS.ReadFile("auth/0020_mcp_grant_epochs.up.sql")
	require.NoError(t, err)
	epochDown, err := migrations.AuthFS.ReadFile("auth/0020_mcp_grant_epochs.down.sql")
	require.NoError(t, err)
	t.Run("epoch_backfill_known_and_orphan_replay_ids", func(t *testing.T) {
		tx, beginErr := pool.Begin(ctx)
		require.NoError(t, beginErr)
		defer func() { _ = tx.Rollback(ctx) }()
		f := seedMCPGrant(t, tx)
		insertMCPBindingGrant(ctx, t, tx, f, f.request.ID, f.link)
		_, err := tx.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", f.owner)
		require.NoError(t, err)
		// Legacy replay-only ID with no recoverable identity: reserve it
		// without fabricating owner/agent data. 0018 allowed this shape.
		orphan := uuid.NewString()
		_, err = tx.Exec(ctx, `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at)
VALUES(sha256(convert_to($1,'UTF8')),$2::uuid,$1::uuid,clock_timestamp(),clock_timestamp()+interval '1 minute')`, orphan, uuid.NewString())
		require.NoError(t, err)
		_, err = tx.Exec(ctx, string(epochUp))
		require.NoError(t, err)
		var known, unknown bool
		require.NoError(t, tx.QueryRow(ctx, `SELECT
EXISTS(SELECT 1 FROM mcp_grant_epochs WHERE grant_id=$1::uuid AND agent_user_id=$2::uuid AND owner_user_id=$3::uuid AND epoch=1),
EXISTS(SELECT 1 FROM mcp_grant_epochs WHERE grant_id=$4::uuid AND agent_user_id IS NULL AND owner_user_id IS NULL AND epoch IS NULL)`, f.request.ID, f.agent, f.owner, orphan).Scan(&known, &unknown))
		require.True(t, known)
		require.True(t, unknown)
		_, err = tx.Exec(ctx, string(epochDown))
		expectMCPConstraint(t, err)
	})
	t.Run("duplicate_historical_grant_id_fails_epoch_backfill", func(t *testing.T) {
		tx, beginErr := pool.Begin(ctx)
		require.NoError(t, beginErr)
		defer func() { _ = tx.Rollback(ctx) }()
		first := seedMCPGrant(t, tx)
		insertMCPBindingGrant(ctx, t, tx, first, first.request.ID, first.link)
		_, err := tx.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", first.owner)
		require.NoError(t, err)
		second := seedMCPGrant(t, tx)
		// Exact formerly legal 0019 state: reuse of a live-deleted ID
		// causes two contradictory C7a first-grant records.
		insertMCPBindingGrant(ctx, t, tx, second, first.request.ID, second.link)
		_, err = tx.Exec(ctx, string(epochUp))
		expectMCPConstraint(t, err)
	})
	t.Run("dirty_live_grant_missing_epoch_fails_closed", func(t *testing.T) {
		tx, beginErr := pool.Begin(ctx)
		require.NoError(t, beginErr)
		defer func() { _ = tx.Rollback(ctx) }()
		f := seedMCPGrant(t, tx)
		// Private migration-owner transaction only, simulate dirty old
		// state missing the mandatory first-grant trigger record.
		_, err := tx.Exec(ctx, "ALTER TABLE mcp_grants DISABLE TRIGGER mcp_grant_principal_bind")
		require.NoError(t, err)
		insertMCPBindingGrant(ctx, t, tx, f, f.request.ID, f.link)
		_, err = tx.Exec(ctx, string(epochUp))
		expectMCPConstraint(t, err)
	})
	beforeRenewal := fstest.MapFS{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".up.sql") && entry.Name() < "0021_mcp_renewal_proof_binding.up.sql" {
			b, readErr := migrations.AuthFS.ReadFile("auth/" + entry.Name())
			require.NoError(t, readErr)
			beforeRenewal["auth/"+entry.Name()] = &fstest.MapFile{Data: b}
		}
	}
	require.NoError(t, migration.Apply(ctx, pool, beforeRenewal, "auth"))
	renewalUp, err := migrations.AuthFS.ReadFile("auth/0021_mcp_renewal_proof_binding.up.sql")
	require.NoError(t, err)
	t.Run("initial_pending_is_not_implicit_renewal", func(t *testing.T) {
		tx, beginErr := pool.Begin(ctx)
		require.NoError(t, beginErr)
		defer func() { _ = tx.Rollback(ctx) }()
		f := seedMCPGrant(t, tx)
		intent, family := uuid.NewString(), uuid.NewString()
		now := time.Now().UTC().Truncate(time.Microsecond)
		_, err := tx.Exec(ctx, "INSERT INTO sessions(id,user_id,family_id,expires_at,credential_version) VALUES($1::uuid,$2::uuid,$1::uuid,$3,3)", family, f.owner, now.Add(time.Hour))
		require.NoError(t, err)
		_, err = tx.Exec(ctx, `INSERT INTO mcp_pending_consents
(id,nonce_digest,proposed_grant_id,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,
scope,room_ids,grant_expires_at,created_at,expires_at,owner_password_verified_at,owner_confirmed_at,owner_confirmation_method)
VALUES($1::uuid,sha256(convert_to($1::text,'UTF8')),$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6::uuid,3,7,'mcp:read',$7::uuid[],$8,$9,$10,$11,$9,'vault-current-password-v1')`, intent, f.request.ID, f.owner, f.agent, f.link, family, f.request.RoomIDs, now.Add(time.Hour), now, now.Add(time.Minute), now.Add(-time.Second))
		require.NoError(t, err)
		_, err = tx.Exec(ctx, string(renewalUp))
		require.NoError(t, err)
		var unchanged bool
		require.NoError(t, tx.QueryRow(ctx, `SELECT prior_grant_id IS NULL AND prior_epoch IS NULL AND prior_grant_version IS NULL
AND owner_confirmed_at=$2 AND proposed_grant_id=$3::uuid AND redeemed_at IS NULL FROM mcp_pending_consents WHERE id=$1::uuid`, intent, now, f.request.ID).Scan(&unchanged))
		require.True(t, unchanged)
	})
	beforeAtomicRenewal := fstest.MapFS{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".up.sql") && entry.Name() < "0022_mcp_atomic_grant_renewal.up.sql" {
			b, readErr := migrations.AuthFS.ReadFile("auth/" + entry.Name())
			require.NoError(t, readErr)
			beforeAtomicRenewal["auth/"+entry.Name()] = &fstest.MapFile{Data: b}
		}
	}
	require.NoError(t, migration.Apply(ctx, pool, beforeAtomicRenewal, "auth"))
	atomicRenewalUp, err := migrations.AuthFS.ReadFile("auth/0022_mcp_atomic_grant_renewal.up.sql")
	require.NoError(t, err)
	atomicRenewalDown, err := migrations.AuthFS.ReadFile("auth/0022_mcp_atomic_grant_renewal.down.sql")
	require.NoError(t, err)
	t.Run("existing_epoch1_grants_and_empty_renewal_down", func(t *testing.T) {
		tx, beginErr := pool.Begin(ctx)
		require.NoError(t, beginErr)
		defer func() { _ = tx.Rollback(ctx) }()
		active, revoked := seedMCPGrant(t, tx), seedMCPGrant(t, tx)
		insertMCPBindingGrant(ctx, t, tx, active, active.request.ID, active.link)
		insertMCPBindingGrant(ctx, t, tx, revoked, revoked.request.ID, revoked.link)
		_, err := tx.Exec(ctx, "UPDATE mcp_grants SET version=2,revoked_at=clock_timestamp() WHERE id=$1::uuid", revoked.request.ID)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, string(atomicRenewalUp))
		require.NoError(t, err)
		var count int
		require.NoError(t, tx.QueryRow(ctx, `SELECT count(*) FROM mcp_grants g JOIN mcp_grant_epochs e ON e.grant_id=g.id
WHERE g.id IN ($1::uuid,$2::uuid) AND g.epoch=1 AND e.epoch=1 AND e.agent_user_id=g.agent_user_id AND e.owner_user_id=g.owner_user_id`, active.request.ID, revoked.request.ID).Scan(&count))
		require.Equal(t, 2, count)
		_, err = tx.Exec(ctx, string(atomicRenewalDown))
		require.NoError(t, err)
		var originalUnique bool
		require.NoError(t, tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='mcp_grants'::regclass AND conname='mcp_grants_agent_user_id_key' AND contype='u')").Scan(&originalUnique))
		require.True(t, originalUnique)
	})
	t.Run("dirty_pre_renewal_live_grant_fails_closed", func(t *testing.T) {
		tx, beginErr := pool.Begin(ctx)
		require.NoError(t, beginErr)
		defer func() { _ = tx.Rollback(ctx) }()
		f := seedMCPGrant(t, tx)
		// Isolated migration-owner transaction only: simulate an existing
		// corrupt live grant without its prior required epoch/history.
		_, err := tx.Exec(ctx, "ALTER TABLE mcp_grants DISABLE TRIGGER ALL")
		require.NoError(t, err)
		insertMCPBindingGrant(ctx, t, tx, f, f.request.ID, f.link)
		_, err = tx.Exec(ctx, string(atomicRenewalUp))
		expectMCPConstraint(t, err)
	})
	require.NoError(t, migration.Apply(ctx, pool, migrations.AuthFS, "auth"))
	require.NoError(t, migration.Apply(ctx, pool, migrations.AuthFS, "auth"))
	var kind, password, storedEmail string
	var version int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT account_kind,password_hash,email::text,credential_version FROM users WHERE id=$1::uuid`, user).Scan(&kind, &password, &storedEmail, &version))
	require.Equal(t, "human", kind)
	require.Equal(t, "synthetic-before", password)
	require.Equal(t, email, storedEmail)
	require.EqualValues(t, 3, version)
	var active bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT revoked_at IS NULL AND expires_at>clock_timestamp() AND credential_version=3 FROM sessions WHERE id=$1::uuid`, session).Scan(&active))
	require.True(t, active)
	_, err = pool.Exec(ctx, `UPDATE users SET password_hash='synthetic-after',credential_version=credential_version+1 WHERE id=$1::uuid`, user)
	require.NoError(t, err)
	fresh := uuid.NewString()
	_, err = pool.Exec(ctx, `INSERT INTO users(id,email,username,password_hash) VALUES($1::uuid,$2,$3,'synthetic-fresh')`, fresh, fresh+"@example.invalid", "new"+fresh[:8])
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT account_kind FROM users WHERE id=$1::uuid`, fresh).Scan(&kind))
	require.Equal(t, "human", kind)
	var historyCount int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_agent_identity_history").Scan(&historyCount))
	require.Zero(t, historyCount, "ordinary users must not retain identity tombstones")
	// On this disposable migration DB only, no dedicated identity has ever
	// existed. The down SQL can remove the feature without changing users.
	renewalDown, err := migrations.AuthFS.ReadFile("auth/0021_mcp_renewal_proof_binding.down.sql")
	require.NoError(t, err)
	boundInitialDown, err := migrations.AuthFS.ReadFile("auth/0037_mcp_bound_initial_terminal.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(boundInitialDown))
	require.NoError(t, err)
	reciprocalDown, err := migrations.AuthFS.ReadFile("auth/0036_mcp_bound_storage_reciprocal.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(reciprocalDown))
	require.NoError(t, err)
	boundReplayDown, err := migrations.AuthFS.ReadFile("auth/0035_mcp_bound_replay_provenance.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(boundReplayDown))
	require.NoError(t, err)
	asBoundExpectedDown, err := migrations.AuthFS.ReadFile("auth/0034_mcp_as_bound_expected.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asBoundExpectedDown))
	require.NoError(t, err)
	asProofContextDown, err := migrations.AuthFS.ReadFile("auth/0033_mcp_as_proof_context.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asProofContextDown))
	require.NoError(t, err)
	asPrepareDown, err := migrations.AuthFS.ReadFile("auth/0032_mcp_prepare_bound_pending.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asPrepareDown))
	require.NoError(t, err)
	asPendingDown, err := migrations.AuthFS.ReadFile("auth/0031_mcp_as_bound_pending.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asPendingDown))
	require.NoError(t, err)
	asStatusDown, err := migrations.AuthFS.ReadFile("auth/0030_mcp_as_bound_status.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asStatusDown))
	require.NoError(t, err)
	asProofDown, err := migrations.AuthFS.ReadFile("auth/0029_mcp_as_bound_password_proof.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asProofDown))
	require.NoError(t, err)
	asClaimDown, err := migrations.AuthFS.ReadFile("auth/0028_mcp_as_bound_claim.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asClaimDown))
	require.NoError(t, err)
	asContextDown, err := migrations.AuthFS.ReadFile("auth/0027_mcp_as_review_context.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asContextDown))
	require.NoError(t, err)
	asReviewDown, err := migrations.AuthFS.ReadFile("auth/0026_mcp_as_review_reservation.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asReviewDown))
	require.NoError(t, err)
	asStartDown, err := migrations.AuthFS.ReadFile("auth/0025_mcp_as_transaction_start.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(asStartDown))
	require.NoError(t, err)
	passwordBudgetDown, err := migrations.AuthFS.ReadFile("auth/0024_shared_password_budget.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(passwordBudgetDown))
	require.NoError(t, err)
	ownerReviewDown, err := migrations.AuthFS.ReadFile("auth/0023_mcp_owner_review.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(ownerReviewDown))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(atomicRenewalDown))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(renewalDown))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(epochDown))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(bindingDown))
	require.NoError(t, err)
	redemptionDown, err := migrations.AuthFS.ReadFile("auth/0018_mcp_consent_redemption.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(redemptionDown))
	require.NoError(t, err)
	confirmationDown, err := migrations.AuthFS.ReadFile("auth/0017_mcp_pending_owner_confirmation.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(confirmationDown))
	require.NoError(t, err)
	consentDown, err := migrations.AuthFS.ReadFile("auth/0016_mcp_pending_consent.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(consentDown))
	require.NoError(t, err)
	capDown, err := migrations.AuthFS.ReadFile("auth/0015_mcp_read_capabilities.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(capDown))
	require.NoError(t, err)
	down, err := migrations.AuthFS.ReadFile("auth/0014_mcp_delegated_grants.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, "SELECT password_hash,credential_version FROM users WHERE id=$1::uuid", user).Scan(&password, &version))
	require.Equal(t, "synthetic-after", password)
	require.EqualValues(t, 4, version)
	var historyRemoved bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT to_regclass('public.mcp_agent_identity_history') IS NULL").Scan(&historyRemoved))
	require.True(t, historyRemoved)
}

// Creation must not race past an already in-flight revocation. Observe the
// actual row-lock wait before committing the revoker, then require denial.
func TestMCPGrantCreateSerializesWithPrincipalRevocation(t *testing.T) {
	pool := newTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	repo := repository.NewMCPGrantRepository(pool)
	f := seedMCPGrant(t, pool)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid`, f.link)
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() { _, err := repo.Create(ctx, f.owner, f.request); result <- err }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'INSERT INTO mcp_grants%')`).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 50*time.Millisecond)
	require.NoError(t, tx.Commit(ctx))
	select {
	case err := <-result:
		require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	case <-ctx.Done():
		t.Fatal("create did not finish after revocation")
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants WHERE id=$1::uuid`, f.request.ID).Scan(&count))
	require.Zero(t, count)
}

// A committed agent identity cannot be assigned to another owner after a
// genuine owner-delete cascade, nor recreated under either account kind.
// Exercise the same auth_app role granted by production migration code.
func TestMCPAgentIdentityCannotRebindAfterOwnerCascade(t *testing.T) {
	pool := newTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f := seedMCPGrant(t, pool)
	repo := repository.NewMCPGrantRepository(pool)
	_, err := repo.Create(ctx, f.owner, f.request)
	require.NoError(t, err)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()

	// Normal human creation through the restricted application role still
	// works, with no durable history row for that human UUID.
	ownerB := uuid.NewString()
	_, err = runtime.Exec(ctx, "INSERT INTO users(id,email,username,password_hash,email_verified_at,credential_version) VALUES($1::uuid,$2,$3,'synthetic-human-hash',clock_timestamp(),3)", ownerB, ownerB+"@example.invalid", "owner"+ownerB[:8])
	require.NoError(t, err)
	var exists bool
	require.NoError(t, runtime.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM mcp_agent_identity_history WHERE agent_user_id=$1::uuid)", ownerB).Scan(&exists))
	require.False(t, exists)

	// A second owner attempts to acquire X while the original owner deletion
	// is still uncommitted; permanent history rejects even before cascade
	// completion. The real FK cascade then removes grant and ownership.
	tx, err := runtime.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", f.owner)
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() {
		_, err := runtime.Exec(ctx, "INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)", f.agent, ownerB)
		result <- err
	}()
	select {
	case err := <-result:
		expectMCPConstraint(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("rebind did not fail while owner deletion was in flight")
	}
	require.NoError(t, tx.Commit(ctx))
	var agentSurvives, ownershipSurvives, grantSurvives bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1::uuid),EXISTS(SELECT 1 FROM mcp_agent_accounts WHERE agent_user_id=$1::uuid),EXISTS(SELECT 1 FROM mcp_grants WHERE id=$2::uuid)", f.agent, f.request.ID).Scan(&agentSurvives, &ownershipSurvives, &grantSurvives))
	require.True(t, agentSurvives)
	require.False(t, ownershipSurvives)
	require.False(t, grantSurvives)
	_, err = runtime.Exec(ctx, "INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)", f.agent, ownerB)
	expectMCPConstraint(t, err)

	// The application role has read-only history privileges, not even
	// temporary reservation writes. The definer triggers alone mutate it.
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{"UPDATE mcp_agent_identity_history SET state='unbound',bound_at=NULL WHERE agent_user_id=$1::uuid", []any{f.agent}},
		{"DELETE FROM mcp_agent_identity_history WHERE agent_user_id=$1::uuid", []any{f.agent}},
		{"INSERT INTO mcp_agent_identity_history(agent_user_id,state) VALUES($1::uuid,'transient')", []any{uuid.NewString()}},
		{"TRUNCATE mcp_agent_identity_history", nil},
	} {
		_, err := runtime.Exec(ctx, query.sql, query.args...)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "42501", pgErr.Code, query.sql)
	}
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{"UPDATE mcp_agent_identity_history SET state='unbound',bound_at=NULL WHERE agent_user_id=$1::uuid", []any{f.agent}},
		{"DELETE FROM mcp_agent_identity_history WHERE agent_user_id=$1::uuid", []any{f.agent}},
		{"TRUNCATE mcp_agent_identity_history CASCADE", nil},
	} {
		_, err := pool.Exec(ctx, query.sql, query.args...)
		expectMCPConstraint(t, err)
	}

	_, err = runtime.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", f.agent)
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, "INSERT INTO users(id,email,username,password_hash,email_verification_required,account_kind) VALUES($1::uuid,$2,$3,'!vault-mcp-no-password!',true,'mcp_agent')", f.agent, f.agent+"@mcp-agent.invalid", "agent"+f.agent[:8])
	expectMCPConstraint(t, err)
	_, err = runtime.Exec(ctx, "INSERT INTO users(id,email,username,password_hash) VALUES($1::uuid,$2,$3,'synthetic-human-hash')", f.agent, f.agent+"@example.invalid", "human"+f.agent[:8])
	expectMCPConstraint(t, err)
	_, err = runtime.Exec(ctx, "UPDATE users SET id=$1::uuid WHERE id=$2::uuid", f.agent, ownerB)
	expectMCPConstraint(t, err)
	var state string
	require.NoError(t, runtime.QueryRow(ctx, "SELECT state FROM mcp_agent_identity_history WHERE agent_user_id=$1::uuid", f.agent).Scan(&state))
	require.Equal(t, "bound", state)
	var dedicatedCount int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM users WHERE account_kind='mcp_agent'").Scan(&dedicatedCount))
	require.Zero(t, dedicatedCount)
	// Even after both users and grant are gone, rollback may not discard
	// the permanent ID reservation.
	down, err := migrations.AuthFS.ReadFile("auth/0014_mcp_delegated_grants.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	require.Error(t, err)
	require.NoError(t, pool.QueryRow(ctx, "SELECT state FROM mcp_agent_identity_history WHERE agent_user_id=$1::uuid", f.agent).Scan(&state))
	require.Equal(t, "bound", state)
}

func TestMCPAgentIdentityBindingRollbackAndUnboundDeletion(t *testing.T) {
	pool := newTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ownerA, ownerB, agent := uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, owner := range []string{ownerA, ownerB} {
		_, err := pool.Exec(ctx, "INSERT INTO users(id,email,username,password_hash,email_verified_at) VALUES($1::uuid,$2,$3,'synthetic-human-hash',clock_timestamp())", owner, owner+"@example.invalid", "owner"+owner[:8])
		require.NoError(t, err)
	}
	_, err := pool.Exec(ctx, "INSERT INTO users(id,email,username,password_hash,email_verification_required,account_kind) VALUES($1::uuid,$2,$3,'!vault-mcp-no-password!',true,'mcp_agent')", agent, agent+"@mcp-agent.invalid", "agent"+agent[:8])
	require.NoError(t, err)
	var state string
	require.NoError(t, pool.QueryRow(ctx, "SELECT state FROM mcp_agent_identity_history WHERE agent_user_id=$1::uuid", agent).Scan(&state))
	require.Equal(t, "unbound", state)
	// Failed FK insertion must not burn the identity.
	_, err = pool.Exec(ctx, "INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)", agent, uuid.NewString())
	expectMCPConstraint(t, err)
	require.NoError(t, pool.QueryRow(ctx, "SELECT state FROM mcp_agent_identity_history WHERE agent_user_id=$1::uuid", agent).Scan(&state))
	require.Equal(t, "unbound", state)

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)", agent, ownerA)
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() {
		_, err := pool.Exec(ctx, "INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)", agent, ownerB)
		result <- err
	}()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'INSERT INTO mcp_agent_accounts%')").Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 50*time.Millisecond)
	require.NoError(t, tx.Rollback(ctx))
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("second bind did not finish after rollback")
	}
	var owner string
	require.NoError(t, pool.QueryRow(ctx, "SELECT owner_user_id::text FROM mcp_agent_accounts WHERE agent_user_id=$1::uuid", agent).Scan(&owner))
	require.Equal(t, ownerB, owner)
	require.NoError(t, pool.QueryRow(ctx, "SELECT state FROM mcp_agent_identity_history WHERE agent_user_id=$1::uuid", agent).Scan(&state))
	require.Equal(t, "bound", state)
	_, err = pool.Exec(ctx, "INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)", agent, ownerA)
	expectMCPConstraint(t, err)

	// A dedicated UUID is reserved even if never bound before deletion.
	unbound := uuid.NewString()
	_, err = pool.Exec(ctx, "INSERT INTO users(id,email,username,password_hash,email_verification_required,account_kind) VALUES($1::uuid,$2,$3,'!vault-mcp-no-password!',true,'mcp_agent')", unbound, unbound+"@mcp-agent.invalid", "agent"+unbound[:8])
	require.NoError(t, err)
	deleteTx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = deleteTx.Rollback(ctx) }()
	_, err = deleteTx.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", unbound)
	require.NoError(t, err)
	recreate := make(chan error, 1)
	go func() {
		_, err := pool.Exec(ctx, "INSERT INTO users(id,email,username,password_hash) VALUES($1::uuid,$2,$3,'synthetic-human-hash')", unbound, unbound+"@example.invalid", "human"+unbound[:8])
		recreate <- err
	}()
	select {
	case err := <-recreate:
		expectMCPConstraint(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("UUID reuse did not fail during deletion")
	}
	require.NoError(t, deleteTx.Commit(ctx))
	_, err = pool.Exec(ctx, "INSERT INTO users(id,email,username,password_hash,email_verification_required,account_kind) VALUES($1::uuid,$2,$3,'!vault-mcp-no-password!',true,'mcp_agent')", unbound, unbound+"@mcp-agent.invalid", "agent"+unbound[:8])
	expectMCPConstraint(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO users(id,email,username,password_hash) VALUES($1::uuid,$2,$3,'synthetic-human-hash')", unbound, unbound+"@example.invalid", "human"+unbound[:8])
	expectMCPConstraint(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO mcp_agent_accounts(agent_user_id,owner_user_id) VALUES($1::uuid,$2::uuid)", unbound, ownerA)
	expectMCPConstraint(t, err)
	require.NoError(t, pool.QueryRow(ctx, "SELECT state FROM mcp_agent_identity_history WHERE agent_user_id=$1::uuid", unbound).Scan(&state))
	require.Equal(t, "unbound", state)
}
