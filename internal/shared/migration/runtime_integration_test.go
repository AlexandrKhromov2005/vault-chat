package migration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func TestPreprovisionedRuntimeRoleMode(t *testing.T) {
	adminDSN := os.Getenv("VAULT_CHAT_TEST_DATABASE_URL")
	if adminDSN == "" {
		t.Skip("VAULT_CHAT_TEST_DATABASE_URL is not set; skipping integration test")
	}
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, adminDSN)
	require.NoError(t, err)
	token := make([]byte, 12)
	_, err = rand.Read(token)
	require.NoError(t, err)
	base := fmt.Sprintf("preprov_%s", hex.EncodeToString(token))
	owner := base + "_owner"
	runtimeRole := base + "_app"
	database := base + "_db"
	ownerSecret, runtimeSecret := make([]byte, 24), make([]byte, 24)
	_, err = rand.Read(ownerSecret)
	require.NoError(t, err)
	_, err = rand.Read(runtimeSecret)
	require.NoError(t, err)
	ownerPassword, runtimePassword := hex.EncodeToString(ownerSecret), hex.EncodeToString(runtimeSecret)
	var ownerPool, runtimePool, adminDBPool *pgxpool.Pool
	t.Cleanup(func() {
		if runtimePool != nil {
			runtimePool.Close()
		}
		if ownerPool != nil {
			ownerPool.Close()
		}
		if adminDBPool != nil {
			adminDBPool.Close()
		}
		_, _ = adminPool.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{database}.Sanitize()+" WITH (FORCE)")
		_, _ = adminPool.Exec(ctx, "REVOKE "+pgx.Identifier{owner}.Sanitize()+" FROM "+pgx.Identifier{runtimeRole}.Sanitize())
		_, _ = adminPool.Exec(ctx, "DROP ROLE IF EXISTS "+pgx.Identifier{runtimeRole}.Sanitize()+", "+pgx.Identifier{owner}.Sanitize())
		adminPool.Close()
	})
	var superuser bool
	require.NoError(t, adminPool.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&superuser))
	if !superuser {
		t.Skip("postgres integration fixture user must be superuser for disposable role/database fixtures")
	}
	roleDDL := func(name, password string) string {
		return "CREATE ROLE " + pgx.Identifier{name}.Sanitize() +
			" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '" + password + "'"
	}
	_, err = adminPool.Exec(ctx, roleDDL(owner, ownerPassword))
	require.NoError(t, err)
	_, err = adminPool.Exec(ctx, roleDDL(runtimeRole, runtimePassword))
	require.NoError(t, err)
	_, err = adminPool.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{database}.Sanitize()+" OWNER "+pgx.Identifier{owner}.Sanitize())
	require.NoError(t, err)

	ownerConfig, err := pgxpool.ParseConfig(adminDSN)
	require.NoError(t, err)
	ownerConfig.ConnConfig.User = owner
	ownerConfig.ConnConfig.Password = ownerPassword
	ownerConfig.ConnConfig.Database = database
	ownerPool, err = pgxpool.NewWithConfig(ctx, ownerConfig)
	require.NoError(t, err)
	require.NoError(t, Apply(ctx, ownerPool, migrations.AuthFS, "auth"))

	adminDBConfig, err := pgxpool.ParseConfig(adminDSN)
	require.NoError(t, err)
	adminDBConfig.ConnConfig.Database = database
	adminDBPool, err = pgxpool.NewWithConfig(ctx, adminDBConfig)
	require.NoError(t, err)

	target := runtimeTarget{service: "auth", database: database, owner: owner, role: runtimeRole}
	require.Error(t, ValidatePreprovisionedService(ctx, ownerPool, "chat"))
	require.Error(t, validatePreprovisionedTarget(ctx, ownerPool, runtimeTarget{service: "auth", database: database, owner: "postgres", role: runtimeRole}))
	require.Error(t, validatePreprovisionedTarget(ctx, ownerPool, runtimeTarget{service: "auth", database: database, owner: owner, role: runtimeRole + "_missing"}))

	_, err = adminPool.Exec(ctx, "ALTER ROLE "+pgx.Identifier{runtimeRole}.Sanitize()+" CREATEDB")
	require.NoError(t, err)
	require.Error(t, validatePreprovisionedTarget(ctx, ownerPool, target))
	_, err = adminPool.Exec(ctx, "ALTER ROLE "+pgx.Identifier{runtimeRole}.Sanitize()+" NOCREATEDB")
	require.NoError(t, err)

	_, err = adminPool.Exec(ctx, "GRANT "+pgx.Identifier{owner}.Sanitize()+" TO "+pgx.Identifier{runtimeRole}.Sanitize())
	require.NoError(t, err)
	require.Error(t, validatePreprovisionedTarget(ctx, ownerPool, target))
	_, err = adminPool.Exec(ctx, "REVOKE "+pgx.Identifier{owner}.Sanitize()+" FROM "+pgx.Identifier{runtimeRole}.Sanitize())
	require.NoError(t, err)

	_, err = adminDBPool.Exec(ctx, "CREATE SCHEMA owned_by_runtime AUTHORIZATION "+pgx.Identifier{runtimeRole}.Sanitize())
	require.NoError(t, err)
	require.Error(t, validatePreprovisionedTarget(ctx, ownerPool, target))
	_, err = adminDBPool.Exec(ctx, "DROP SCHEMA owned_by_runtime")
	require.NoError(t, err)

	_, err = adminPool.Exec(ctx, "ALTER ROLE "+pgx.Identifier{owner}.Sanitize()+" CREATEDB")
	require.NoError(t, err)
	require.Error(t, validatePreprovisionedTarget(ctx, ownerPool, target))
	_, err = adminPool.Exec(ctx, "ALTER ROLE "+pgx.Identifier{owner}.Sanitize()+" NOCREATEDB")
	require.NoError(t, err)

	_, err = adminPool.Exec(ctx, "GRANT pg_read_all_data TO "+pgx.Identifier{owner}.Sanitize())
	require.NoError(t, err)
	require.Error(t, validatePreprovisionedTarget(ctx, ownerPool, target))
	_, err = adminPool.Exec(ctx, "REVOKE pg_read_all_data FROM "+pgx.Identifier{owner}.Sanitize())
	require.NoError(t, err)
	require.NoError(t, provisionRuntimePreprovisioned(ctx, ownerPool, target))

	runtimeConfig, err := pgxpool.ParseConfig(adminDSN)
	require.NoError(t, err)
	runtimeConfig.ConnConfig.User = runtimeRole
	runtimeConfig.ConnConfig.Password = runtimePassword
	runtimeConfig.ConnConfig.Database = database
	runtimePool, err = pgxpool.NewWithConfig(ctx, runtimeConfig)
	require.NoError(t, err)
	_, err = runtimePool.Exec(ctx, "SELECT * FROM users LIMIT 1")
	require.NoError(t, err)
	for _, query := range []string{
		"CREATE TABLE forbidden (id int)",
		"DROP TABLE users",
		"ALTER TABLE users ADD COLUMN forbidden int",
		"CREATE SCHEMA forbidden",
		"SELECT * FROM schema_migrations",
		"DELETE FROM devices",
	} {
		_, err = runtimePool.Exec(ctx, query)
		require.Error(t, err, query)
	}
	var elevated bool
	err = runtimePool.QueryRow(ctx, `SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
		FROM pg_roles WHERE rolname = current_user`).Scan(&elevated)
	require.NoError(t, err)
	require.False(t, elevated)
}
