package migration

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RuntimeMode controls whether the migration job manages the runtime role or
// verifies an operator-preprovisioned role and only grants object privileges.
type RuntimeMode string

const (
	RuntimeModeManaged        RuntimeMode = "managed"
	RuntimeModePreprovisioned RuntimeMode = "preprovisioned"
)

type runtimeTarget struct {
	service  string
	database string
	owner    string
	role     string
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ParseRuntimeMode parses an explicit runtime-role mode value.
func ParseRuntimeMode(value string) (RuntimeMode, error) {
	switch RuntimeMode(value) {
	case RuntimeModeManaged:
		return RuntimeModeManaged, nil
	case RuntimeModePreprovisioned:
		return RuntimeModePreprovisioned, nil
	default:
		return "", fmt.Errorf("runtime role mode must be managed or preprovisioned")
	}
}

// RuntimeModeFromEnv returns managed when name is unset and rejects unknown or
// empty explicit values.
func RuntimeModeFromEnv(name string) (RuntimeMode, error) {
	value, ok := os.LookupEnv(name)
	if !ok {
		return RuntimeModeManaged, nil
	}
	mode, err := ParseRuntimeMode(value)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return mode, nil
}

func targetForService(service string) (runtimeTarget, error) {
	switch service {
	case "auth":
		return runtimeTarget{service: "auth", database: "auth_db", owner: "auth", role: "auth_app"}, nil
	case "chat":
		return runtimeTarget{service: "chat", database: "chat_db", owner: "chat", role: "chat_app"}, nil
	case "media":
		return runtimeTarget{service: "media", database: "media_db", owner: "media", role: "media_app"}, nil
	default:
		return runtimeTarget{}, fmt.Errorf("unknown migration service")
	}
}

// ValidatePreprovisionedService verifies the migration connection and runtime
// role before the job changes schema only when preprovisioned mode is selected.
func ValidatePreprovisionedService(ctx context.Context, pool *pgxpool.Pool, service string) error {
	target, err := targetForService(service)
	if err != nil {
		return err
	}
	return validatePreprovisionedTarget(ctx, pool, target)
}

// ProvisionRuntimeForService keeps managed provisioning as the default and
// selects opt-in preprovisioned verification/grants without role DDL.
func ProvisionRuntimeForService(ctx context.Context, pool *pgxpool.Pool, service string, mode RuntimeMode, password string) error {
	target, err := targetForService(service)
	if err != nil {
		return err
	}
	switch mode {
	case RuntimeModeManaged:
		return ProvisionRuntime(ctx, pool, target.role, password)
	case RuntimeModePreprovisioned:
		return provisionRuntimePreprovisioned(ctx, pool, target)
	default:
		return fmt.Errorf("unknown runtime role mode")
	}
}

// ProvisionRuntime grants data access without DDL or role/database ownership.
// Only the one-shot migration job receives the privileged connection/password.
func ProvisionRuntime(ctx context.Context, pool *pgxpool.Pool, role, password string) error {
	if role != "auth_app" && role != "chat_app" && role != "media_app" {
		return fmt.Errorf("unknown runtime role")
	}
	if password == "" {
		return fmt.Errorf("runtime password is required")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var exists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=$1)", role).Scan(&exists); err != nil {
		return err
	}
	name := pgx.Identifier{role}.Sanitize()
	if !exists {
		if _, err := tx.Exec(ctx, "CREATE ROLE "+name); err != nil {
			return err
		}
	}
	var statement string
	if err := tx.QueryRow(ctx, "SELECT format('ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',$1::text,$2::text)", role, password).Scan(&statement); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, statement); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT parent.rolname FROM pg_auth_members m JOIN pg_roles parent ON parent.oid=m.roleid JOIN pg_roles child ON child.oid=m.member WHERE child.rolname=$1`, role)
	if err != nil {
		return err
	}
	parents, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, parent := range parents {
		if _, err := tx.Exec(ctx, "REVOKE "+pgx.Identifier{parent}.Sanitize()+" FROM "+name); err != nil {
			return err
		}
	}
	database := pool.Config().ConnConfig.Database
	if err := grantRuntimeAccess(ctx, tx, role, database, role == "auth_app"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func provisionRuntimePreprovisioned(ctx context.Context, pool *pgxpool.Pool, target runtimeTarget) error {
	if err := validateTargetShape(target); err != nil {
		return err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := validatePreprovisionedTarget(ctx, tx, target); err != nil {
		return err
	}
	if err := grantRuntimeAccess(ctx, tx, target.role, target.database, target.service == "auth"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func validateTargetShape(target runtimeTarget) error {
	switch target.service {
	case "auth", "chat", "media":
	default:
		return fmt.Errorf("unknown migration service")
	}
	if target.database == "" || target.owner == "" || target.role == "" {
		return fmt.Errorf("preprovisioned runtime target is incomplete")
	}
	if target.owner == target.role {
		return fmt.Errorf("runtime role must differ from migration owner")
	}
	return nil
}

func validatePreprovisionedTarget(ctx context.Context, q rowQuerier, target runtimeTarget) error {
	if err := validateTargetShape(target); err != nil {
		return err
	}
	var database, currentUser, sessionUser string
	if err := q.QueryRow(ctx, "SELECT current_database(), current_user, session_user").Scan(&database, &currentUser, &sessionUser); err != nil {
		return fmt.Errorf("check migration identity: %w", err)
	}
	if database != target.database {
		return fmt.Errorf("preprovisioned migration connected to database %q, expected %q", database, target.database)
	}
	if currentUser != target.owner || sessionUser != target.owner {
		return fmt.Errorf("preprovisioned migration connected as %q, expected owner %q", currentUser, target.owner)
	}
	if err := validateRoleLogin(ctx, q, target.owner, "migration owner"); err != nil {
		return err
	}
	if err := validateRoleLogin(ctx, q, target.role, "runtime role"); err != nil {
		return err
	}
	var ownerOwnsDB bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba
		WHERE d.datname=current_database() AND r.rolname=$1)`, target.owner).Scan(&ownerOwnsDB); err != nil {
		return fmt.Errorf("check migration database owner: %w", err)
	}
	if !ownerOwnsDB {
		return fmt.Errorf("migration login must own its database")
	}
	for _, role := range []string{target.owner, target.role} {
		var hasMembership bool
		if err := q.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_auth_members m
			JOIN pg_roles member ON member.oid=m.member
			JOIN pg_roles parent ON parent.oid=m.roleid
			WHERE member.rolname=$1 OR parent.rolname=$1
		)`, role).Scan(&hasMembership); err != nil {
			return fmt.Errorf("check role memberships: %w", err)
		}
		if hasMembership {
			return fmt.Errorf("role %q must not have role memberships", role)
		}
		var crossDB bool
		if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database d
			WHERE d.datname IN ('auth_db','chat_db','media_db','calls_db') AND d.datname<>current_database()
			AND has_database_privilege($1,d.oid,'CONNECT'))`, role).Scan(&crossDB); err != nil {
			return fmt.Errorf("check cross-database grants: %w", err)
		}
		if crossDB {
			return fmt.Errorf("role %q must not connect to another service database", role)
		}
	}
	var ownsObjects bool
	if err := q.QueryRow(ctx, `SELECT
		EXISTS (
			SELECT 1 FROM pg_shdepend s JOIN pg_roles r ON r.oid = s.refobjid
			WHERE s.refclassid = 'pg_authid'::regclass AND s.deptype = 'o' AND r.rolname = $1
		) OR EXISTS (
			SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE r.rolname = $1
		) OR EXISTS (
			SELECT 1 FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner WHERE r.rolname = $1
		) OR EXISTS (
			SELECT 1 FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner WHERE r.rolname = $1
		) OR EXISTS (
			SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE r.rolname = $1
		) OR EXISTS (
			SELECT 1 FROM pg_type t JOIN pg_roles r ON r.oid = t.typowner WHERE r.rolname = $1
		) OR EXISTS (
			SELECT 1 FROM pg_extension e JOIN pg_roles r ON r.oid = e.extowner WHERE r.rolname = $1
		)`, target.role).Scan(&ownsObjects); err != nil {
		return fmt.Errorf("check runtime role ownership: %w", err)
	}
	if ownsObjects {
		return fmt.Errorf("runtime role %q must not own database objects", target.role)
	}
	return nil
}

func validateRoleLogin(ctx context.Context, q rowQuerier, role, label string) error {
	var canLogin, superuser, createdb, createrole, replication, bypassrls bool
	err := q.QueryRow(ctx, `SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
		FROM pg_roles WHERE rolname = $1`, role).Scan(
		&canLogin, &superuser, &createdb, &createrole, &replication, &bypassrls,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%s %q does not exist", label, role)
	}
	if err != nil {
		return fmt.Errorf("check %s %q: %w", label, role, err)
	}
	if !canLogin || superuser || createdb || createrole || replication || bypassrls {
		return fmt.Errorf("%s %q must be LOGIN with NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS", label, role)
	}
	return nil
}

func grantRuntimeAccess(ctx context.Context, tx pgx.Tx, role, database string, protectAuthTombstones bool) error {
	name := pgx.Identifier{role}.Sanitize()
	db := pgx.Identifier{database}.Sanitize()
	for _, query := range []string{
		"REVOKE ALL ON DATABASE " + db + " FROM PUBLIC",
		"GRANT CONNECT ON DATABASE " + db + " TO " + name,
		"REVOKE CREATE ON SCHEMA public FROM PUBLIC",
		"GRANT USAGE ON SCHEMA public TO " + name,
		"GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO " + name,
		"GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO " + name,
		"REVOKE ALL ON TABLE schema_migrations FROM " + name,
	} {
		if _, err := tx.Exec(ctx, query); err != nil {
			return fmt.Errorf("grant runtime permissions: %w", err)
		}
	}
	if role == "chat_app" {
		// The direct-pair lifecycle guard is a row-DML fence, not a way to
		// defend against TRUNCATE or runtime-installed triggers. Reconcile
		// explicit/external grants and verify effective rights after revoke.
		for _, table := range []string{"rooms", "room_members"} {
			qualified := "public." + table
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, qualified).Scan(&exists); err != nil {
				return fmt.Errorf("check Chat pair fence table: %w", err)
			}
			if !exists {
				continue
			}
			if _, err := tx.Exec(ctx, "REVOKE TRUNCATE, TRIGGER ON TABLE public."+pgx.Identifier{table}.Sanitize()+" FROM PUBLIC, "+name); err != nil {
				return fmt.Errorf("protect Chat pair fence: %w", err)
			}
			var bypass bool
			if err := tx.QueryRow(ctx, `SELECT has_table_privilege($1,$2,'TRUNCATE,TRIGGER')`, role, qualified).Scan(&bypass); err != nil {
				return fmt.Errorf("check effective Chat pair fence privileges: %w", err)
			}
			if bypass {
				return fmt.Errorf("chat runtime may not bypass direct pair fence")
			}
		}
	}
	if protectAuthTombstones {
		for _, table := range []string{"devices", "device_trust_states", "mls_key_packages"} {
			if _, err := tx.Exec(ctx, "REVOKE DELETE ON TABLE "+pgx.Identifier{table}.Sanitize()+" FROM "+name); err != nil {
				return fmt.Errorf("revoke auth tombstone deletion: %w", err)
			}
		}
		// Initial-pair delivery is structural-only until proof and route admission
		// are independently implemented and accepted. The preceding broad grant
		// must not silently enable ledger DML on the disabled slice.
		for _, table := range []string{"mls_pair_deliveries", "mls_pair_proof_challenges"} {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+table).Scan(&exists); err != nil {
				return fmt.Errorf("check disabled pair delivery table: %w", err)
			}
			if exists {
				if _, err := tx.Exec(ctx, "REVOKE ALL ON TABLE public."+pgx.Identifier{table}.Sanitize()+" FROM "+name); err != nil {
					return fmt.Errorf("protect disabled pair delivery table: %w", err)
				}
			}
		}
	}
	return nil
}
