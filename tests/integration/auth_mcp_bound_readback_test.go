package integration

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

const boundInitialReadbackSQL = `SELECT transaction_id::text,grant_id::text,agent_id::text,grant_version,scope,grant_created_at,grant_expires_at,observed_at,valid_until FROM public.mcp_read_bound_initial_result($1,$2,$3)`

type boundReadbackReceipt struct {
	transactionID, grantID, agentID, scope       string
	version                                      int64
	createdAt, expiresAt, observedAt, validUntil time.Time
}

// Read from an independent pooled transaction, deliberately not the writer.
// This helper is test-only; there is no transport or production reader yet.
func syntheticBoundReadback(ctx context.Context, runtime *pgxpool.Pool, digest []byte, issuer, resource string, options pgx.TxOptions) (boundReadbackReceipt, error) {
	var receipt boundReadbackReceipt
	tx, err := runtime.BeginTx(ctx, options)
	if err != nil {
		return receipt, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	err = tx.QueryRow(ctx, boundInitialReadbackSQL, digest, issuer, resource).Scan(&receipt.transactionID, &receipt.grantID, &receipt.agentID, &receipt.version, &receipt.scope, &receipt.createdAt, &receipt.expiresAt, &receipt.observedAt, &receipt.validUntil)
	return receipt, err
}

func assertSyntheticReadbackReceipt(t *testing.T, receipt boundReadbackReceipt, transactionID, grantID, agentID string, createdAt, expiresAt time.Time) {
	t.Helper()
	require.Equal(t, transactionID, receipt.transactionID)
	require.Equal(t, grantID, receipt.grantID)
	require.Equal(t, agentID, receipt.agentID)
	require.EqualValues(t, 1, receipt.version)
	require.Equal(t, "mcp:read", receipt.scope)
	require.True(t, createdAt.Equal(receipt.createdAt))
	require.True(t, expiresAt.Equal(receipt.expiresAt))
	require.False(t, receipt.observedAt.Before(createdAt))
	require.True(t, receipt.validUntil.After(receipt.observedAt))
	require.False(t, receipt.validUntil.After(receipt.observedAt.Add(10*time.Second)))
	require.False(t, receipt.validUntil.After(expiresAt))
}

func assertSyntheticReadbackRoleAndDown(t *testing.T, pool *pgxpool.Pool, replay []byte) {
	t.Helper()
	ctx := t.Context()
	var exactACL, definer bool
	var argNames, settings []string
	require.NoError(t, pool.QueryRow(ctx, `SELECT has_function_privilege('auth_app',p.oid,'EXECUTE')
AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.privilege_type='EXECUTE'
 AND a.grantee<>p.proowner AND a.grantee<>(SELECT oid FROM pg_roles WHERE rolname='auth_app')),p.prosecdef,p.proargnames,p.proconfig
FROM pg_proc p WHERE p.oid='public.mcp_read_bound_initial_result(bytea,text,text)'::regprocedure`).Scan(&exactACL, &definer, &argNames, &settings))
	require.True(t, exactACL)
	require.True(t, definer)
	require.Equal(t, []string{"p_digest", "p_issuer", "p_resource", "transaction_id", "grant_id", "agent_id", "grant_version", "scope", "grant_created_at", "grant_expires_at", "observed_at", "valid_until"}, argNames)
	require.Equal(t, []string{"search_path=pg_catalog, pg_temp"}, settings)
	up, err := migrations.AuthFS.ReadFile("auth/0038_mcp_bound_initial_readback.up.sql")
	require.NoError(t, err)
	down, err := migrations.AuthFS.ReadFile("auth/0038_mcp_bound_initial_readback.down.sql")
	require.NoError(t, err)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, string(down))
	require.NoError(t, err)
	var observerGone, terminalRetained bool
	require.NoError(t, tx.QueryRow(ctx, `SELECT to_regprocedure('public.mcp_read_bound_initial_result(bytea,text,text)') IS NULL,
 to_regprocedure('public.mcp_bound_initial_final_valid(bytea)') IS NOT NULL AND EXISTS(SELECT 1 FROM mcp_consent_assertion_replays WHERE digest=$1)`, replay).Scan(&observerGone, &terminalRetained))
	require.True(t, observerGone)
	require.True(t, terminalRetained)
	_, err = tx.Exec(ctx, string(up))
	require.NoError(t, err)
	require.NoError(t, tx.QueryRow(ctx, `SELECT to_regprocedure('public.mcp_read_bound_initial_result(bytea,text,text)') IS NOT NULL`).Scan(&observerGone))
	require.True(t, observerGone)
	require.NoError(t, tx.Rollback(ctx))
}

func TestMCPASStartBoundInitialReadbackActualSynthetic(t *testing.T) {
	for _, scenario := range []string{"terminal_readback_commit", "terminal_readback_logout", "terminal_readback_cv", "terminal_readback_link", "terminal_readback_device", "terminal_readback_expiry"} {
		t.Run(scenario, func(t *testing.T) { assertMCPASProofContext(t, scenario) })
	}
}
