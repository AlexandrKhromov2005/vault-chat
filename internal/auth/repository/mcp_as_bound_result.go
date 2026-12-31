package repository

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/backchannel"
)

// ReadResult uses the narrow C11a Auth-only observer on a fresh independent
// read-only transaction. It cannot redeem or create anything, including after
// an ambiguous writer outcome. Never retry the writer or extend the observation.
func (r *MCPASTransactionRepository) ReadResult(ctx context.Context, e backchannel.ResultEnvelope) (*backchannel.Result, error) {
	if r == nil || r.pool == nil {
		return nil, backchannel.ErrUnavailable
	}
	if !e.Verified() || e.Issuer() != r.issuer || e.Resource() != r.resource || ctx.Err() != nil {
		return nil, backchannel.ErrDenied
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, backchannel.ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	digest := e.TransactionDigest()
	var p backchannel.ResultPayload
	err = tx.QueryRow(ctx, `SELECT transaction_id::text,grant_id::text,agent_id::text,grant_version,scope,grant_created_at,grant_expires_at,observed_at,valid_until FROM public.mcp_read_bound_initial_result($1,$2,$3)`, digest[:], r.issuer, r.resource).Scan(&p.TransactionID, &p.GrantID, &p.AgentID, &p.GrantVersion, &p.Scope, &p.GrantCreatedAt, &p.GrantExpiresAt, &p.ObservedAt, &p.ValidUntil)
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return nil, backchannel.ErrDenied
	}
	if err != nil || ctx.Err() != nil {
		return nil, backchannel.ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return nil, backchannel.ErrUnavailable
	}
	// Recheck the finite observation after the independent read-only transaction
	// closes; the transport rechecks again before writing its response.
	return backchannel.NewResult(e, p)
}
