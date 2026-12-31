package repository

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/backchannel"
)

// MCPASTransactionRepository admits an exact authenticated AS pre-consent
// request into a finite open transaction. No owner/session fields are input;
// the database derives the current owner from the existing verified link.
type MCPASTransactionRepository struct {
	pool             *pgxpool.Pool
	issuer, resource string
}

func NewMCPASTransactionRepository(pool *pgxpool.Pool, issuer, resource string) (*MCPASTransactionRepository, error) {
	if pool == nil || !mcpHTTPS(issuer, false) || !mcpHTTPS(resource, true) {
		return nil, backchannel.ErrUnavailable
	}
	return &MCPASTransactionRepository{pool: pool, issuer: issuer, resource: resource}, nil
}
func (r *MCPASTransactionRepository) Start(ctx context.Context, e backchannel.StartEnvelope) (*backchannel.StartResult, error) {
	if !e.Verified() || e.Issuer() != r.issuer || e.Resource() != r.resource || !mcpValidPrincipal(domain.MCPPrincipal{Issuer: e.Issuer(), Subject: e.Subject(), ClientID: e.ClientID(), Resource: e.Resource()}) || ctx.Err() != nil {
		return nil, backchannel.ErrDenied
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, backchannel.ErrUnavailable
	}
	var secret [32]byte
	if _, err = rand.Read(secret[:]); err != nil {
		return nil, backchannel.ErrUnavailable
	}
	handle := "mcp-as1." + base64.RawURLEncoding.EncodeToString(secret[:])
	digest, ok := backchannel.DigestTransaction(r.issuer, handle)
	if !ok {
		return nil, backchannel.ErrUnavailable
	}
	// The generated response must be locally valid before committing the slot.
	// Roll back on a clock disagreement or malformed database receipt; an
	// ambiguous commit is not retried and remains bounded by the stored expiry.
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, backchannel.ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var returned string
	var expires time.Time
	err = tx.QueryRow(ctx, `SELECT transaction_id::text,transaction_expires_at FROM public.mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, id.String(), digest[:], r.issuer, e.Subject(), e.ClientID(), r.resource).Scan(&returned, &expires)
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return nil, backchannel.ErrDenied
	}
	if err != nil || returned != id.String() || ctx.Err() != nil {
		return nil, backchannel.ErrUnavailable
	}
	result, err := backchannel.NewStartResult(r.issuer, returned, handle, expires)
	if err != nil || ctx.Err() != nil {
		return nil, backchannel.ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, backchannel.ErrUnavailable
	}
	return result, nil
}
