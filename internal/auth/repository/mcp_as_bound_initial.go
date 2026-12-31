package repository

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/backchannel"
)

// MCPBoundInitialRedeemer is an internal Auth primitive, not a public route,
// owner status endpoint, general grant writer, or token issuance operation.
// The production proof Handler must remain admission-only.
type MCPBoundInitialRedeemer struct {
	repo     *MCPASTransactionRepository
	verifier *mcpconsent.Verifier
}

func NewMCPBoundInitialRedeemer(repo *MCPASTransactionRepository, verifier *mcpconsent.Verifier) (*MCPBoundInitialRedeemer, error) {
	if repo == nil || verifier == nil {
		return nil, backchannel.ErrUnavailable
	}
	return &MCPBoundInitialRedeemer{repo: repo, verifier: verifier}, nil
}

// BoundInitialReceipt contains only the exact committed internal grant identity
// and times. It is not a bearer credential nor an external response contract.
type BoundInitialReceipt struct {
	GrantID              string
	Version              int64
	CreatedAt, ExpiresAt time.Time
}

// Redeem accepts only concrete authenticated private transport and the
// distinct initial bound AS proof against current Auth-owned DB evidence.
// Neither the legacy proof nor bound renewal can enter this transaction.
func (r *MCPBoundInitialRedeemer) Redeem(ctx context.Context, e backchannel.ProofEnvelope) (*BoundInitialReceipt, error) {
	if !e.Verified() || e.Issuer() != r.repo.issuer || ctx.Err() != nil {
		return nil, backchannel.ErrDenied
	}
	before, err := r.repo.loadBoundExpected(ctx, r.repo.pool, e, false)
	if err != nil {
		return nil, err
	}
	approved := before.Expected()
	if approved.Expected.Pending.Renewal != (domain.MCPConsentRenewal{}) {
		return nil, backchannel.ErrDenied
	}
	evidence, err := r.verifier.VerifyBound(ctx, e.Assertion(), approved)
	if err != nil || evidence == nil {
		return nil, backchannel.ErrDenied
	}
	tx, err := r.repo.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, backchannel.ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	current, err := r.repo.recheckBoundExpected(ctx, tx, e, before)
	if err != nil {
		return nil, err
	}
	if evidence.TransactionID() != current.expected.TransactionID || evidence.NonceDigest() != current.expected.Expected.NonceDigest || !sameConsentIntent(evidence.Pending(), current.expected.Expected.Pending) {
		return nil, backchannel.ErrDenied
	}
	pending := current.expected.Expected.Pending
	nonce, replay := evidence.NonceDigest(), evidence.ReplayDigest()
	if replay == ([32]byte{}) || ctx.Err() != nil {
		return nil, backchannel.ErrDenied
	}
	var receipt BoundInitialReceipt
	err = tx.QueryRow(ctx, `SELECT grant_id::text,grant_version,grant_created_at,grant_expires_at FROM public.mcp_commit_bound_initial($1,$2,$3,$4::uuid,$5::uuid,$6::uuid,$7::uuid,$8,$9,$10,$11)`, current.digest[:], r.repo.issuer, r.repo.resource, current.expected.TransactionID, current.reviewID, pending.ID, pending.ProposedGrantID, nonce[:], replay[:], evidence.IssuedAt(), evidence.ExpiresAt()).Scan(&receipt.GrantID, &receipt.Version, &receipt.CreatedAt, &receipt.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return nil, backchannel.ErrDenied
	}
	if err != nil || ctx.Err() != nil {
		return nil, backchannel.ErrUnavailable
	}
	if receipt.GrantID != pending.ProposedGrantID || receipt.Version != 1 || !receipt.ExpiresAt.Equal(pending.GrantExpiresAt) || receipt.CreatedAt.Before(evidence.IssuedAt()) || !receipt.CreatedAt.Before(evidence.ExpiresAt()) {
		return nil, backchannel.ErrDenied
	}
	// The deferred database guard checks current authority and complete exact
	// terminal relation at commit. Ambiguous commit is never retried.
	if err = tx.Commit(ctx); err != nil {
		return nil, backchannel.ErrUnavailable
	}
	return &receipt, nil
}
