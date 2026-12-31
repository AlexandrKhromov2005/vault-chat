package repository

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/backchannel"
)

// BoundConsentSnapshot is Auth-internal, nonauthorizing current proof context.
// The external AS projection is unchanged; private proof and family fields
// cannot be serialized or logged through this type.
type BoundConsentSnapshot struct {
	expected                   mcpconsent.BoundExpected
	reviewID, family, linkID   string
	ownerVersion, agentVersion int64
	sessionExpiry, asExpiry    time.Time
	digest                     [32]byte
}

func (BoundConsentSnapshot) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[redacted MCP bound consent snapshot]")
}
func (BoundConsentSnapshot) MarshalJSON() ([]byte, error) { return nil, backchannel.ErrDenied }

// Expected returns a defensive copy for the Auth-owned bound verifier only.
func (s *BoundConsentSnapshot) Expected() mcpconsent.BoundExpected {
	result := s.expected
	result.Expected.Pending.RoomIDs = append([]string(nil), result.Expected.Pending.RoomIDs...)
	return result
}

// ReadBoundExpected derives the full trusted verifier snapshot from an
// authenticated private AS context, never a caller-provided payload.
func (r *MCPASTransactionRepository) ReadBoundExpected(ctx context.Context, e backchannel.ContextEnvelope) (*BoundConsentSnapshot, error) {
	return r.loadBoundExpected(ctx, r.pool, e, false)
}

// RecheckBoundExpected obtains locks and tests the exact immutable previous
// snapshot without any mutation. A future atomic redemption must perform
// its writes inside the same still-held transaction, not use this receipt
// as authorization after it returns.
func (r *MCPASTransactionRepository) RecheckBoundExpected(ctx context.Context, e backchannel.ContextEnvelope, before *BoundConsentSnapshot) error {
	if before == nil || !e.Verified() || e.Issuer() != r.issuer || e.TransactionDigest() != before.digest {
		return backchannel.ErrDenied
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return backchannel.ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = r.recheckBoundExpected(ctx, tx, e, before)
	return err
}

// boundTransportContext is private to the Auth repository. Its only callers
// supply concrete authenticated backchannel ContextEnvelope or ProofEnvelope.
type boundTransportContext interface {
	Verified() bool
	Issuer() string
	TransactionDigest() [32]byte
}

func (r *MCPASTransactionRepository) recheckBoundExpected(ctx context.Context, tx pgx.Tx, e boundTransportContext, before *BoundConsentSnapshot) (*BoundConsentSnapshot, error) {
	if before == nil || e.TransactionDigest() != before.digest {
		return nil, backchannel.ErrDenied
	}
	current, err := r.loadBoundExpected(ctx, tx, e, true)
	if err != nil {
		return nil, err
	}
	if current.expected.TransactionID != before.expected.TransactionID || current.reviewID != before.reviewID || current.family != before.family || current.linkID != before.linkID || current.ownerVersion != before.ownerVersion || current.agentVersion != before.agentVersion || !current.asExpiry.Equal(before.asExpiry) || current.expected.Expected.NonceDigest != before.expected.Expected.NonceDigest || !sameConsentIntent(current.expected.Expected.Pending, before.expected.Expected.Pending) {
		return nil, backchannel.ErrDenied
	}
	return current, nil
}

func (r *MCPASTransactionRepository) loadBoundExpected(ctx context.Context, q rowQuerier, e boundTransportContext, lock bool) (*BoundConsentSnapshot, error) {
	if !e.Verified() || e.Issuer() != r.issuer || ctx.Err() != nil {
		return nil, backchannel.ErrDenied
	}
	s := &BoundConsentSnapshot{digest: e.TransactionDigest()}
	p := &s.expected.Expected.Pending
	var nonce []byte
	err := q.QueryRow(ctx, `SELECT transaction_id::text,review_id::text,intent_id::text,proposed_grant_id::text,owner_id::text,agent_id::text,issuer,subject,client_id,resource_uri,scope,room_ids::text[],grant_expires_at,pending_created_at,pending_expires_at,nonce_digest,coalesce(prior_grant_id::text,''),coalesce(prior_epoch,0),coalesce(prior_version,0),password_verified_at,owner_confirmed_at,confirmation_method,family_id::text,link_id::text,owner_cv,agent_cv,session_expiry,as_expiry FROM public.mcp_as_bound_expected($1,$2,$3,$4)`, s.digest[:], r.issuer, r.resource, lock).Scan(&s.expected.TransactionID, &s.reviewID, &p.ID, &p.ProposedGrantID, &p.OwnerID, &p.AgentID, &p.Principal.Issuer, &p.Principal.Subject, &p.Principal.ClientID, &p.Principal.Resource, &p.Scope, &p.RoomIDs, &p.GrantExpiresAt, &p.CreatedAt, &p.ExpiresAt, &nonce, &p.Renewal.PriorGrantID, &p.Renewal.PriorEpoch, &p.Renewal.PriorVersion, &p.OwnerPasswordVerifiedAt, &p.OwnerConfirmedAt, &p.OwnerConfirmationMethod, &s.family, &s.linkID, &s.ownerVersion, &s.agentVersion, &s.sessionExpiry, &s.asExpiry)
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return nil, backchannel.ErrDenied
	}
	if err != nil || ctx.Err() != nil || p.Principal.Issuer != r.issuer || p.Principal.Resource != r.resource || !mcpValidPrincipal(p.Principal) || !mcpValidRoomSet(p.RoomIDs) || len(nonce) != 32 || !mcpCanonicalID(s.expected.TransactionID) || !mcpCanonicalID(s.reviewID) || !mcpCanonicalID(s.family) || !mcpCanonicalID(s.linkID) {
		return nil, backchannel.ErrUnavailable
	}
	copy(s.expected.Expected.NonceDigest[:], nonce)
	return s, nil
}
