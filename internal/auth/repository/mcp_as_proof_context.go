package repository

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/backchannel"
)

// ReadContext returns only the exact current immutable bound pending proof
// context for an authenticated AS envelope. A single database snapshot is
// deliberately nonauthorizing; future redemption must independently recheck.
func (r *MCPASTransactionRepository) ReadContext(ctx context.Context, e backchannel.ContextEnvelope) (*backchannel.ContextResult, error) {
	if !e.Verified() || e.Issuer() != r.issuer || ctx.Err() != nil {
		return nil, backchannel.ErrDenied
	}
	digest := e.TransactionDigest()
	var p backchannel.ContextPayload
	var nonce []byte
	err := r.pool.QueryRow(ctx, `SELECT transaction_id::text,intent_id::text,proposed_grant_id::text,owner_id::text,agent_id::text,issuer,subject,client_id,resource_uri,scope,room_ids::text[],grant_expires_at,pending_created_at,pending_expires_at,nonce_digest,coalesce(prior_grant_id::text,''),coalesce(prior_epoch,0),coalesce(prior_version,0) FROM public.mcp_as_proof_context($1,$2,$3)`, digest[:], r.issuer, r.resource).Scan(&p.TransactionID, &p.IntentID, &p.ProposedGrantID, &p.OwnerID, &p.AgentID, &p.Issuer, &p.Subject, &p.ClientID, &p.Resource, &p.Scope, &p.RoomIDs, &p.GrantExpiresAt, &p.PendingCreatedAt, &p.PendingExpiresAt, &nonce, &p.PriorGrantID, &p.PriorEpoch, &p.PriorVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, backchannel.ErrDenied
	}
	if err != nil || ctx.Err() != nil || p.Issuer != r.issuer || p.Resource != r.resource || len(nonce) != 32 || !mcpValidPrincipal(domain.MCPPrincipal{Issuer: p.Issuer, Subject: p.Subject, ClientID: p.ClientID, Resource: p.Resource}) || !mcpValidRoomSet(p.RoomIDs) {
		return nil, backchannel.ErrUnavailable
	}
	p.NonceDigest = base64.RawURLEncoding.EncodeToString(nonce)
	return backchannel.NewContextResult(p)
}
