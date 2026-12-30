package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

const (
	mcpCapabilityPerGrant = 8
	mcpCapabilityGlobal   = 4096
	mcpCapabilityCleanup  = 256
)

// ErrMCPCapabilityDenied deliberately does not distinguish invalid, expired,
// consumed, foreign or over-capacity capabilities.
var ErrMCPCapabilityDenied = errors.New("repository: MCP capability denied")

// MCPCapabilityRepository is private Auth storage. Callers must provide
// independently verified OAuth evidence, never fields copied from a client.
type MCPCapabilityRepository struct{ pool *pgxpool.Pool }

// NewMCPCapabilityRepository binds the Auth-owned PostgreSQL pool.
func NewMCPCapabilityRepository(pool *pgxpool.Pool) *MCPCapabilityRepository {
	return &MCPCapabilityRepository{pool: pool}
}

// lockMCPCapabilityGrant serializes local mint/consume with revocation and
// holds every authorization parent stable until commit. Expiry is rechecked
// with DB wall time after every possibly blocking operation.
func lockMCPCapabilityGrant(ctx context.Context, tx pgx.Tx, grantID, agentID string) (*domain.MCPGrant, error) {
	const query = `SELECT g.id::text,g.owner_user_id::text,g.agent_user_id::text,g.room_ids::text[],g.scope,g.version,g.created_at,g.expires_at,
link.issuer,link.subject,link.oauth_client_id,link.resource_uri
FROM mcp_grants g
JOIN mcp_principal_links link ON link.id=g.principal_link_id AND link.owner_user_id=g.owner_user_id
JOIN mcp_agent_accounts owned ON owned.agent_user_id=g.agent_user_id AND owned.owner_user_id=g.owner_user_id
JOIN users owner ON owner.id=g.owner_user_id AND owner.account_kind='human'
JOIN users agent ON agent.id=g.agent_user_id AND agent.account_kind='mcp_agent'
WHERE g.id=$1::uuid AND g.agent_user_id=$2::uuid AND g.scope='mcp:read' AND g.version=1
AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp() AND link.revoked_at IS NULL AND owned.revoked_at IS NULL
AND owner.email_verified_at IS NOT NULL AND owner.credential_version=g.owner_credential_version
AND owner.credential_version=link.owner_credential_version AND agent.credential_version=g.agent_credential_version
FOR UPDATE OF g FOR SHARE OF link,owned,owner,agent`
	var g domain.MCPGrant
	err := tx.QueryRow(ctx, query, grantID, agentID).Scan(&g.ID, &g.OwnerID, &g.AgentID, &g.RoomIDs, &g.Scope, &g.Version, &g.CreatedAt, &g.ExpiresAt,
		&g.Principal.Issuer, &g.Principal.Subject, &g.Principal.ClientID, &g.Principal.Resource)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrMCPCapabilityDenied
	}
	if err != nil {
		return nil, fmt.Errorf("lock MCP capability grant: %w", err)
	}
	if !mcpValidRoomSet(g.RoomIDs) {
		return nil, ErrMCPCapabilityDenied
	}
	return &g, nil
}

func validMCPEvidence(e domain.MCPReadEvidence) bool {
	return mcpCanonicalID(e.GrantID) && mcpCanonicalID(e.AgentID) && mcpValidPrincipal(e.Principal) && e.Scope == mcpReadScope &&
		!e.IssuedAt.IsZero() && e.ExpiresAt.After(e.IssuedAt) && e.ExpiresAt.Sub(e.IssuedAt) <= 5*time.Minute &&
		!e.NotAfter.IsZero() && !e.NotAfter.After(e.ExpiresAt)
}

// Mint creates one opaque digest after locking and verifying the current grant.
// A global short transaction lock makes cleanup and capacity checks bounded
// even across Auth replicas. No ordinary Auth token or session is minted.
func (r *MCPCapabilityRepository) Mint(ctx context.Context, digest [32]byte, evidence domain.MCPReadEvidence, operation string) (time.Time, error) {
	if operation != domain.MCPRoomsList || !validMCPEvidence(evidence) {
		return time.Time{}, ErrMCPCapabilityDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("begin MCP capability mint: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	g, err := lockMCPCapabilityGrant(ctx, tx, evidence.GrantID, evidence.AgentID)
	if err != nil {
		return time.Time{}, err
	}
	if g.Principal != evidence.Principal || g.Scope != evidence.Scope || evidence.IssuedAt.Before(g.CreatedAt) {
		return time.Time{}, ErrMCPCapabilityDenied
	}
	// Both operations lock the grant before any cap row. Global cleanup
	// must not hold an expired cap while waiting for that grant.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.mcp.capabilities',0))`); err != nil {
		return time.Time{}, fmt.Errorf("lock MCP capability capacity: %w", err)
	}
	// SKIP LOCKED avoids blocking on concurrent consumption or grant cascades.
	if _, err = tx.Exec(ctx, `WITH expired AS (SELECT digest FROM mcp_read_capabilities WHERE expires_at<=clock_timestamp()
ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED) DELETE FROM mcp_read_capabilities c USING expired e WHERE c.digest=e.digest`, mcpCapabilityCleanup); err != nil {
		return time.Time{}, fmt.Errorf("clean MCP capability capacity: %w", err)
	}
	var total, perGrant int
	if err = tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE grant_id=$1::uuid AND expires_at>clock_timestamp()) FROM mcp_read_capabilities`, g.ID).Scan(&total, &perGrant); err != nil {
		return time.Time{}, fmt.Errorf("check MCP capability capacity: %w", err)
	}
	if total >= mcpCapabilityGlobal || perGrant >= mcpCapabilityPerGrant {
		return time.Time{}, ErrMCPCapabilityDenied
	}
	// Use one database instant for both bounds. Never extend the AS, grant, or
	// request deadline to fit a nominal ten-second lifetime.
	const insert = `WITH ts AS MATERIALIZED (SELECT clock_timestamp() AS now)
INSERT INTO mcp_read_capabilities(digest,grant_id,agent_user_id,owner_user_id,grant_version,audience,operation,created_at,expires_at)
SELECT $1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,ts.now,least(ts.now+interval '10 seconds',$8::timestamptz,$9::timestamptz)
FROM ts WHERE $10::timestamptz<=ts.now AND $8::timestamptz>ts.now AND $9::timestamptz>ts.now
RETURNING expires_at`
	var expiry time.Time
	err = tx.QueryRow(ctx, insert, digest[:], g.ID, g.AgentID, g.OwnerID, g.Version, domain.MCPReadAudience, operation, evidence.NotAfter, g.ExpiresAt, evidence.IssuedAt).Scan(&expiry)
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return time.Time{}, ErrMCPCapabilityDenied
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("insert MCP capability: %w", err)
	}
	if err = checkMCPCapabilityExpiry(ctx, tx, expiry); err != nil {
		return time.Time{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return time.Time{}, fmt.Errorf("commit MCP capability mint: %w", err)
	}
	return expiry, nil
}

func checkMCPCapabilityExpiry(ctx context.Context, tx pgx.Tx, expiry time.Time) error {
	var current bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()<$1::timestamptz`, expiry).Scan(&current); err != nil {
		return fmt.Errorf("check MCP capability expiry: %w", err)
	}
	if !current {
		return ErrMCPCapabilityDenied
	}
	return nil
}

// Consume atomically takes one matching operation. The digest is never used
// as an ordinary access token; the actor and room set are derived from the
// still-current Auth grant, not from caller input. A consumed row is retained
// until expiry so concurrent retries cannot resurrect it.
func (r *MCPCapabilityRepository) Consume(ctx context.Context, digest [32]byte, operation, audience string) (*domain.MCPAuthorizedRead, error) {
	if operation != domain.MCPRoomsList || audience != domain.MCPReadAudience {
		return nil, ErrMCPCapabilityDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin MCP capability consume: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var grantID, agentID, ownerID string
	var version int64
	err = tx.QueryRow(ctx, `SELECT grant_id::text,agent_user_id::text,owner_user_id::text,grant_version FROM mcp_read_capabilities
WHERE digest=$1 AND operation=$2 AND audience=$3 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, digest[:], operation, audience).Scan(&grantID, &agentID, &ownerID, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrMCPCapabilityDenied
	}
	if err != nil {
		return nil, fmt.Errorf("load MCP capability: %w", err)
	}
	g, err := lockMCPCapabilityGrant(ctx, tx, grantID, agentID)
	if err != nil {
		return nil, err
	}
	if g.OwnerID != ownerID || g.Version != version {
		return nil, ErrMCPCapabilityDenied
	}
	const update = `WITH ts AS MATERIALIZED (SELECT clock_timestamp() AS now)
UPDATE mcp_read_capabilities c SET consumed_at=ts.now FROM ts
WHERE c.digest=$1 AND c.operation=$2 AND c.audience=$3 AND c.grant_id=$4::uuid AND c.agent_user_id=$5::uuid
AND c.owner_user_id=$6::uuid AND c.grant_version=$7 AND c.consumed_at IS NULL
AND c.expires_at>ts.now AND $8::timestamptz>ts.now
RETURNING c.expires_at`
	var expiry time.Time
	err = tx.QueryRow(ctx, update, digest[:], operation, audience, g.ID, g.AgentID, g.OwnerID, g.Version, g.ExpiresAt).Scan(&expiry)
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return nil, ErrMCPCapabilityDenied
	}
	if err != nil {
		return nil, fmt.Errorf("consume MCP capability: %w", err)
	}
	if err = checkMCPCapabilityExpiry(ctx, tx, expiry); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit MCP capability consume: %w", err)
	}
	return &domain.MCPAuthorizedRead{GrantID: g.ID, OwnerID: g.OwnerID, AgentID: g.AgentID, Operation: operation, Audience: audience, RoomIDs: g.RoomIDs, GrantVersion: g.Version, ExpiresAt: expiry}, nil
}
