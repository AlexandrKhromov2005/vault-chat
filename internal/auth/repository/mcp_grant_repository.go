package repository

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

const (
	mcpReadScope = "mcp:read"
	mcpMaxRooms  = 32
)

// ErrMCPGrantDenied masks missing grants, foreign ownership and invalid state.
var ErrMCPGrantDenied = errors.New("repository: MCP grant denied")

// MCPGrantRepository persists immutable, Auth-owned read grants. This is not
// an account provisioning, OAuth consent or credential issuance API. Callers
// must supply owner identity from authenticated Auth context and principal
// identity from authoritative OAuth verification, never from tool arguments.
type MCPGrantRepository struct{ pool *pgxpool.Pool }

// NewMCPGrantRepository wires the Auth-owned PostgreSQL pool.
func NewMCPGrantRepository(pool *pgxpool.Pool) *MCPGrantRepository {
	return &MCPGrantRepository{pool: pool}
}

func mcpCanonicalID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func mcpIdentifier(value string) bool {
	return value != "" && len(value) <= 256 && strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) < 0
}

func mcpHTTPS(value string, resource bool) bool {
	parsed, err := url.Parse(value)
	if err != nil || len(value) > 512 || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.Opaque != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		strings.ContainsAny(value, "?#") || strings.Contains(parsed.Host, "*") || parsed.String() != value {
		return false
	}
	return !resource || (parsed.Path == "/mcp" && parsed.RawPath == "")
}

func mcpValidPrincipal(principal domain.MCPPrincipal) bool {
	return mcpHTTPS(principal.Issuer, false) && mcpHTTPS(principal.Resource, true) &&
		mcpIdentifier(principal.Subject) && mcpIdentifier(principal.ClientID)
}

func mcpValidRoomSet(rooms []string) bool {
	if len(rooms) == 0 || len(rooms) > mcpMaxRooms {
		return false
	}
	seen := make(map[string]struct{}, len(rooms))
	for _, room := range rooms {
		if !mcpCanonicalID(room) {
			return false
		}
		if _, exists := seen[room]; exists {
			return false
		}
		seen[room] = struct{}{}
	}
	return true
}

func mcpDeniedConstraint(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "23505" || pgErr.Code == "23514" || pgErr.Code == "23503")
}

// Create is initial-only; subsequent epochs require verified renewal redemption.
// It atomically snapshots current credential versions from a verified
// owner, external-principal link and credentialless owned agent. Locks on all
// participating rows serialize creation against concurrent revocation/account
// changes. Room membership is an independent Chat authorization requirement;
// no cross-service database access or provisioning is performed here.
func (r *MCPGrantRepository) Create(ctx context.Context, verifiedOwnerID string, request domain.MCPGrantRequest) (*domain.MCPGrant, error) {
	if !mcpCanonicalID(verifiedOwnerID) || !mcpCanonicalID(request.ID) || !mcpCanonicalID(request.AgentID) ||
		verifiedOwnerID == request.AgentID || !mcpValidPrincipal(request.Principal) || !mcpValidRoomSet(request.RoomIDs) || request.Scope != mcpReadScope || request.ExpiresAt.IsZero() {
		return nil, ErrMCPGrantDenied
	}
	const query = `INSERT INTO mcp_grants
(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,room_ids,expires_at,scope)
SELECT $1::uuid,owner.id,agent.id,link.id,owner.credential_version,agent.credential_version,$8::uuid[],$9,$10
FROM mcp_principal_links link
JOIN users owner ON owner.id=link.owner_user_id AND owner.account_kind='human'
JOIN mcp_agent_accounts owned ON owned.owner_user_id=owner.id AND owned.agent_user_id=$3::uuid
JOIN users agent ON agent.id=owned.agent_user_id AND agent.account_kind='mcp_agent'
WHERE owner.id=$2::uuid AND link.issuer=$4 AND link.subject=$5 AND link.oauth_client_id=$6 AND link.resource_uri=$7
AND owner.email_verified_at IS NOT NULL AND owner.credential_version=link.owner_credential_version
AND link.revoked_at IS NULL AND owned.revoked_at IS NULL
AND $9::timestamptz>clock_timestamp() AND $9::timestamptz<=clock_timestamp()+interval '720 hours'
AND NOT EXISTS(SELECT 1 FROM mcp_agent_principal_history h WHERE h.agent_user_id=agent.id)
AND NOT EXISTS(SELECT 1 FROM mcp_grant_epochs e WHERE e.agent_user_id=agent.id)
FOR SHARE OF link, owner, owned, agent
RETURNING id::text,owner_user_id::text,agent_user_id::text,room_ids::text[],scope,version,created_at,expires_at`
	grant := domain.MCPGrant{Principal: request.Principal}
	err := r.pool.QueryRow(ctx, query, request.ID, verifiedOwnerID, request.AgentID, request.Principal.Issuer,
		request.Principal.Subject, request.Principal.ClientID, request.Principal.Resource, request.RoomIDs, request.ExpiresAt, request.Scope).
		Scan(&grant.ID, &grant.OwnerID, &grant.AgentID, &grant.RoomIDs, &grant.Scope, &grant.Version, &grant.CreatedAt, &grant.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) || mcpDeniedConstraint(err) {
		return nil, ErrMCPGrantDenied
	}
	if err != nil {
		return nil, fmt.Errorf("create MCP grant: %w", err)
	}
	return &grant, nil
}

// ResolveCurrent rechecks the exact principal and current account/credential
// and revocation state against the Auth database on every call. No positive
// authorization cache exists. The caller must enforce returned read scope and
// room membership; a request after committed revocation cannot resolve.
func (r *MCPGrantRepository) ResolveCurrent(ctx context.Context, verifiedPrincipal domain.MCPPrincipal, grantID, verifiedScope string) (*domain.MCPGrant, error) {
	if !mcpCanonicalID(grantID) || !mcpValidPrincipal(verifiedPrincipal) || verifiedScope != mcpReadScope {
		return nil, ErrMCPGrantDenied
	}
	const query = `SELECT g.id::text,g.owner_user_id::text,g.agent_user_id::text,g.room_ids::text[],g.scope,g.version,g.created_at,g.expires_at
FROM mcp_grants g
JOIN mcp_principal_links link ON link.id=g.principal_link_id AND link.owner_user_id=g.owner_user_id
JOIN mcp_agent_accounts owned ON owned.agent_user_id=g.agent_user_id AND owned.owner_user_id=g.owner_user_id
JOIN users owner ON owner.id=g.owner_user_id AND owner.account_kind='human'
JOIN users agent ON agent.id=g.agent_user_id AND agent.account_kind='mcp_agent'
WHERE g.id=$1::uuid AND link.issuer=$2 AND link.subject=$3 AND link.oauth_client_id=$4 AND link.resource_uri=$5
AND g.scope=$6 AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()
AND link.revoked_at IS NULL AND owned.revoked_at IS NULL
AND owner.email_verified_at IS NOT NULL AND owner.credential_version=g.owner_credential_version
AND owner.credential_version=link.owner_credential_version AND agent.credential_version=g.agent_credential_version`
	grant := domain.MCPGrant{Principal: verifiedPrincipal}
	err := r.pool.QueryRow(ctx, query, grantID, verifiedPrincipal.Issuer, verifiedPrincipal.Subject, verifiedPrincipal.ClientID, verifiedPrincipal.Resource, verifiedScope).
		Scan(&grant.ID, &grant.OwnerID, &grant.AgentID, &grant.RoomIDs, &grant.Scope, &grant.Version, &grant.CreatedAt, &grant.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrMCPGrantDenied
	}
	if err != nil {
		return nil, fmt.Errorf("resolve MCP grant: %w", err)
	}
	if grant.Scope != mcpReadScope || !mcpValidRoomSet(grant.RoomIDs) || grant.Version != 1 {
		return nil, ErrMCPGrantDenied
	}
	return &grant, nil
}

// Revoke is owner-only and idempotent for that owner, including expired or
// previously revoked grants. A row lock linearizes concurrent revocations and
// increments the immutable grant version once. Foreign/missing IDs are alike.
func (r *MCPGrantRepository) Revoke(ctx context.Context, verifiedOwnerID, grantID string) error {
	if !mcpCanonicalID(verifiedOwnerID) || !mcpCanonicalID(grantID) {
		return ErrMCPGrantDenied
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin MCP grant revoke: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var revokedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT revoked_at FROM mcp_grants WHERE id=$1::uuid AND owner_user_id=$2::uuid FOR UPDATE`, grantID, verifiedOwnerID).Scan(&revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrMCPGrantDenied
	}
	if err != nil {
		return fmt.Errorf("lock MCP grant: %w", err)
	}
	if revokedAt == nil {
		if _, err = tx.Exec(ctx, `UPDATE mcp_grants SET revoked_at=clock_timestamp(),version=version+1 WHERE id=$1::uuid`, grantID); err != nil {
			return fmt.Errorf("revoke MCP grant: %w", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit MCP grant revoke: %w", err)
	}
	return nil
}
