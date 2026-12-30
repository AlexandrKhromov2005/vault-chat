package domain

import "time"

// MCPPrincipal is the exact external identity and resource verified by the
// OAuth authorization server. It is not a Vault user ID or email address.
type MCPPrincipal struct {
	Issuer   string
	Subject  string
	ClientID string
	Resource string
}

// MCPGrant is an immutable finite read grant for one owned dedicated account.
// Tokens and credentials are deliberately not persisted here.
type MCPGrant struct {
	ID        string
	OwnerID   string
	AgentID   string
	Principal MCPPrincipal
	RoomIDs   []string
	Scope     string
	Version   int64
	CreatedAt time.Time
	ExpiresAt time.Time
}

// MCPGrantRequest is produced only by a trusted Auth consent service after
// verifying the owner and external principal. The repository independently
// requires an active pre-existing principal link and owned dedicated agent.
type MCPGrantRequest struct {
	ID        string
	AgentID   string
	Principal MCPPrincipal
	RoomIDs   []string
	Scope     string
	ExpiresAt time.Time
}
