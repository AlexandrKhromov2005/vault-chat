package domain

import "time"

const (
	// MCPRoomsList is the sole supported backend operation in this slice.
	MCPRoomsList = "rooms_list"
	// MCPReadAudience is deliberately distinct from the public OAuth audience.
	MCPReadAudience = "urn:vault-chat:service:chat:mcp-read:v1"
)

// MCPReadEvidence is assembled by the trusted Auth broker after independent
// OAuth verification. It is not a request DTO or a credential itself.
type MCPReadEvidence struct {
	Principal                     MCPPrincipal
	GrantID, AgentID, Scope       string
	IssuedAt, ExpiresAt, NotAfter time.Time
}

// MCPAuthorizedRead identifies one consumed operation. Chat must still check
// actual room membership and encryption mode; this is never an Auth session.
type MCPAuthorizedRead struct {
	GrantID, OwnerID, AgentID, Operation, Audience string
	RoomIDs                                        []string
	GrantVersion                                   int64
	ExpiresAt                                      time.Time
}
