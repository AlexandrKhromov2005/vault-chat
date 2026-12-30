package domain

import (
	"time"

	"github.com/google/uuid"
)

// MCPMaxGrantedRooms is the maximum finite room set supported by private MCP.
const MCPMaxGrantedRooms = 32

// MCPRoomGrant is the immutable authorization returned by Auth's private
// single-use capability consume method. It is not a user credential or a
// request DTO. Chat's own membership and room mode must still be checked.
type MCPRoomGrant struct {
	GrantID, OwnerID, AgentID string
	RoomIDs                   []string
	Version                   int64
	ExpiresAt                 time.Time
}

// Valid rejects malformed, expired or unbounded Auth responses without
// canonicalizing identity aliases. A grant is never a wildcard room set.
func (g MCPRoomGrant) Valid(now time.Time) bool {
	if !mcpID(g.GrantID) || !mcpID(g.OwnerID) || !mcpID(g.AgentID) || g.OwnerID == g.AgentID || g.Version != 1 ||
		!g.ExpiresAt.After(now) || g.ExpiresAt.After(now.Add(10*time.Second)) || len(g.RoomIDs) < 1 || len(g.RoomIDs) > MCPMaxGrantedRooms {
		return false
	}
	seen := make(map[string]struct{}, len(g.RoomIDs))
	for _, id := range g.RoomIDs {
		if !mcpID(id) {
			return false
		}
		if _, ok := seen[id]; ok {
			return false
		}
		seen[id] = struct{}{}
	}
	return true
}

func mcpID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

// MCPGrantedRoom is a bounded private-read projection. EncryptionMode stays
// internal so the handler can independently reject a non-plain result.
// No message body, attachment, owner metadata or channel roster is included.
type MCPGrantedRoom struct {
	ID             string
	Kind           Kind
	EncryptionMode EncryptionMode
	Name           string
	ParticipantIDs []string
	LastMessageAt  *time.Time
}
