package agentmcp

import (
	"errors"
	"strings"

	"github.com/google/uuid"
)

const maxAllowedRooms = 32

// Policy is the immutable local room and send authorization for MCP tools.
type Policy struct {
	allowAll  bool
	rooms     map[string]struct{}
	allowSend bool
}

// LoadPolicy fails closed unless rooms and the optional send switch are explicit.
func LoadPolicy(getenv func(string) string) (Policy, error) {
	policy := Policy{rooms: make(map[string]struct{})}
	rooms := strings.TrimSpace(getenv("VAULT_AGENT_ALLOWED_ROOM_IDS"))
	if rooms == "" {
		return Policy{}, errors.New("VAULT_AGENT_ALLOWED_ROOM_IDS is required (UUID list or explicit *)")
	}
	if rooms == "*" {
		policy.allowAll = true
	} else {
		for _, value := range strings.Split(rooms, ",") {
			roomID, err := uuid.Parse(strings.TrimSpace(value))
			if err != nil {
				return Policy{}, errors.New("VAULT_AGENT_ALLOWED_ROOM_IDS must be a comma-separated UUID list or *")
			}
			policy.rooms[roomID.String()] = struct{}{}
		}
		if len(policy.rooms) > maxAllowedRooms {
			return Policy{}, errors.New("VAULT_AGENT_ALLOWED_ROOM_IDS supports at most 32 rooms")
		}
	}
	switch strings.TrimSpace(getenv("VAULT_AGENT_MCP_ALLOW_SEND")) {
	case "", "false":
	case "true":
		policy.allowSend = true
	default:
		return Policy{}, errors.New("VAULT_AGENT_MCP_ALLOW_SEND must be true or false")
	}
	return policy, nil
}

// NewRoomPolicy constructs a finite, fail-closed policy from canonical room
// UUIDs. Unlike the explicitly local environment policy, it never accepts *.
func NewRoomPolicy(roomIDs []string) (Policy, error) {
	if len(roomIDs) == 0 || len(roomIDs) > maxAllowedRooms {
		return Policy{}, errors.New("room policy requires 1–32 room UUIDs")
	}
	policy := Policy{rooms: make(map[string]struct{}, len(roomIDs))}
	for _, roomID := range roomIDs {
		parsed, err := uuid.Parse(roomID)
		if err != nil || parsed == uuid.Nil || parsed.String() != roomID {
			return Policy{}, errors.New("room policy requires canonical nonzero UUIDs")
		}
		policy.rooms[roomID] = struct{}{}
	}
	return policy, nil
}

// Allows reports whether the canonical room UUID is inside local policy.
func (p Policy) Allows(roomID string) bool {
	_, allowed := p.canonicalRoom(roomID)
	return allowed
}

func (p Policy) canonicalRoom(roomID string) (string, bool) {
	parsed, err := uuid.Parse(roomID)
	if err != nil {
		return "", false
	}
	canonical := parsed.String()
	if p.allowAll {
		return canonical, true
	}
	_, ok := p.rooms[canonical]
	return canonical, ok
}

// SendAllowed reports whether message_send is registered.
func (p Policy) SendAllowed() bool {
	return p.allowSend
}
