package agentmcp

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestLoadPolicy(t *testing.T) {
	t.Parallel()
	first, second := uuid.New(), uuid.New()
	policy, err := LoadPolicy(func(key string) string {
		return map[string]string{
			"VAULT_AGENT_ALLOWED_ROOM_IDS": first.String() + "," + second.String() + "," + first.String(),
			"VAULT_AGENT_MCP_ALLOW_SEND":   "true",
		}[key]
	})
	require.NoError(t, err)
	require.True(t, policy.Allows(first.String()))
	require.True(t, policy.Allows(second.String()))
	require.False(t, policy.Allows(uuid.NewString()))
	require.True(t, policy.SendAllowed())
}

func TestLoadPolicyExplicitAllRooms(t *testing.T) {
	t.Parallel()
	policy, err := LoadPolicy(func(key string) string {
		if key == "VAULT_AGENT_ALLOWED_ROOM_IDS" {
			return "*"
		}
		return ""
	})
	require.NoError(t, err)
	require.True(t, policy.Allows(uuid.NewString()))
	require.False(t, policy.SendAllowed())
}

func TestLoadPolicyFailsClosed(t *testing.T) {
	t.Parallel()
	for _, values := range []map[string]string{
		{},
		{"VAULT_AGENT_ALLOWED_ROOM_IDS": "not-a-uuid"},
		{"VAULT_AGENT_ALLOWED_ROOM_IDS": uuid.NewString(), "VAULT_AGENT_MCP_ALLOW_SEND": "yes"},
		{"VAULT_AGENT_ALLOWED_ROOM_IDS": "*," + uuid.NewString()},
	} {
		_, err := LoadPolicy(func(key string) string { return values[key] })
		require.Error(t, err, values)
	}
}

func FuzzLoadPolicy(f *testing.F) {
	f.Add("*", "true")
	f.Add(uuid.NewString(), "false")
	f.Fuzz(func(t *testing.T, rooms, send string) {
		if len(rooms) > 4096 || len(send) > 32 {
			t.Skip()
		}
		_, _ = LoadPolicy(func(key string) string {
			if key == "VAULT_AGENT_ALLOWED_ROOM_IDS" {
				return rooms
			}
			if key == "VAULT_AGENT_MCP_ALLOW_SEND" {
				return send
			}
			return ""
		})
	})
}
