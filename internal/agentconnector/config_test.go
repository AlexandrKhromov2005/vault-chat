package agentconnector

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestLoadConfigDefaultsAndPasswordFile(t *testing.T) {
	t.Parallel()
	peer := uuid.New()
	config, err := LoadConfig(func(key string) string {
		return map[string]string{
			"VAULT_AGENT_EMAIL":           "agent@example.invalid",
			"VAULT_AGENT_PASSWORD_FILE":   "/private/agent-password",
			"VAULT_AGENT_IGNORE_USER_IDS": peer.String() + "," + peer.String(),
		}[key]
	}, func(path string) ([]byte, error) {
		require.Equal(t, "/private/agent-password", path)
		return []byte("synthetic-password\r\n"), nil
	})
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:8080", config.GatewayURL)
	require.Equal(t, "kimi", config.KimiExecutable)
	require.Equal(t, "synthetic-password", config.Password)
	require.Equal(t, []string{peer.String()}, config.IgnoreUserIDs)
	require.Equal(t, "info", config.LogLevel)
}

func TestLoadConfigRejectsAmbiguousOrInvalidSettings(t *testing.T) {
	t.Parallel()
	tests := []map[string]string{
		{},
		{"VAULT_AGENT_EMAIL": "agent@example.invalid"},
		{"VAULT_AGENT_EMAIL": "agent@example.invalid", "VAULT_AGENT_PASSWORD": "one", "VAULT_AGENT_PASSWORD_FILE": "/two"},
		{"VAULT_AGENT_EMAIL": "agent@example.invalid", "VAULT_AGENT_PASSWORD": "one", "VAULT_AGENT_LOG_LEVEL": "verbose"},
		{"VAULT_AGENT_EMAIL": "agent@example.invalid", "VAULT_AGENT_PASSWORD": "one", "VAULT_AGENT_IGNORE_USER_IDS": "not-a-uuid"},
	}
	for _, values := range tests {
		_, err := LoadConfig(func(key string) string { return values[key] }, func(string) ([]byte, error) {
			return nil, errors.New("unexpected password file read")
		})
		require.Error(t, err, values)
	}
}

func TestLoadConfigErrorDoesNotContainPassword(t *testing.T) {
	t.Parallel()
	_, err := LoadConfig(func(key string) string {
		return map[string]string{
			"VAULT_AGENT_EMAIL": "agent@example.invalid", "VAULT_AGENT_PASSWORD": "synthetic-secret",
			"VAULT_AGENT_IGNORE_USER_IDS": "invalid",
		}[key]
	}, nil)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "synthetic-secret")
}
