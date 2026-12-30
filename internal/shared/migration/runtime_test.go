package migration

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseRuntimeMode(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    RuntimeMode
		wantErr bool
	}{
		{name: "managed", value: "managed", want: RuntimeModeManaged},
		{name: "preprovisioned", value: "preprovisioned", want: RuntimeModePreprovisioned},
		{name: "empty", value: "", wantErr: true},
		{name: "unknown", value: "disabled", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseRuntimeMode(tt.value)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestRuntimeModeFromEnv(t *testing.T) {
	const key = "VAULT_TEST_MIGRATION_RUNTIME_MODE"
	t.Setenv(key, "placeholder")
	require.NoError(t, os.Unsetenv(key))
	mode, err := RuntimeModeFromEnv(key)
	require.NoError(t, err)
	require.Equal(t, RuntimeModeManaged, mode)

	t.Setenv(key, "preprovisioned")
	mode, err = RuntimeModeFromEnv(key)
	require.NoError(t, err)
	require.Equal(t, RuntimeModePreprovisioned, mode)

	t.Setenv(key, "")
	_, err = RuntimeModeFromEnv(key)
	require.Error(t, err)

	t.Setenv(key, "unknown")
	_, err = RuntimeModeFromEnv(key)
	require.Error(t, err)
}

func TestRuntimeTargetForService(t *testing.T) {
	tests := []struct {
		service  string
		database string
		owner    string
		role     string
	}{
		{service: "auth", database: "auth_db", owner: "auth", role: "auth_app"},
		{service: "chat", database: "chat_db", owner: "chat", role: "chat_app"},
		{service: "media", database: "media_db", owner: "media", role: "media_app"},
	}
	for _, tt := range tests {
		t.Run(tt.service, func(t *testing.T) {
			target, err := targetForService(tt.service)
			require.NoError(t, err)
			require.Equal(t, runtimeTarget{
				service:  tt.service,
				database: tt.database,
				owner:    tt.owner,
				role:     tt.role,
			}, target)
		})
	}
	_, err := targetForService("calls")
	require.Error(t, err)
}

func TestProvisionRuntimeForServiceRejectsUnknownMode(t *testing.T) {
	err := ProvisionRuntimeForService(context.Background(), nil, "auth", RuntimeMode("disabled"), "")
	require.ErrorContains(t, err, "unknown runtime role mode")
}

func TestManagedProvisioningStillRequiresPassword(t *testing.T) {
	err := ProvisionRuntime(context.Background(), nil, "auth_app", "")
	require.ErrorContains(t, err, "runtime password is required")
}
